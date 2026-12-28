use crate::{
    plan::ReviewPlan,
    reviewer::{Failure, Settings, interrupted},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

pub const REQUEST_LIMIT: u64 = 4_000_000;
pub const RESULT_LIMIT: u64 = 2_000_000;

pub struct Passes {
    pub run_id: String,
    pub count: usize,
    pub pass: usize,
    model: Option<String>,
    thinking: Option<String>,
    timeout: Option<f64>,
}

impl Passes {
    fn encode(&self, number: usize, prompt: &str) -> io::Result<(Vec<u8>, String)> {
        let check_size = |bytes: usize| -> io::Result<()> {
            if bytes as u64 > REQUEST_LIMIT {
                return Err(io::Error::other(format!(
                    "native handoff request {number}/{} exceeds {REQUEST_LIMIT} bytes; reduce --max-prompt-bytes",
                    self.count
                )));
            }
            Ok(())
        };
        // Escaping only grows the request. Skip hashing and JSON copies when
        // the raw prompt alone is already too large for the guest transport.
        check_size(prompt.len())?;
        let digest = hex::encode(Sha256::digest(prompt.as_bytes()));
        let encoded = crate::wire::encode(
            &json!({"protocol":"autoreview-exec-v1","admitted_model":true,
            "run_id":self.run_id,"pass":number,"passes":self.count,"prompt":prompt,
            "prompt_bytes":prompt.len(),"prompt_sha256":digest,"model":self.model,"thinking":self.thinking,
            "engine_timeout_seconds":self.timeout,"timeout_owner":"host","max_result_bytes":RESULT_LIMIT}),
        );
        check_size(encoded.len())?;
        Ok((encoded, digest))
    }

    pub fn admit(
        settings: &Settings,
        timeout: Duration,
        plan: &mut ReviewPlan,
        signal: &AtomicUsize,
    ) -> io::Result<Self> {
        let mut id = [0; 16];
        getrandom::fill(&mut id)
            .map_err(|_| io::Error::other("could not allocate a run identity"))?;
        let passes = Self {
            run_id: hex::encode(id),
            pass: 0,
            count: plan.len(),
            model: (!settings.model.is_empty()).then(|| settings.model.clone()),
            thinking: (!settings.thinking.is_empty()).then(|| settings.thinking.clone()),
            timeout: (timeout != Duration::MAX).then_some(timeout.as_secs_f64()),
        };
        // A later pass that cannot fit must never spend an earlier model call.
        for i in 0..passes.count {
            interrupted(signal)
                .map_err(|_| io::Error::new(io::ErrorKind::Interrupted, "review interrupted"))?;
            passes.encode(i + 1, &plan.render(i)?)?;
        }
        Ok(passes)
    }
    pub fn next(&mut self, prompt: &str) -> Result<(Vec<u8>, String), Failure> {
        if self.pass >= self.count {
            return Err(Failure::new("invalid_report"));
        }
        self.pass += 1;
        self.encode(self.pass, prompt)
            .map_err(|_| Failure::new("invalid_report"))
    }
    pub fn complete(
        &self,
        raw: &[u8],
        digest: &str,
        models: &mut Vec<String>,
        require_bound_model: bool,
    ) -> Result<Vec<u8>, Failure> {
        let invalid = || Failure::new("invalid_report");
        let result: Value = serde_json::from_slice(raw).map_err(|_| invalid())?;
        let keys = result.as_object().ok_or_else(invalid)?;
        if !["run_id", "pass", "prompt_sha256", "status", "output"]
            .iter()
            .all(|k| keys.contains_key(*k))
            || keys.len() != 5 + usize::from(keys.contains_key("model"))
            || result["run_id"] != self.run_id
            || result["pass"].as_u64() != Some(self.pass as u64)
            || result["prompt_sha256"] != digest
        {
            return Err(invalid());
        }
        if result["status"] != "done" {
            if require_bound_model
                && (result["status"] != "failed"
                    || !result["output"].is_null()
                    || result.get("model") != Some(&Value::Null))
            {
                return Err(invalid());
            }
            return Err(Failure::new("execution_failed"));
        }
        let model = match result.get("model") {
            None => self.model.as_deref().unwrap_or(""),
            Some(value) => value
                .as_str()
                .filter(|v| {
                    v.split_once('/')
                        .is_some_and(|(p, m)| !p.trim().is_empty() && !m.trim().is_empty())
                })
                .ok_or_else(invalid)?,
        };
        if require_bound_model
            && (result.get("model").is_none() || models.first().is_some_and(|first| first != model))
        {
            return Err(invalid());
        }
        let output = result["output"].as_str().ok_or_else(invalid)?;
        crate::openclaw::completion(output.as_bytes(), model, models).map_err(|_| invalid())
    }
}

pub fn validate_options(flags: &[String]) -> io::Result<()> {
    // The sandbox caller can select evidence and review settings. The outer
    // operation owns engine selection, exchange and all output destinations.
    let (pairs, remainder) = flags.as_chunks::<2>();
    if !remainder.is_empty()
        || !pairs.iter().all(|[name, _]| {
            matches!(
                name.as_str(),
                "--mode"
                    | "--commit"
                    | "--base"
                    | "--model"
                    | "--thinking"
                    | "--max-priority"
                    | "--engine-timeout-seconds"
                    | "--max-review-passes"
                    | "--prompt"
                    | "--dataset"
                    | "--prompt-file"
                    | "--source-context"
                    | "--source-context-file"
            )
        })
    {
        return Err(io::Error::other("unsupported guest review argument"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admission_counts_the_entire_ascii_escaped_request() {
        let req = Passes {
            pass: 0,
            run_id: "test".into(),
            count: 2,
            model: None,
            thinking: None,
            timeout: None,
        };
        let (bytes, _) = req.encode(1, "ordinary 🦊\n").unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains(r#"\ud83e\udd8a\n"#));
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap()["prompt_bytes"],
            14
        );
        assert!(req.encode(2, &"🦊".repeat(350_000)).is_err());
        assert!(
            req.encode(2, &"x".repeat(REQUEST_LIMIT as usize + 1))
                .is_err()
        );

        // Both payload lengths have seven decimal digits in prompt_bytes.
        let sample = "x".repeat(1_000_000);
        let overhead = req.encode(2, &sample).unwrap().0.len() - sample.len();
        let mut exact = "x".repeat(REQUEST_LIMIT as usize - overhead);
        assert_eq!(req.encode(2, &exact).unwrap().0.len() as u64, REQUEST_LIMIT);
        exact.push('x');
        assert!(req.encode(2, &exact).is_err());
    }
}
