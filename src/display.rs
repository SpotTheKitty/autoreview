use base64::{Engine, engine::general_purpose::STANDARD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use regex::{Captures, Regex};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};
use unicode_general_category::{GeneralCategory, get_general_category};

// The supervised thread must never enter an unbounded write to an operator
// pipe. Duplicate the handles so a blocked writer holds no Rust stdio locks.
// There is at most one in-flight line. Deadline/interruption ends the CLI
// even when the operator keeps an unread pipe open.
pub(crate) struct StreamSink {
    send: mpsc::SyncSender<(bool, String)>,
    done: mpsc::Receiver<io::Result<()>>,
}
impl StreamSink {
    pub(crate) fn new(redactor: Redactor) -> io::Result<Self> {
        #[cfg(unix)]
        let (mut stdout, mut stderr) = {
            use std::os::fd::AsFd;
            (
                std::fs::File::from(io::stdout().as_fd().try_clone_to_owned()?),
                std::fs::File::from(io::stderr().as_fd().try_clone_to_owned()?),
            )
        };
        #[cfg(windows)]
        let (mut stdout, mut stderr) = {
            use std::os::windows::io::AsHandle;
            (
                std::fs::File::from(io::stdout().as_handle().try_clone_to_owned()?),
                std::fs::File::from(io::stderr().as_handle().try_clone_to_owned()?),
            )
        };
        let (send, lines) = mpsc::sync_channel::<(bool, String)>(1);
        let (completed, done) = mpsc::channel();
        std::thread::Builder::new()
            .name("autoreview-display".into())
            .spawn(move || {
                while let Ok((diagnostic, text)) = lines.recv() {
                    let output = if diagnostic { &mut stderr } else { &mut stdout };
                    // Format on the writer so a large reviewer row cannot delay
                    // process cancellation. Only redacted, escaped bytes reach the pipe.
                    let mut value = Value::String(text);
                    redactor.redact_report(&mut value);
                    let text = escaped(value.as_str().unwrap(), usize::MAX, true);
                    // File writes directly to the duplicated OS stream. Syncing
                    // an ordinary output file is outside its display contract.
                    let result = output
                        .write_all(text.as_bytes())
                        .and_then(|()| output.flush());
                    if completed.send(result).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self { send, done })
    }
    pub(crate) fn write(
        &self,
        stderr: bool,
        text: String,
        start: Instant,
        timeout: Duration,
        signal: &AtomicUsize,
    ) -> io::Result<()> {
        self.send
            .send((stderr, text))
            .map_err(|_| io::Error::other("stream writer exited"))?;
        loop {
            if signal.load(Ordering::Acquire) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "stream interrupted",
                ));
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "stream deadline exceeded",
                ));
            }
            match self
                .done
                .recv_timeout(remaining.min(Duration::from_millis(20)))
            {
                Ok(result) => return result,
                Err(mpsc::RecvTimeoutError::Timeout) => (),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::other("stream writer exited"));
                }
            }
        }
    }
}

const QUOTE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
fn quoted(bytes: &[u8]) -> String {
    percent_encode(bytes, QUOTE).to_string()
}

pub struct Redactor {
    proxy: Option<Regex>,
    credentials: Vec<String>,
}

impl Redactor {
    pub fn with_credentials<'a>(mut self, names: impl IntoIterator<Item = &'a str>) -> Self {
        self.credentials = names
            .into_iter()
            .filter_map(|name| std::env::var(name).ok().filter(|s| !s.is_empty()))
            .collect();
        self.credentials
            .sort_unstable_by_key(|key| std::cmp::Reverse(key.len()));
        self
    }
    pub fn from_env() -> io::Result<Self> {
        Self::new(
            [
                "ALL_PROXY",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "all_proxy",
                "http_proxy",
                "https_proxy",
            ]
            .into_iter()
            .filter_map(|k| std::env::var(k).ok()),
        )
    }

    fn new(values: impl IntoIterator<Item = String>) -> io::Result<Self> {
        let mut forms = BTreeSet::new();
        let mut users = BTreeSet::new();
        let mut passwords = BTreeSet::new();
        for url in values {
            let authority = url
                .split_once("://")
                .map_or(url.as_str(), |(_, s)| s)
                .split(['/', '?', '#'])
                .next()
                .unwrap_or("");
            let Some((auth, _)) = authority.rsplit_once('@') else {
                continue;
            };
            let (username, password) = auth.split_once(':').unwrap_or((auth, ""));
            let user = percent_decode_str(username).collect::<Vec<_>>();
            let pass = percent_decode_str(password).collect::<Vec<_>>();
            let mut pair = user.clone();
            pair.push(b':');
            pair.extend(&pass);
            forms.insert(STANDARD.encode(&pair));
            let raw_auth = if auth.contains(':') { &pair } else { &user };
            if !auth.is_empty() {
                forms.insert(format!("{auth}@"));
                forms.insert(format!("{}%40", quoted(raw_auth)));
                if let Ok(raw) = std::str::from_utf8(raw_auth) {
                    forms.insert(format!("{raw}@"));
                }
            }
            if !password.is_empty() {
                forms.insert(auth.to_owned());
                let mut variants = vec![password.to_owned(), quoted(&pass)];
                if let Ok(raw) = std::str::from_utf8(&pass) {
                    variants.push(raw.to_owned());
                }
                passwords.extend(variants.iter().cloned());
                if pass.len() >= 8 {
                    forms.extend(variants);
                }
                forms.insert(quoted(raw_auth));
                if let Ok(raw) = std::str::from_utf8(raw_auth) {
                    forms.insert(raw.to_owned());
                }
            } else if !user.is_empty() {
                let mut variants = vec![username.to_owned(), quoted(&user)];
                if let Ok(raw) = std::str::from_utf8(&user) {
                    variants.push(raw.to_owned());
                }
                users.extend(variants.iter().cloned());
                if user.len() >= 16 {
                    forms.extend(variants);
                }
            }
            forms.insert(url);
        }
        if forms.is_empty() {
            return Ok(Self {
                proxy: None,
                credentials: Vec::new(),
            });
        }
        forms.remove("");
        forms.extend(
            forms
                .iter()
                .map(|s| quoted(s.as_bytes()))
                .collect::<Vec<_>>(),
        );
        forms.extend(
            forms
                .iter()
                .map(|s| {
                    let encoded = crate::wire::encode(&Value::String(s.clone()));
                    String::from_utf8(encoded[1..encoded.len() - 1].to_vec()).expect("ASCII JSON")
                })
                .collect::<Vec<_>>(),
        );
        let escapes = Regex::new("%[a-fA-F0-9]{2}").unwrap();
        let alternatives = |items: BTreeSet<String>| {
            let mut items: Vec<_> = items.into_iter().collect();
            items.sort_by_key(|s| std::cmp::Reverse(s.len()));
            items
                .into_iter()
                .map(|s| {
                    escapes
                        .replace_all(&regex::escape(&s), "(?i:$0)")
                        .into_owned()
                })
                .collect::<Vec<_>>()
                .join("|")
        };
        let mut patterns = vec![alternatives(forms)];
        let mut labels = vec![];
        for (name, forms) in [("password", passwords), ("(?:username|user)", users)] {
            if !forms.is_empty() {
                labels.push(format!(
                    r#"(?i:\b(?:proxy[_-]?)?{name}["']?[ \t]*[:=][ \t]*["']?)(?:{})"#,
                    alternatives(forms)
                ));
            }
        }
        if !labels.is_empty() {
            patterns.push(format!(
                r#"(?:{})(?P<boundary>$|[\s"',;)\]}}])"#,
                labels.join("|")
            ));
        }
        // A bad or oversized expression must not publish credentials.
        Ok(Self {
            proxy: Some(
                Regex::new(&patterns.join("|"))
                    .map_err(|_| io::Error::other("could not initialize proxy output redaction"))?,
            ),
            credentials: Vec::new(),
        })
    }

    pub fn redact_report(&self, value: &mut Value) {
        if self.proxy.is_none() && self.credentials.is_empty() {
            return;
        }
        match value {
            Value::String(text) => {
                for key in &self.credentials {
                    if text.contains(key) {
                        *text = text.replace(key, "[REDACTED]");
                    }
                }
                if let Some(regex) = self.proxy.as_ref().filter(|r| r.is_match(text)) {
                    *text = regex
                        .replace_all(text, |caps: &Captures<'_>| {
                            format!(
                                "[REDACTED]{}",
                                caps.name("boundary").map_or("", |m| m.as_str())
                            )
                        })
                        .into_owned();
                }
            }
            Value::Object(fields) => {
                for (key, field) in fields {
                    if !matches!(
                        key.as_str(),
                        "overall_correctness"
                            | "priority"
                            | "category"
                            | "review_status"
                            | "target"
                            | "side"
                    ) {
                        self.redact_report(field);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|v| self.redact_report(v)),
            _ => (),
        }
    }
}

pub(crate) fn escaped(text: &str, limit: usize, multiline: bool) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for c in text.chars() {
        if c == '\n' && multiline {
            out.push(c);
        } else if c.is_control() {
            write!(&mut out, "\\x{:02x}", c as u32).unwrap();
        } else if !c.is_ascii() && get_general_category(c) == GeneralCategory::Format {
            if c as u32 <= 0xffff {
                write!(&mut out, "\\u{:04x}", c as u32).unwrap();
            } else {
                write!(&mut out, "\\U{:08x}", c as u32).unwrap();
            }
        } else {
            out.push(c);
        }
    }
    let suffix = "...[truncated]";
    if out.len() > limit && out.chars().count() > limit {
        out.truncate(out.char_indices().nth(limit - suffix.len()).unwrap().0);
        out.push_str(suffix);
    }
    out
}

fn string(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn rows(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn findings(out: &mut dyn Write, items: &[Value]) -> io::Result<()> {
    for f in items {
        let loc = &f["code_location"];
        writeln!(
            out,
            "[{}] {}\n{}:{}",
            string(&f["priority"]),
            escaped(string(&f["title"]), 140, false),
            escaped(string(&loc["file_path"]), 500, false),
            loc["line"]
        )?;
        if let Some(attr) = f["source_attribution"].as_object() {
            let target = if attr["target"] == "index" {
                "INDEX-only"
            } else {
                "WORKING_TREE"
            };
            writeln!(
                out,
                "target: {target}; side: {}; source: {}",
                string(&attr["side"]),
                escaped(string(&attr["source_id"]), 200, false)
            )?;
        }
        writeln!(out, "{}", escaped(string(&f["body"]), 2000, true))?;
        if let Some(reason) = f["attribution_rejection_reason"].as_str() {
            writeln!(out, "Rejected attribution: {reason}")?;
        }
        for (i, variant) in rows(&f["claim_variants"]).iter().enumerate() {
            writeln!(
                out,
                "Claim variant {}:\n{}",
                i + 1,
                escaped(string(&variant["body"]), 2000, true)
            )?;
            for ob in rows(&variant["observations"]) {
                let line = format!(
                    "{}: [{}] {} (confidence {})",
                    string(&ob["pass"]),
                    string(&ob["priority"]),
                    string(&ob["title"]),
                    crate::wire::number(&ob["confidence"])
                );
                writeln!(out, "{}", escaped(&line, 500, false))?;
            }
        }
        writeln!(out)?;
    }
    Ok(())
}

pub fn report(out: &mut dyn Write, r: &Value) -> io::Result<()> {
    let passes = rows(&r["pass_reports"]);
    let label = if passes.len() > 1 {
        "autoreview chunked"
    } else {
        "autoreview"
    };
    let items = rows(&r["findings"]);
    let incomplete = r["review_status"] == "incomplete";
    if incomplete {
        writeln!(
            out,
            "{label} incomplete: selected scope could not be certified"
        )?;
    } else if r["review_status"] == "filtered" {
        writeln!(
            out,
            "{label} filtered: no findings at the requested priority; not a correctness certificate"
        )?;
    } else if !items.is_empty() {
        writeln!(out, "{label} findings: {}", items.len())?;
    } else if r["overall_correctness"] == "patch is incorrect" {
        writeln!(
            out,
            "{label} verdict: patch is incorrect without discrete findings"
        )?;
    } else {
        writeln!(
            out,
            "{label} scoped-clean: no accepted/actionable findings in the selected Git scope and priority"
        )?;
    }
    findings(out, items)?;
    for (key, description) in [
        (
            "scope_rejected_findings",
            "Rejected out-of-scope findings (retained for audit)",
        ),
        (
            "attribution_rejected_findings",
            "Rejected source attributions (retained for audit)",
        ),
        (
            "priority_filtered_findings",
            "Findings below the requested priority (retained for audit)",
        ),
    ] {
        let audit = rows(&r[key]);
        if !audit.is_empty() {
            writeln!(out, "{description}: {}", audit.len())?;
            findings(out, audit)?;
        }
    }
    for needle in rows(&r["missing_required_findings"]) {
        writeln!(
            out,
            "required finding text not found: {}",
            escaped(string(needle), 2000, false)
        )?;
    }
    let observation = if incomplete {
        "provider observation (incomplete review): "
    } else {
        ""
    };
    let mut conclusion = |label: &str, r: &Value| {
        writeln!(
            out,
            "{label}{observation}overall: {} ({})\n{}",
            string(&r["overall_correctness"]),
            crate::wire::number(&r["overall_confidence"]),
            escaped(string(&r["overall_explanation"]), 3000, true)
        )
    };
    conclusion("", r)?;
    for entry in passes {
        conclusion(
            &format!("{} ", escaped(string(&entry["label"]), 200, false)),
            &entry["report"],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mask_encoded_and_labeled_proxy_values_only_at_publication() {
        let redactor = Redactor::new([
            "https://u:p%21@proxy.invalid".to_owned(),
            "http://fixture-user-token@other.invalid".to_owned(),
        ])
        .unwrap();
        let mut report = json!({"priority":"P2","findings":["u","p!","password=p!; visible",
                "auth dTpwIQ==","u%3ap%21%40","proxy_user = fixture-user-token","fixture-user-token"]});
        redactor.redact_report(&mut report);
        assert_eq!(
            report,
            json!({"priority":"P2","findings":["u","p!","[REDACTED]; visible",
                "auth [REDACTED]","[REDACTED]","[REDACTED]","[REDACTED]"]})
        );
    }

    #[test]
    fn format_confidence_exponents_and_terminal_controls() {
        assert_eq!(crate::wire::number(&json!(0.00001)), "1e-05");
        assert_eq!(crate::wire::number(&json!(-0.0)), "-0.0");
        assert_eq!(
            escaped("line\nnext\u{202e}\u{7f}", 100, false),
            "line\\x0anext\\u202e\\x7f"
        );
    }
}
