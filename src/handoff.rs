use crate::private::{READ, bounded, owned_file, private_directory};
use rustix::fd::OwnedFd;
use rustix::fs::{
    AtFlags, FlockOperation, Mode, OFlags, Stat, flock, fstat, open, openat, statat, unlinkat,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs::{File, canonicalize};
use std::io::{self, Write};
use std::path::Path;

pub(crate) use crate::guest_pass::{REQUEST_LIMIT, RESULT_LIMIT};
fn create(dir: &OwnedFd, name: &str) -> io::Result<File> {
    Ok(File::from(openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?))
}

fn publish(dir: &OwnedFd, name: &str, bytes: &[u8]) -> io::Result<()> {
    // A committed pass has one writer. The ready marker becomes visible only
    // after the entire result and marker have been written.
    let partial = format!(".submit-{name}.partial");
    let mut file = create(dir, &partial)?;
    let write = file.write_all(bytes).and_then(|()| {
        drop(file);
        // Rename is atomic: readers reject files with more than one hard link.
        rustix::fs::renameat(dir, partial.as_str(), dir, name)?;
        Ok(())
    });
    if write.is_err() {
        unlinkat(dir, partial.as_str(), AtFlags::empty())?;
    }
    write
}

fn same_file(a: Stat, b: Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

// Submission binds transport identity. Only the waiting guest decodes the
// prompt and reviewer output. Skipping those fields avoids duplicating them in RAM.
#[derive(Deserialize, PartialEq)]
struct PassIdentity {
    run_id: String,
    pass: u64,
    prompt_sha256: String,
}

pub(crate) fn deliver(
    parent: &OwnedFd,
    exchange: &str,
    run: Option<&str>,
    pass: u64,
    raw: &[u8],
) -> io::Result<()> {
    let response: PassIdentity =
        serde_json::from_slice(raw).map_err(|_| io::Error::other("invalid response identity"))?;
    if run.is_some_and(|r| response.run_id != r) || response.pass != pass {
        return Err(io::Error::other(
            "response spool does not match its request identity",
        ));
    }
    let dir = openat(parent, exchange, READ | OFlags::DIRECTORY, Mode::empty())?;
    private_directory(&dir)?;
    let lock = owned_file(&dir, ".lock")?;
    flock(&lock, FlockOperation::LockExclusive)?;
    if !same_file(
        fstat(&dir)?,
        statat(parent, exchange, AtFlags::SYMLINK_NOFOLLOW)?,
    ) || fstat(&lock)?.st_nlink != 1
    {
        return Err(io::Error::other("handoff has retired"));
    }
    let request = bounded(
        &owned_file(&dir, &format!("{pass}.request.json"))?,
        REQUEST_LIMIT,
    )?;
    let request: PassIdentity = serde_json::from_slice(&request)
        .map_err(|_| io::Error::other("invalid prepared request identity"))?;
    if request != response {
        return Err(io::Error::other(
            "response does not match the live prepared pass",
        ));
    }
    // Claim before writing anything that the waiting review can consume.
    // Keep the claim on a partial write so a retry cannot create a second outcome.
    create(&dir, &format!("{pass}.submitted"))?;
    publish(&dir, &format!("{pass}.result.json"), raw)?;
    let ready = json!({"run_id":request.run_id, "pass":pass, "bytes":raw.len()});
    publish(&dir, &format!("{pass}.ready"), &serde_json::to_vec(&ready)?)
}

pub fn submit(root: &Path, spool: &Path) -> io::Result<()> {
    let root = std::path::absolute(root)?;
    let spool = std::path::absolute(spool)?;
    let exchange = root
        .file_name()
        .and_then(|p| p.to_str())
        .ok_or_else(|| io::Error::other("invalid exchange name"))?;
    let name = spool
        .file_name()
        .and_then(|p| p.to_str())
        .ok_or_else(|| io::Error::other("invalid response spool name"))?;
    let parent = root
        .parent()
        .ok_or_else(|| io::Error::other("missing private parent"))?;
    if canonicalize(parent)? != canonicalize(spool.parent().expect("spool has file name"))? {
        return Err(io::Error::other(
            "response spool must be beside the handoff",
        ));
    }
    let (run, ordinal) = name
        .strip_prefix(exchange)
        .and_then(|n| n.strip_prefix('.'))
        .and_then(|n| n.strip_suffix(".response.json"))
        .and_then(|n| n.split_once('.'))
        .ok_or_else(|| io::Error::other("invalid response spool name"))?;
    let pass = ordinal
        .parse::<u64>()
        .ok()
        .filter(|p| *p > 0 && p.to_string() == ordinal)
        .ok_or_else(|| io::Error::other("invalid response pass number"))?;
    if run.len() != 32
        || !run
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(io::Error::other("invalid response run identity"));
    }
    let parent = open(parent, READ | OFlags::DIRECTORY, Mode::empty())?;
    private_directory(&parent)?;
    let file = owned_file(&parent, name)?;
    let identity = fstat(&file)?;
    let result = bounded(&file, RESULT_LIMIT)
        .and_then(|raw| deliver(&parent, exchange, Some(run), pass, &raw));
    // A late collector still releases its own spool after retirement. A name
    // now pointing to a different file belongs to that file's owner.
    match statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(now) if same_file(identity, now) => match unlinkat(&parent, name, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        },
        Ok(_) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }
    result
}

use crate::guest_pass::Passes;
use crate::reviewer::{Failure, Settings, interrupted};
use crate::{commit::Repository, plan::ReviewPlan};
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

pub struct Producer {
    parent: OwnedFd,
    dir: OwnedFd,
    lock: File,
    name: String,
    passes: Passes,
    retired: bool,
}
impl Producer {
    pub fn start(
        root: &Path,
        repo: &Repository,
        settings: &Settings,
        timeout: Option<f64>,
        plan: &mut ReviewPlan,
        signal: &AtomicUsize,
    ) -> io::Result<Self> {
        let root = std::path::absolute(root)?;
        repo.require_external(&root)?;
        let name = root
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| io::Error::other("invalid handoff directory name"))?
            .to_owned();
        let path = root
            .parent()
            .ok_or_else(|| io::Error::other("missing handoff parent"))?;
        let parent = open(path, READ | OFlags::DIRECTORY, Mode::empty())?;
        private_directory(&parent)?;
        let passes = Passes::admit(settings, timeout, plan, signal)?;
        rustix::fs::mkdirat(&parent, name.as_str(), Mode::RWXU)?;
        let dir = openat(
            &parent,
            name.as_str(),
            READ | OFlags::DIRECTORY,
            Mode::empty(),
        )?;
        let lock = private_directory(&dir).and_then(|()| create(&dir, ".lock"));
        match lock {
            Ok(lock) => Ok(Self {
                parent,
                dir,
                lock,
                name,
                passes,
                retired: false,
            }),
            Err(e) => {
                if same_file(
                    fstat(&dir)?,
                    statat(&parent, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?,
                ) {
                    let _ = unlinkat(&parent, name.as_str(), AtFlags::REMOVEDIR);
                }
                Err(e)
            }
        }
    }
    fn live(&self) -> io::Result<bool> {
        match statat(&self.parent, self.name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(now) => Ok(same_file(fstat(&self.dir)?, now) && fstat(&self.lock)?.st_nlink == 1),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
    pub fn run(
        &mut self,
        prompt: &str,
        signal: &AtomicUsize,
        models: &mut Vec<String>,
    ) -> Result<Vec<u8>, Failure> {
        let invalid = || Failure::new("invalid_report");
        interrupted(signal)?;
        if !self.live().unwrap_or(false) {
            return Err(invalid());
        }
        let (encoded, digest) = self.passes.next(prompt)?;
        let pass = self.passes.pass;
        publish(&self.dir, &format!("{pass}.request.json"), &encoded).map_err(|_| invalid())?;
        eprintln!("native pass ready: {pass}/{}", self.passes.count);
        let ready = loop {
            interrupted(signal)?;
            if !self.live().unwrap_or(false) {
                return Err(invalid());
            }
            match owned_file(&self.dir, &format!("{pass}.ready")) {
                Ok(file) => break bounded(&file, 1024).map_err(|_| invalid())?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(_) => return Err(invalid()),
            }
        };
        let raw = bounded(
            &owned_file(&self.dir, &format!("{pass}.result.json")).map_err(|_| invalid())?,
            RESULT_LIMIT,
        )
        .map_err(|_| invalid())?;
        let ready: Value = serde_json::from_slice(&ready).map_err(|_| invalid())?;
        if ready != json!({"run_id":self.passes.run_id,"pass":pass,"bytes":raw.len()}) {
            return Err(invalid());
        }
        self.passes.complete(&raw, &digest, models, false)
    }
    pub fn retire(&mut self) -> io::Result<()> {
        if self.retired {
            return Ok(());
        }
        flock(&self.lock, FlockOperation::LockExclusive)?;
        self.retired = true;
        if !self.live()? {
            return Ok(());
        }
        // Work only through our original descriptor. Late collectors observe
        // a removed lock or retired directory before they can commit a result.
        for item in rustix::fs::Dir::read_from(&self.dir)? {
            let item = item?;
            let name = item.file_name();
            if name.to_bytes() != b"." && name.to_bytes() != b".." {
                unlinkat(&self.dir, name, AtFlags::empty())?;
            }
        }
        if same_file(
            fstat(&self.dir)?,
            statat(&self.parent, self.name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?,
        ) {
            unlinkat(&self.parent, self.name.as_str(), AtFlags::REMOVEDIR)?;
        }
        Ok(())
    }
}
impl Drop for Producer {
    fn drop(&mut self) {
        if let Err(e) = self.retire() {
            eprintln!("native handoff cleanup failed: {e}");
        }
    }
}
