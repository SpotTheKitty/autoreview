//! Ask Git to classify the captured skip-worktree entries using its own sparse matcher.
use crate::commit::Repository;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, Write};
use std::path::Path;
use std::process::Stdio;

pub(super) fn includes_skipped(
    repo: &Repository,
    storage: &Path,
    git_dir: &str,
    mut paths: File,
) -> io::Result<bool> {
    let mut child = repo
        .git_command()
        .args([
            git_dir,
            "--work-tree=.",
            "sparse-checkout",
            "check-rules",
            "-z",
        ])
        .stdin(paths.try_clone()?)
        .stdout(Stdio::piped())
        .spawn()?;
    let selected = io::copy(&mut child.stdout.take().unwrap(), &mut io::sink());
    let status = child.wait()?;
    let selected = selected?;
    if status.success() {
        return Ok(selected != 0);
    }
    if status.code() != Some(129) {
        return Err(io::Error::other(
            "Git could not check sparse checkout rules",
        ));
    }

    // Git 2.34 lacks check-rules. In an empty worktree, add -u removes exactly
    // the synthetic index entries selected by the same matcher. No operator
    // objects, filters, hooks or index participate in this classification.
    paths.rewind()?;
    let mut names = Vec::new();
    paths.read_to_end(&mut names)?;
    let work = storage.join("sparse-classification");
    let dir = work
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF-8 sparse fixture path"))?;
    let format = repo.read(&[git_dir, "rev-parse", "--show-object-format"], 32)?;
    let format = format!(
        "--object-format={}",
        std::str::from_utf8(format.trim_ascii()).map_err(io::Error::other)?
    );
    init_worktree(repo, dir, &format)?;
    let info = work.join(".git/info");
    fs::create_dir_all(&info)?;
    fs::copy(
        storage.join("info/sparse-checkout"),
        info.join("sparse-checkout"),
    )?;
    for key in [
        "core.sparseCheckout",
        "core.sparseCheckoutCone",
        "core.ignoreCase",
    ] {
        let value = repo.read(
            &[
                git_dir,
                "config",
                "--type=bool",
                "--default",
                "false",
                "--get",
                key,
            ],
            32,
        )?;
        repo.read(
            &[
                "-C",
                dir,
                "config",
                key,
                std::str::from_utf8(value.trim_ascii()).map_err(io::Error::other)?,
            ],
            1024,
        )?;
    }
    let blob = repo.read(&["-C", dir, "hash-object", "-w", "--stdin"], 80)?;
    let mut index = BufWriter::new(tempfile::tempfile_in(storage)?);
    for name in names.split(|&b| b == 0).filter(|p| !p.is_empty()) {
        index.write_all(b"100644 ")?;
        index.write_all(blob.trim_ascii())?;
        index.write_all(b"\t")?;
        index.write_all(name)?;
        index.write_all(&[0])?;
    }
    let mut entries = index.into_inner()?;
    entries.rewind()?;
    let seeded = repo
        .git_command()
        .args(["-C", dir, "update-index", "-z", "--index-info"])
        .stdin(entries)
        .stdout(Stdio::null())
        .status()?;
    if !seeded.success() {
        return Err(io::Error::other(
            "Git could not seed the private sparse index",
        ));
    }
    repo.read(&["-C", dir, "-c", "index.sparse=false", "add", "-u"], 1024)?;
    let retained = repo.read(&["-C", dir, "ls-files", "--cached", "-z"], names.len())?;
    Ok(names != retained)
}

fn init_worktree(repo: &Repository, dir: &str, format: &str) -> io::Result<()> {
    // This queue owns one fresh classification worktree. Reject an existing
    // entry before Git's init can treat it as a repository to reinitialize.
    fs::create_dir(dir)?;
    repo.read(
        &["init", "-q", repo.private_init_template(), format, dir],
        1024,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_sparse_worktree_refuses_an_existing_destination() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("source");
        fs::create_dir(&source)?;
        let setup = Repository::from_root(&source, &[])?;
        setup.read(&["init", "-q", "--template=", "-b", "source"], 1024)?;
        let repo = Repository::open_stream_guest(&source)?;
        let dest = temp.path().join("sparse-classification");
        let dir = dest.to_str().unwrap();
        init_worktree(&repo, dir, "--object-format=sha1")?;
        let head = fs::read(dest.join(".git/HEAD"))?;
        assert_eq!(
            init_worktree(&repo, dir, "--object-format=sha256")
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(dest.join(".git/HEAD"))?, head);
        assert_eq!(
            init_worktree(
                &repo,
                temp.path().join("missing/child").to_str().unwrap(),
                "--object-format=sha1"
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::NotFound
        );
        assert!(!temp.path().join("missing").try_exists()?);
        Ok(())
    }
}
