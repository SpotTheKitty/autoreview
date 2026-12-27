use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

// Git for Windows installs etc/package-versions.txt and the native binary
// under the runtime named by that receipt. Its cmd and bin launchers can fail
// to initialize inside MXC even when that binary runs in the same sandbox.
pub(super) fn resolve(wrapper: &Path, repo: &Path, explicit: bool) -> io::Result<PathBuf> {
    if explicit {
        return Ok(wrapper.into());
    }
    from_path(wrapper, repo).map_err(|error| {
        io::Error::new(error.kind(), format!(
            "Could not select native Git from the Git for Windows installation on PATH ({error}). Repair the installation or set AUTOREVIEW_GIT to a trusted executable outside the reviewed repository."
        ))
    })
}

fn from_path(wrapper: &Path, repo: &Path) -> io::Result<PathBuf> {
    let Some(dir) = wrapper.parent() else {
        return Ok(wrapper.into());
    };
    let named = |p: &Path, name: &str| {
        p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case(name))
    };
    if !named(wrapper, "git.exe") || !(named(dir, "cmd") || named(dir, "bin")) {
        return Ok(wrapper.into());
    }
    let Some(install) = dir.parent() else {
        return Ok(wrapper.into());
    };
    let receipt = match installed_file(&install.join("etc/package-versions.txt"), repo) {
        Ok(receipt) => receipt,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(wrapper.into()),
        Err(e) => return Err(e),
    };
    const LIMIT: usize = 65_536;
    let mut packages = String::new();
    File::open(receipt)?
        .take((LIMIT + 1) as u64)
        .read_to_string(&mut packages)?;
    if packages.len() > LIMIT {
        return Err(io::Error::other(
            "Git installation package list exceeds 64 KiB",
        ));
    }
    let mut runtimes = packages.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        let runtime = match fields.next()? {
            "mingw-w64-clang-aarch64-git" => "clangarm64",
            "mingw-w64-ucrt-x86_64-git" => "ucrt64",
            "mingw-w64-x86_64-git" => "mingw64",
            _ => return None,
        };
        Some(if fields.next().is_some() && fields.next().is_none() {
            Ok(runtime)
        } else {
            Err(io::Error::other("invalid Git installation package record"))
        })
    });
    let Some(runtime) = runtimes.next().transpose()? else {
        return Ok(wrapper.into());
    };
    if runtimes.next().is_some() {
        return Err(io::Error::other("ambiguous Git installation runtime"));
    }
    installed_file(&install.join(runtime).join("bin/git.exe"), repo)
}

fn installed_file(path: &Path, repo: &Path) -> io::Result<PathBuf> {
    let actual = path.canonicalize()?;
    if actual != path || actual.starts_with(repo) || !actual.is_file() {
        return Err(io::Error::other(
            "Git installation file is outside its expected location",
        ));
    }
    Ok(actual)
}

pub(super) fn ownership_refusal(mut stderr: impl Read) -> bool {
    // Git's English fatal prefix precedes the repository path. Keep only a
    // bounded diagnostic and return a category, never the path or Git advice.
    let mut prefix = Vec::new();
    let read = stderr.by_ref().take(4096).read_to_end(&mut prefix);
    // Drain later bytes without retaining or inspecting them. Closing a full
    // stderr pipe early could change Git's exit code on a long diagnostic.
    let _ = io::copy(&mut stderr, &mut io::sink());
    read.is_ok()
        && prefix
            .split(|byte| *byte == b'\n')
            .find(|line| line.starts_with(b"fatal: "))
            .is_some_and(|line| {
                line.starts_with(b"fatal: detected dubious ownership in repository at '")
            })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn file(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    #[test]
    fn classifies_only_gits_ownership_error_with_a_bounded_diagnostic() {
        let actual = b"warning: unrelated\nfatal: detected dubious ownership in repository at 'private path'\n";
        assert!(ownership_refusal(actual.as_slice()));
        assert!(!ownership_refusal(
            b"fatal: bad config containing dubious ownership".as_slice()
        ));
        assert!(!ownership_refusal(
            b"fatal: invalid path\nfatal: detected dubious ownership in repository at 'path'"
                .as_slice()
        ));
        let mut too_late = vec![b'x'; 4096];
        too_late.extend_from_slice(actual);
        assert!(!ownership_refusal(too_late.as_slice()));
    }

    #[test]
    fn selects_only_the_runtime_named_by_the_selected_installation() {
        let temporary = tempfile::tempdir().unwrap();
        let base = temporary.path().canonicalize().unwrap();
        let repo = base.join("workspace");
        fs::create_dir(&repo).unwrap();
        let install = base.join("Git with spaces");
        let cmd = install.join("cmd/git.exe");
        let bin = install.join("bin/git.exe");
        let receipt = install.join("etc/package-versions.txt");
        file(&cmd, "");
        file(&bin, "");
        assert_eq!(resolve(&cmd, &repo, false).unwrap(), cmd);
        file(&receipt, "mingw-w64-clang-aarch64-git-lfs 2.0-1\n");
        assert_eq!(resolve(&bin, &repo, false).unwrap(), bin);

        for (package, abi) in [
            ("mingw-w64-clang-aarch64-git", "clangarm64"),
            ("mingw-w64-ucrt-x86_64-git", "ucrt64"),
            ("mingw-w64-x86_64-git", "mingw64"),
        ] {
            let native = install.join(abi).join("bin/git.exe");
            file(&receipt, &format!("{package} 2.56.1.1-1\r\n"));
            let missing = resolve(&cmd, &repo, false).unwrap_err().to_string();
            assert!(missing.contains("Repair the installation or set AUTOREVIEW_GIT"));
            assert!(!missing.contains(install.to_string_lossy().as_ref()));
            assert_eq!(resolve(&cmd, &repo, true).unwrap(), cmd);
            file(&native, "");
            assert_eq!(resolve(&cmd, &repo, false).unwrap(), native);
            assert_eq!(resolve(&bin, &repo, false).unwrap(), native);
            assert_eq!(resolve(&native, &repo, false).unwrap(), native);
            assert!(resolve(&cmd, &install.join(abi), false).is_err());
        }
        file(
            &receipt,
            "mingw-w64-clang-aarch64-git 1\nmingw-w64-ucrt-x86_64-git 1\n",
        );
        assert!(resolve(&cmd, &repo, false).is_err());
        file(&receipt, "mingw-w64-clang-aarch64-git\n");
        assert!(resolve(&cmd, &repo, false).is_err());
        file(&receipt, &"x".repeat(65_537));
        assert!(resolve(&cmd, &repo, false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_relocated_receipts_and_runtime_binaries() {
        use std::os::unix::fs::symlink;
        let temporary = tempfile::tempdir().unwrap();
        let base = temporary.path().canonicalize().unwrap();
        let wrapper = base.join("cmd/git.exe");
        let repo = base.join("workspace");
        let receipt = base.join("etc/package-versions.txt");
        let native = base.join("clangarm64/bin/git.exe");
        file(&wrapper, "");
        file(&repo.join("foreign.exe"), "");
        file(&repo.join("foreign.txt"), "mingw-w64-clang-aarch64-git 1");
        fs::create_dir(base.join("etc")).unwrap();
        symlink(repo.join("foreign.txt"), &receipt).unwrap();
        assert!(resolve(&wrapper, &repo, false).is_err());
        fs::remove_file(&receipt).unwrap();
        file(&receipt, "mingw-w64-clang-aarch64-git 1");
        fs::create_dir_all(native.parent().unwrap()).unwrap();
        symlink(repo.join("foreign.exe"), &native).unwrap();
        assert!(resolve(&wrapper, &repo, false).is_err());
    }
}
