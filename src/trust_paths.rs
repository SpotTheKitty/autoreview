use std::env;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

const COMMON: [&str; 5] = [
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
];
const CODEX: &str = "CODEX_CA_CERTIFICATE";

pub fn owns(key: &str) -> bool {
    COMMON.contains(&key) || key == CODEX
}

pub fn environment(repo: &Path, codex_ca: bool) -> Vec<(&'static str, OsString)> {
    COMMON
        .into_iter()
        .chain(codex_ca.then_some(CODEX))
        .filter_map(|key| normalize(repo, key, &env::var_os(key)?).map(|value| (key, value)))
        .collect()
}

fn normalize(repo: &Path, key: &str, value: &OsStr) -> Option<OsString> {
    let external = |path: &Path| {
        if path.as_os_str().is_empty() {
            return None;
        }
        let mut parts = path.components();
        let path = match parts.next().and_then(|p| p.as_os_str().to_str()) {
            Some("~") => env::home_dir()?.join(parts.as_path()),
            Some(user) if user.starts_with('~') => user_home(&user[1..])?.join(parts.as_path()),
            _ => path.to_owned(),
        };
        let resolved = resolve(&std::path::absolute(path).ok()?, 40, None).ok()?;
        (!resolved.starts_with(repo)).then_some(resolved)
    };
    if key != "SSL_CERT_DIR" {
        return external(Path::new(value)).map(PathBuf::into_os_string);
    }
    // One unsafe list member omits the whole override. Reordering or dropping
    // individual entries would silently change which roots the vendor consults.
    let paths: Vec<_> = env::split_paths(value)
        .map(|path| {
            let dir = external(&path)?;
            match dir.read_dir() {
                Ok(entries) => {
                    // TLS libraries open individual entries and follow links in
                    // a CA directory. The reviewed tree must not control a hop.
                    for entry in entries {
                        let entry = entry.ok()?;
                        if entry.file_type().ok()?.is_symlink() {
                            let path = entry.path();
                            let target = path.metadata();
                            if target.as_ref().is_ok_and(|info| !info.is_file()) {
                                continue;
                            }
                            match resolve(&path, 40, Some(repo)) {
                                Ok(_) => (),
                                // An unreadable external entry cannot contribute a root.
                                // A missing target inside the reviewed tree can appear later.
                                Err(PathError::Unavailable) if target.is_err() => (),
                                Err(_) => return None,
                            }
                        }
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) => {}
                Err(_) => return None,
            }
            Some(dir)
        })
        .collect::<Option<_>>()?;
    env::join_paths(paths).ok()
}

#[cfg(unix)]
fn user_home(user: &str) -> Option<PathBuf> {
    Some(nix::unistd::User::from_name(user).ok()??.dir)
}

#[cfg(windows)]
fn user_home(user: &str) -> Option<PathBuf> {
    let home = env::home_dir()?;
    let current = env::var_os("USERNAME")?;
    if OsStr::new(user) == current.as_os_str() {
        Some(home)
    } else if home.file_name()? == current.as_os_str() {
        Some(home.parent()?.join(user))
    } else {
        None
    }
}

enum PathError {
    ReviewedTree,
    Unavailable,
}

fn resolve(path: &Path, links_left: usize, excluded: Option<&Path>) -> Result<PathBuf, PathError> {
    if excluded.is_none()
        && let Ok(resolved) = path.canonicalize()
    {
        return Ok(resolved);
    }
    // The released helper uses Path.resolve(strict=False). Keep missing tails
    // and apply ".." after resolving each link, even after a missing component.
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                resolved.push(name);
                if excluded.is_some_and(|root| resolved.starts_with(root)) {
                    return Err(PathError::ReviewedTree);
                }
                match resolved.symlink_metadata() {
                    Ok(info) if info.is_symlink() => {
                        let target = resolved
                            .parent()
                            .ok_or(PathError::Unavailable)?
                            .join(resolved.read_link().map_err(|_| PathError::Unavailable)?);
                        resolved = resolve(
                            &target,
                            links_left.checked_sub(1).ok_or(PathError::Unavailable)?,
                            excluded,
                        )?;
                    }
                    Ok(_) => {
                        resolved = resolved
                            .canonicalize()
                            .map_err(|_| PathError::Unavailable)?
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) => {}
                    Err(_) => return Err(PathError::Unavailable),
                }
                if excluded.is_some_and(|root| resolved.starts_with(root)) {
                    return Err(PathError::ReviewedTree);
                }
            }
            _ => resolved.push(component.as_os_str()),
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn admits_external_paths_and_rejects_the_entire_mixed_directory_list() {
        let fixture = tempfile::tempdir().unwrap();
        let base = fixture.path().canonicalize().unwrap();
        let repo = base.join("repo");
        fs::create_dir(&repo).unwrap();
        let cert = base.join("roots.pem");
        fs::write(&cert, b"fixture").unwrap();
        assert_eq!(
            normalize(
                &repo,
                "SSL_CERT_FILE",
                base.join("roots.pem/child/../../roots.pem").as_os_str()
            )
            .as_deref(),
            Some(cert.as_os_str())
        );
        assert_eq!(
            normalize(
                &repo,
                "SSL_CERT_FILE",
                base.join("missing/../roots.pem").as_os_str()
            )
            .as_deref(),
            Some(cert.as_os_str())
        );
        for key in COMMON
            .into_iter()
            .chain([CODEX])
            .filter(|key| *key != "SSL_CERT_DIR")
        {
            assert_eq!(
                normalize(&repo, key, repo.join("../roots.pem").as_os_str()).as_deref(),
                Some(cert.as_os_str())
            );
            assert_eq!(
                normalize(&repo, key, repo.join("missing.pem").as_os_str()),
                None
            );
        }
        let missing = base.join("new/roots");
        let external = env::join_paths([&missing, &base]).unwrap();
        assert_eq!(normalize(&repo, "SSL_CERT_DIR", &external), Some(external));
        for bad in [repo.as_path(), Path::new("")] {
            let mixed = env::join_paths([base.as_path(), bad]).unwrap();
            assert_eq!(normalize(&repo, "SSL_CERT_DIR", &mixed), None);
        }
        #[cfg(unix)]
        {
            let alias = base.join("alias");
            std::os::unix::fs::symlink(&repo, &alias).unwrap();
            assert_eq!(
                normalize(&repo, CODEX, alias.join("missing.pem").as_os_str()),
                None
            );
            let dangling = base.join("pending");
            std::os::unix::fs::symlink(&missing, &dangling).unwrap();
            assert_eq!(
                normalize(&repo, CODEX, dangling.as_os_str()).as_deref(),
                Some(missing.as_os_str())
            );
            let store = base.join("certs");
            fs::create_dir(&store).unwrap();
            std::os::unix::fs::symlink(&cert, store.join("external.pem")).unwrap();
            std::os::unix::fs::symlink(&missing, store.join("pending.pem")).unwrap();
            std::os::unix::fs::symlink("README", store.join("README")).unwrap();
            assert_eq!(
                normalize(&repo, "SSL_CERT_DIR", store.as_os_str()).as_deref(),
                Some(store.as_os_str())
            );
            std::os::unix::fs::symlink(&cert, repo.join("reference")).unwrap();
            std::os::unix::fs::symlink(repo.join("reference"), store.join("linked.pem")).unwrap();
            assert_eq!(normalize(&repo, "SSL_CERT_DIR", store.as_os_str()), None);
        }
    }
}
