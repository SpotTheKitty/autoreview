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
            Some(user) if user.starts_with('~') => user_home(&user[1..])?.join(parts.as_path()),
            _ => path.to_owned(),
        };
        let absolute = std::path::absolute(&path).ok()?;
        let resolved = resolve(&absolute, &mut Vec::new(), None).ok()?;
        if resolved.starts_with(repo) {
            return None;
        }
        #[cfg(windows)]
        let resolved = vendor_path(&path, resolved);
        Some(resolved)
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
                            match resolve(&entry.path(), &mut Vec::new(), Some(repo)) {
                                // A verified external cycle cannot supply a root.
                                // An unknown target can, so omit the list on inspection failure.
                                Ok(_) | Err(PathError::Cycle) => (),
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
    if user.is_empty() {
        env::home_dir()
    } else {
        Some(nix::unistd::User::from_name(user).ok()??.dir)
    }
}

#[cfg(windows)]
fn user_home(user: &str) -> Option<PathBuf> {
    let home = env::var_os("USERPROFILE").map(PathBuf::from).or_else(|| {
        Some(
            PathBuf::from(env::var_os("HOMEDRIVE").unwrap_or_default())
                .join(env::var_os("HOMEPATH")?),
        )
    })?;
    if user.is_empty() {
        return Some(home);
    }
    let current = env::var_os("USERNAME")?;
    if OsStr::new(user) == current.as_os_str() {
        Some(home)
    } else if home.file_name()? == current.as_os_str() {
        Some(home.parent()?.join(user))
    } else {
        None
    }
}

#[cfg(windows)]
fn vendor_path(selector: &Path, resolved: PathBuf) -> PathBuf {
    if matches!(selector.components().next(), Some(Component::Prefix(p)) if p.kind().is_verbatim())
    {
        return resolved;
    }
    // Several TLS clients join a hash filename with a forward slash. Keep
    // the DOS or UNC spelling when it names the checked path, including missing tails.
    let plain = crate::spool::windows_path(&resolved);
    if plain == resolved || !std::path::absolute(&plain).is_ok_and(|p| p == plain) {
        return resolved;
    }
    // Missing-tail reconstruction cannot establish the identity of an existing
    // file. For genuinely missing paths the tagged helper compares native errors.
    let equivalent = match plain.canonicalize() {
        Ok(path) => path == resolved,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            resolved
                .canonicalize()
                .is_err_and(|other| other.raw_os_error() == e.raw_os_error())
        }
        Err(_) => false,
    };
    if equivalent { plain } else { resolved }
}

enum PathError {
    Cycle,
    ReviewedTree,
    Unavailable,
}

fn resolve(
    path: &Path,
    links: &mut Vec<PathBuf>,
    excluded: Option<&Path>,
) -> Result<PathBuf, PathError> {
    if excluded.is_none() {
        if let Ok(resolved) = path.canonicalize() {
            return Ok(resolved);
        }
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
                        if links.contains(&resolved) {
                            return Err(PathError::Cycle);
                        }
                        if links.len() >= 40 {
                            return Err(PathError::Unavailable);
                        }
                        links.push(resolved);
                        let next = resolve(&target, links, excluded);
                        links.pop();
                        resolved = next?;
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
            let other_dir = base.join("other");
            fs::create_dir(&other_dir).unwrap();
            let dir_link = store.join("other-dir");
            std::os::unix::fs::symlink(&other_dir, &dir_link).unwrap();
            assert_eq!(
                normalize(&repo, "SSL_CERT_DIR", store.as_os_str()).as_deref(),
                Some(store.as_os_str())
            );
            fs::remove_file(&dir_link).unwrap();
            std::os::unix::fs::symlink(&repo, &dir_link).unwrap();
            assert_eq!(normalize(&repo, "SSL_CERT_DIR", store.as_os_str()), None);
            fs::remove_file(dir_link).unwrap();

            use std::os::unix::fs::PermissionsExt;
            let hidden_link = store.join("uninspectable");
            std::os::unix::fs::symlink(other_dir.join("entry"), &hidden_link).unwrap();
            fs::set_permissions(&other_dir, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::symlink_metadata(other_dir.join("entry"))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
            {
                assert_eq!(normalize(&repo, "SSL_CERT_DIR", store.as_os_str()), None);
            }
            fs::set_permissions(&other_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::remove_file(hidden_link).unwrap();
            std::os::unix::fs::symlink(&cert, repo.join("reference")).unwrap();
            std::os::unix::fs::symlink(repo.join("reference"), store.join("linked.pem")).unwrap();
            assert_eq!(normalize(&repo, "SSL_CERT_DIR", store.as_os_str()), None);
        }
        #[cfg(windows)]
        {
            let plain = crate::spool::windows_path(&base);
            assert_ne!(
                plain, base,
                "fixture needs an ordinary Windows drive or UNC path"
            );
            let plain_cert = plain.join("roots.pem");
            let literal_dot = base.join("roots.pem.");
            fs::write(&literal_dot, b"literal trailing period").unwrap();
            assert_eq!(vendor_path(&plain_cert, literal_dot.clone()), literal_dot);
            assert_eq!(
                normalize(&repo, CODEX, plain_cert.as_os_str()).as_deref(),
                Some(plain_cert.as_os_str())
            );
            assert_eq!(
                normalize(&repo, "SSL_CERT_DIR", plain.as_os_str()).as_deref(),
                Some(plain.as_os_str())
            );
            assert_eq!(
                normalize(&repo, CODEX, plain.join("repo/missing.pem").as_os_str()),
                None
            );
        }
    }
}
