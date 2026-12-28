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
        let resolved = resolve(&std::path::absolute(path).ok()?, 40)?;
        (!resolved.starts_with(repo)).then_some(resolved)
    };
    if key != "SSL_CERT_DIR" {
        return external(Path::new(value)).map(PathBuf::into_os_string);
    }
    // One unsafe list member omits the whole override. Reordering or dropping
    // individual entries would silently change which roots the vendor consults.
    let paths: Vec<_> = env::split_paths(value)
        .map(|path| external(&path))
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

fn resolve(path: &Path, links_left: usize) -> Option<PathBuf> {
    if let Ok(resolved) = path.canonicalize() {
        return Some(resolved);
    }
    // Keep a missing external bundle's resolved name so the CLI can report it.
    // Follow existing links before interpreting "..", including dangling links.
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                resolved.push(name);
                match resolved.canonicalize() {
                    Ok(actual) => resolved = actual,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Ok(target) = resolved.read_link() {
                            resolved = resolve(
                                &resolved.parent()?.join(target),
                                links_left.checked_sub(1)?,
                            )?;
                        }
                    }
                    Err(_) => return None,
                }
            }
            _ => resolved.push(component.as_os_str()),
        }
    }
    Some(resolved)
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
        }
    }
}
