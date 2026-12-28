use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::spool::{Spool, TextKind};
use sha1::{Digest, Sha1};
use sha2::Sha256;
#[path = "compressed.rs"]
mod compressed;
pub(crate) use compressed::binary_paths;
#[path = "tabular.rs"]
mod tabular;
#[path = "text_blob.rs"]
mod text_blob;
pub(crate) use text_blob::segments;
#[cfg(any(windows, test))]
#[path = "windows_guest_git.rs"]
mod windows_guest_git;

pub struct BranchCapture<'a> {
    pub signal: &'a std::sync::atomic::AtomicUsize,
    pub escape_non_utf8: bool,
    pub review_deleted_images: bool,
}

#[derive(Clone)]
enum GitHome {
    Operator(Option<PathBuf>),
    Guest(std::sync::Arc<GuestGit>),
}

struct GuestGit {
    _storage: tempfile::TempDir,
    home: PathBuf,
    init_template: String,
}

impl GitHome {
    fn guest(temp: &Path) -> io::Result<Self> {
        use std::io::Write;
        let mut builder = tempfile::Builder::new();
        builder.prefix("autoreview-guest-git-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let storage = builder.tempdir_in(temp)?;
        let home = storage.path().join("home");
        let template = storage.path().join("git-template");
        std::fs::create_dir(&home)?;
        std::fs::create_dir(&template)?;
        // Git initializes refs and objects after copying its template. A fixed
        // HEAD avoids the initial ref transaction that fails in Windows MXC.
        std::fs::File::create_new(template.join("HEAD"))?.write_all(b"ref: refs/heads/main\n")?;
        let template = template
            .to_str()
            .ok_or_else(|| io::Error::other("non-UTF-8 Git template path"))?;
        Ok(Self::Guest(std::sync::Arc::new(GuestGit {
            init_template: format!("--template={template}"),
            home,
            _storage: storage,
        })))
    }

    fn path(&self) -> Option<&Path> {
        match self {
            Self::Operator(path) => path.as_deref(),
            Self::Guest(guest) => Some(&guest.home),
        }
    }
}

#[derive(Clone)]
pub struct Repository {
    pub root: PathBuf,
    git: PathBuf,
    home: GitHome,
    pub path: OsString,
}

fn bounded_metadata(input: std::process::ChildStdout, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other(
            "Git output exceeds the native metadata limit",
        ));
    }
    Ok(bytes)
}

fn read_command<T>(
    mut cmd: Command,
    args: &[&str],
    consume: impl FnOnce(std::process::ChildStdout) -> io::Result<T>,
) -> io::Result<T> {
    let mut child = cmd.args(args).stdout(Stdio::piped()).spawn()?;
    // Only the Windows stream guest pipes repository identity diagnostics.
    // Read concurrently so a full diagnostic pipe cannot stall stdout.
    #[cfg(any(windows, test))]
    let diagnostic = if let Some(stderr) = child.stderr.take() {
        let (send, category) = std::sync::mpsc::sync_channel(1);
        match std::thread::Builder::new().spawn(move || {
            let _ = send.send(windows_guest_git::ownership_refusal(stderr));
        }) {
            Ok(_) => Some(category),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    } else {
        None
    };
    let result = consume(child.stdout.take().unwrap());
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let value = result?;
    #[cfg(any(windows, test))]
    // A descendant retaining stderr must not hold a finished, failed
    // review open. If classification is unavailable, keep Git's exit status.
    if status.code() == Some(128)
        && diagnostic.is_some_and(|category| {
            category
                .recv_timeout(std::time::Duration::from_secs(1))
                .unwrap_or(false)
        })
    {
        return Err(io::Error::other(
            "Git refused repository ownership. Run Auto Review as the checkout owner or provide a checkout owned by the Windows guest.",
        ));
    }
    if !status.success() {
        return Err(io::Error::other(format!(
            "git {} failed ({status})",
            args[0]
        )));
    }
    Ok(value)
}

pub(crate) struct FrozenDiff<'a> {
    repo: &'a Repository,
    flags: Vec<OsString>,
    private_index: Option<tempfile::TempDir>,
}

impl<'a> FrozenDiff<'a> {
    pub(crate) fn new(repo: &'a Repository, commit: &str) -> io::Result<Self> {
        let flag = format!("--attr-source={commit}");
        if repo.read(&[&flag, "version"], 256).is_ok() {
            return Ok(Self {
                repo,
                flags: vec![flag.into()],
                private_index: None,
            });
        }
        // Git before 2.43 reads missing worktree attributes from its index.
        // Give it the reviewed tree's index and an empty worktree. The source
        // index, its locks and its configured hooks must remain untouched.
        let storage = tempfile::tempdir_in(crate::spool::temp_root(&repo.root)?)?;
        let work = storage.path().join("work");
        std::fs::create_dir(&work)?;
        let git = String::from_utf8(repo.read(&["rev-parse", "--absolute-git-dir"], 32768)?)
            .map_err(io::Error::other)?;
        let flags = vec![
            "--git-dir".into(),
            git.trim_end_matches(['\r', '\n']).into(),
            "--work-tree".into(),
            work.as_os_str().into(),
            "-c".into(),
            format!("core.hooksPath={}", work.display()).into(),
        ];
        let view = Self {
            repo,
            flags,
            private_index: Some(storage),
        };
        view.stream(&["read-tree", commit], |mut input| {
            io::copy(&mut input, &mut io::sink())
        })?;
        Ok(view)
    }

    pub(crate) fn tree_diff<T>(
        &self,
        base: Option<&str>,
        head: &str,
        format: &[&str],
        path: Option<&str>,
        consume: impl FnOnce(std::process::ChildStdout) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut args = vec![
            "-c",
            "diff.suppressBlankEmpty=false",
            "diff-tree",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--no-color",
            "--no-abbrev",
            "--submodule=short",
            "--ignore-submodules=none",
            "--root",
            "--no-commit-id",
            "-r",
        ];
        args.extend_from_slice(format);
        args.push("--end-of-options");
        args.extend(base);
        args.push(head);
        if let Some(path) = path {
            args.extend(["--", path]);
        }
        self.stream(&args, consume)
    }

    fn stream<T>(
        &self,
        args: &[&str],
        consume: impl FnOnce(std::process::ChildStdout) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut cmd = self.repo.git_command();
        cmd.args(&self.flags);
        if let Some(storage) = &self.private_index {
            cmd.env("GIT_INDEX_FILE", storage.path().join("index"));
            cmd.current_dir(storage.path().join("work"));
        }
        read_command(cmd, args, consume)
    }
}

enum WorkingSource {
    File(std::fs::File, std::fs::Metadata),
    Link(PathBuf),
    Absent,
}

pub struct Candidate {
    pub commit: String,
    pub parent: Option<String>,
    pub local_counts: Option<crate::local::ChangeCounts>,
    pub paths: BTreeSet<String>,
    pub omitted: (usize, usize),
    pub evidence: Spool,
    pub files: Vec<crate::plan::FileSpan>,
    pub images: crate::images::Images,
    pub gitlink_manifest: Option<Spool>,
    pub single_line_paths: BTreeSet<String>,
    pub mixed: BTreeMap<String, crate::local::Record>,
}

impl Candidate {
    /// v1 assignment manifests name the released branch diff, including the
    /// operator's base label and Git's diffstat. Projected evidence has its own
    /// digest and cannot use the identity of the original raw patch.
    pub fn plain_branch_identity(
        &self,
        repo: &Repository,
        base_label: &str,
        signal: &std::sync::atomic::AtomicUsize,
    ) -> io::Result<Option<serde_json::Value>> {
        if self.omitted != (0, 0) || self.files.iter().any(|file| file.projected_binary) {
            return Ok(None);
        }
        let base = self
            .parent
            .as_deref()
            .ok_or_else(|| io::Error::other("missing branch merge base"))?;
        let frozen = FrozenDiff::new(repo, &self.commit)?;
        let mut digest = Sha256::new();
        digest.update(format!("# Branch Diff\n\nbase: {base_label}\n\n"));
        let feed = |hash: &mut Sha256, input: &mut dyn Read| -> io::Result<()> {
            let mut block = [0_u8; 64 * 1024];
            loop {
                if signal.load(std::sync::atomic::Ordering::Relaxed) != 0 {
                    return Err(io::Error::other("branch identity capture interrupted"));
                }
                let n = input.read(&mut block)?;
                if n == 0 {
                    return Ok(());
                }
                hash.update(&block[..n]);
            }
        };
        // Hash Git's byte stream directly so large diffs need no second spool.
        for format in ["--stat", "--patch"] {
            frozen.tree_diff(Some(base), &self.commit, &[format], None, |mut input| {
                feed(&mut digest, &mut input)
            })?;
            if format == "--stat" {
                digest.update(b"\n\n");
            }
        }
        if let Some(manifest) = &self.gitlink_manifest {
            digest.update(b"\n\n");
            let mut source = manifest.reader()?;
            source.rewind()?;
            feed(&mut digest, &mut source)?;
        }
        Ok(Some(
            serde_json::json!({"base":base, "head":self.commit, "bundle_sha256":hex::encode(digest.finalize())}),
        ))
    }
}

pub fn executable(name: &Path, path: &std::ffi::OsStr, repo: &Path) -> io::Result<PathBuf> {
    let candidates = if name.is_absolute() {
        vec![name.to_owned()]
    } else if name.components().count() == 1 {
        env::split_paths(path).map(|dir| dir.join(name)).collect()
    } else {
        return Err(io::Error::other(
            "expected an executable name or absolute path",
        ));
    };
    for mut file in candidates {
        if cfg!(windows) && file.extension().is_none() {
            file.set_extension("exe");
        }
        if file.is_absolute()
            && !file.starts_with(repo)
            && let Ok(real) = file.canonicalize()
            && real.is_file()
            && !real.starts_with(repo)
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if real.metadata()?.permissions().mode() & 0o111 == 0 {
                    continue;
                }
            }
            return Ok(real);
        }
    }
    Err(io::Error::other(
        "could not resolve an executable outside the reviewed repository",
    ))
}

impl Repository {
    pub fn open_stream_guest(cwd: &Path) -> io::Result<Self> {
        Self::open_at(cwd, cfg!(windows))
    }

    pub fn open(cwd: &Path) -> io::Result<Self> {
        Self::open_at(cwd, false)
    }

    fn open_at(cwd: &Path, isolated: bool) -> io::Result<Self> {
        let cwd = cwd.canonicalize()?;
        let root = cwd
            .ancestors()
            .find(|p| p.join(".git").exists())
            .ok_or_else(|| io::Error::other("run in a Git working tree"))?;
        Self::resolve(root, &[], isolated)
    }

    pub(crate) fn from_root(root: &Path, exclude: &[PathBuf]) -> io::Result<Self> {
        Self::resolve(root, exclude, false)
    }

    fn resolve(root: &Path, exclude: &[PathBuf], isolated: bool) -> io::Result<Self> {
        // Snapshot and external-path checks compare canonical identities. A fixture root
        // can arrive with the shorter DOS spelling used to launch Git on Windows.
        let root = root.canonicalize()?;
        let external =
            |path: &Path| !path.starts_with(&root) && !exclude.iter().any(|p| path.starts_with(p));
        let dirs: Vec<_> = env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .filter(|p| p.is_absolute() && external(p))
            .filter_map(|p| p.canonicalize().ok())
            .filter(|p| external(p))
            .collect();
        let path = env::join_paths(dirs).map_err(io::Error::other)?;
        let requested = env::var_os("AUTOREVIEW_GIT").unwrap_or_else(|| "git".into());
        let git = executable(Path::new(&requested), &path, &root)?;
        if !external(&git) {
            return Err(io::Error::other(
                "fixture Git resolves inside an operator checkout",
            ));
        }
        let mut repo = Self {
            root,
            git,
            path,
            home: GitHome::Operator(None),
        };
        if isolated {
            #[cfg(windows)]
            {
                repo.git = windows_guest_git::resolve(
                    &repo.git,
                    &repo.root,
                    env::var_os("AUTOREVIEW_GIT").is_some(),
                )?;
            }
            // MXC supplies a writable command temp directory, not an operator
            // profile. Keep this Git home alive through nested reads and revalidation.
            repo.home = GitHome::guest(&crate::spool::temp_root(&repo.root)?)?;
            return Ok(repo);
        }
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(env::home_dir);
        repo.home = GitHome::Operator(home.filter(|p| repo.require_external(p).is_ok()));
        if let Some(home) = repo.home.path() {
            for name in [".config/git/attributes", ".config/git/ignore"] {
                repo.require_external(&home.join(name))?;
            }
        }
        Ok(repo)
    }

    pub(crate) fn read(&self, args: &[&str], limit: usize) -> io::Result<Vec<u8>> {
        self.read_with_home(args, limit, None)
    }

    pub(crate) fn private_init_template(&self) -> &str {
        match &self.home {
            GitHome::Operator(_) => "--template=",
            GitHome::Guest(guest) => &guest.init_template,
        }
    }

    fn read_with_home(
        &self,
        args: &[&str],
        limit: usize,
        home: Option<&Path>,
    ) -> io::Result<Vec<u8>> {
        self.stream(args, home, |input| bounded_metadata(input, limit))
    }

    fn git_environment(&self, cmd: &mut Command) {
        cmd.env_clear().env("PATH", &self.path);
        for key in ["SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR"] {
            if let Some(v) = env::var_os(key) {
                cmd.env(key, v);
            }
        }
        let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
        cmd.env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null)
            .env("GIT_GRAFT_FILE", null)
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("LC_ALL", "C");
    }

    pub fn branch_base(&self, signal: &std::sync::atomic::AtomicUsize) -> io::Result<String> {
        // An isolated guest has no operator GitHub profile for PR discovery.
        if matches!(self.home, GitHome::Guest(_)) {
            return Ok("origin/main".into());
        }
        let Ok(gh) = executable(Path::new("gh"), &self.path, &self.root) else {
            return Ok("origin/main".into());
        };
        let mut cmd = Command::new(gh);
        self.git_environment(&mut cmd);
        let git_dir = self.git.parent().unwrap();
        let path = env::join_paths(
            std::iter::once(git_dir.to_owned()).chain(env::split_paths(&self.path)),
        )
        .map_err(io::Error::other)?;
        // gh resolves Git by name; its first executable must be the approved
        // Git, including when the operator selected AUTOREVIEW_GIT explicitly.
        let first = env::split_paths(&path)
            .map(|p| p.join(if cfg!(windows) { "git.exe" } else { "git" }))
            .find(|p| p.is_file());
        if first.as_ref().and_then(|p| p.canonicalize().ok()).as_ref() != Some(&self.git) {
            return Err(io::Error::other(
                "PR-base discovery cannot select the approved Git; pass --base explicitly",
            ));
        }
        cmd.current_dir(&self.root)
            .env("PATH", path)
            .env("NoDefaultCurrentDirectoryInExePath", "1")
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        for (i, (key, value)) in [
            ("core.fsmonitor", "false"),
            ("core.pager", "cat"),
            ("diff.external", ""),
            ("diff.renames", "false"),
        ]
        .iter()
        .enumerate()
        {
            cmd.env(format!("GIT_CONFIG_KEY_{i}"), key)
                .env(format!("GIT_CONFIG_VALUE_{i}"), value);
        }
        cmd.env("GIT_CONFIG_COUNT", "4");
        let home = self.config_home()?;
        cmd.env("HOME", &home);
        for key in [
            "USERPROFILE",
            "APPDATA",
            "XDG_CONFIG_HOME",
            "GH_CONFIG_DIR",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
        ] {
            if let Some(value) = env::var_os(key).filter(|v| !v.is_empty()) {
                if key == "SSL_CERT_DIR" {
                    for p in env::split_paths(&value) {
                        self.require_external(&p)?;
                    }
                } else {
                    self.require_external(Path::new(&value))?;
                }
                cmd.env(key, value);
            }
        }
        let config = env::var_os("GH_CONFIG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                env::var_os("XDG_CONFIG_HOME")
                    .filter(|v| !v.is_empty())
                    .map(|v| PathBuf::from(v).join("gh"))
            })
            .or_else(|| {
                if cfg!(windows) {
                    env::var_os("APPDATA").map(|p| PathBuf::from(p).join("GitHub CLI"))
                } else {
                    None
                }
            })
            .unwrap_or_else(|| home.join(".config/gh"));
        for p in [
            &config,
            &config.join("hosts.yml"),
            &config.join("config.yml"),
        ] {
            self.require_external(p)?;
        }
        cmd.env("GH_CONFIG_DIR", config);
        for key in [
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "GH_ENTERPRISE_TOKEN",
            "GITHUB_ENTERPRISE_TOKEN",
            "GH_HOST",
            "NO_PROXY",
            "no_proxy",
            "ALL_PROXY",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "all_proxy",
            "http_proxy",
            "https_proxy",
        ] {
            if let Some(value) = env::var_os(key) {
                cmd.env(key, value);
            }
        }
        cmd.args([
            "pr",
            "view",
            "--json",
            "baseRefName",
            "--jq",
            ".baseRefName",
        ]);
        let runtime = tempfile::tempdir_in(crate::spool::temp_root(&self.root)?)?;
        let base = crate::reviewer::discovered_base(cmd, runtime.path(), signal)?;
        Ok(base.map_or_else(|| "origin/main".into(), |name| format!("origin/{name}")))
    }

    pub(crate) fn git_command(&self) -> Command {
        let mut cmd = Command::new(&self.git);
        self.git_environment(&mut cmd);
        if let Some(home) = self.home.path() {
            // Repository includes and Git's default attributes/ignore use HOME.
            // The original global and system configs stay disabled for diffs.
            cmd.env("HOME", home);
        }
        cmd.current_dir(&self.root)
            .args([
                "--no-pager",
                "--no-replace-objects",
                "--literal-pathspecs",
                "-c",
                "core.fsmonitor=false",
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }

    pub(crate) fn stream<T>(
        &self,
        args: &[&str],
        home: Option<&Path>,
        consume: impl FnOnce(std::process::ChildStdout) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut cmd = self.git_command();
        #[cfg(any(windows, test))]
        if matches!(self.home, GitHome::Guest(_))
            && matches!(
                args,
                ["symbolic-ref", "-q", "HEAD"] | ["rev-parse", "--show-toplevel"]
            )
        {
            cmd.stderr(Stdio::piped());
        }
        if let Some(home) = home {
            // Only scalar config queries get the caller's config. Git operations
            // that read paths or run diff never receive global commands or drivers.
            cmd.env("HOME", home).env_remove("GIT_CONFIG_GLOBAL");
            for key in ["GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME"] {
                if let Some(raw) = env::var_os(key).filter(|v| !v.is_empty()) {
                    let p = PathBuf::from(raw);
                    self.require_external(&p)?;
                    cmd.env(key, p);
                }
            }
        }
        read_command(cmd, args, consume)
    }

    pub(crate) fn require_external(&self, p: &Path) -> io::Result<()> {
        if !p.is_absolute()
            || p.starts_with(&self.root)
            || p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(io::Error::other(
                "config source must be outside the reviewed repository",
            ));
        }
        let parent = p
            .ancestors()
            .find(|part| part.exists())
            .ok_or_else(|| io::Error::other("Git config source cannot be resolved"))?;
        if parent.canonicalize()?.starts_with(&self.root) {
            return Err(io::Error::other(
                "config source resolves inside the repository",
            ));
        }
        Ok(())
    }

    fn config_home(&self) -> io::Result<PathBuf> {
        let home =
            self.home.path().map(Path::to_owned).ok_or_else(|| {
                io::Error::other("cannot establish the operator's Git config home")
            })?;
        self.global_config_files(&home)?;
        Ok(home)
    }

    fn global_config_files(&self, home: &Path) -> io::Result<Vec<PathBuf>> {
        let sources = if let Some(path) = env::var_os("GIT_CONFIG_GLOBAL").filter(|p| !p.is_empty())
        {
            vec![PathBuf::from(path)]
        } else {
            let xdg = env::var_os("XDG_CONFIG_HOME")
                .filter(|p| !p.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config"));
            vec![home.join(".gitconfig"), xdg.join("git/config")]
        };
        for source in &sources {
            self.require_external(source)?;
        }
        Ok(sources)
    }

    pub(crate) fn projected_autocrlf(&self) -> io::Result<Option<&'static str>> {
        if matches!(self.home, GitHome::Guest(_)) {
            return Ok(None);
        }
        let home = self
            .home
            .path()
            .ok_or_else(|| io::Error::other("cannot establish the operator's Git config home"))?;
        let sources = self.global_config_files(home)?;
        // The released diff/status launcher supplies a command-scope scalar only
        // when an external config file exists. Git propagates it into submodules.
        if env::var_os("GIT_CONFIG_GLOBAL").is_some_and(|p| p.is_empty())
            || !sources.iter().any(|p| p.is_file())
            || sources.iter().any(|p| p.exists() && !p.is_file())
        {
            return Ok(None);
        }
        self.autocrlf(Some(home))
    }

    pub(crate) fn autocrlf(&self, home: Option<&Path>) -> io::Result<Option<&'static str>> {
        let raw = self.read_with_home(
            &[
                "config",
                "--includes",
                "--null",
                "--show-scope",
                "--type=bool-or-str",
                "--default",
                "false",
                "--get",
                "core.autocrlf",
            ],
            64,
            home,
        )?;
        // The default is the only command-scope value in this scalar-only query.
        // An explicitly configured false must override a nested repository's true.
        if raw == b"command\0false\0" {
            return Ok(None);
        }
        let value = raw.splitn(2, |b| *b == 0).nth(1);
        match value {
            Some(b"true\0") => Ok(Some("true")),
            Some(b"false\0") => Ok(Some("false")),
            Some(b"input\0") => Ok(Some("input")),
            _ => Err(io::Error::other("invalid Git line-ending configuration")),
        }
    }

    fn index_metadata(
        &self,
        args: &[&str],
        limit: usize,
        index: Option<&Path>,
    ) -> io::Result<Vec<u8>> {
        let mut cmd = self.git_command();
        if let Some(path) = index {
            cmd.env("GIT_INDEX_FILE", path);
        }
        read_command(cmd, args, |input| bounded_metadata(input, limit))
    }

    fn operator_excludes(&self) -> io::Result<Option<PathBuf>> {
        if matches!(self.home, GitHome::Guest(_)) {
            return Ok(None);
        }
        let home = self
            .home
            .path()
            .ok_or_else(|| io::Error::other("missing operator home for Git excludes"))?;
        self.require_external(&home.join(".gitconfig"))?;
        self.require_external(&home.join(".config/git/config"))?;
        // Ignore discovery follows the released helper’s HOME-default config.
        // Only core.autocrlf consults explicit caller XDG/GIT_CONFIG_GLOBAL overrides.
        let mut config = self.git_command();
        config.env_remove("GIT_CONFIG_GLOBAL");
        let raw = String::from_utf8(read_command(
            config,
            &[
                "config",
                "--global",
                "--path",
                "--default",
                "",
                "--get",
                "core.excludesFile",
            ],
            |input| bounded_metadata(input, 32768),
        )?)
        .map_err(io::Error::other)?;
        let raw = raw.trim_end_matches(['\r', '\n']);
        let ignore = if raw.is_empty() {
            home.join(".config/git/ignore")
        } else {
            home.join(raw)
        };
        self.require_external(&ignore)?;
        if ignore.try_exists()? {
            if !ignore.is_file() {
                return Err(io::Error::other("invalid global excludes file"));
            }
            return Ok(Some(ignore));
        }
        Ok(None)
    }

    pub(crate) fn files(
        &self,
        cached: bool,
        limit: usize,
        index: Option<&Path>,
    ) -> io::Result<crate::worktree::Files> {
        let mut args = Vec::new();
        let policy;
        if let Some(ignore) = self.operator_excludes()? {
            policy = format!(
                "core.excludesFile={}",
                ignore
                    .to_str()
                    .ok_or_else(|| io::Error::other("non-UTF-8 global excludes path"))?
            );
            args.extend(["-c", &policy]);
        }
        args.push("ls-files");
        if cached {
            args.push("--cached");
        }
        args.extend(["--others", "--exclude-standard", "-z"]);
        crate::worktree::Files::from_git(self, self.index_metadata(&args, limit, index)?)
    }

    pub(crate) fn open_working_file(
        &self,
        rel: &str,
    ) -> io::Result<Option<(std::fs::File, std::fs::Metadata)>> {
        match self.working_source(rel)? {
            WorkingSource::File(handle, meta) => Ok(Some((handle, meta))),
            WorkingSource::Absent => Ok(None),
            WorkingSource::Link(_) => Err(io::Error::other(
                "source requires a regular working-tree file",
            )),
        }
    }

    fn working_source(&self, rel: &str) -> io::Result<WorkingSource> {
        let file = self.root.join(rel);
        match file.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(WorkingSource::Absent);
            }
            Err(e) => return Err(e),
            Ok(meta) if meta.file_type().is_symlink() => {
                let parent = file
                    .parent()
                    .ok_or_else(|| io::Error::other("missing source parent"))?;
                if parent.canonicalize()? != parent {
                    return Err(io::Error::other("linked source ancestor"));
                }
                return std::fs::read_link(file).map(WorkingSource::Link);
            }
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(io::Error::other(
                    "source snapshot requires regular working-tree files",
                ));
            }
            Ok(_) => (),
        }
        if file.canonicalize()? != file {
            return Err(io::Error::other(
                "source snapshot requires an unlinked path",
            ));
        }
        let mut open = std::fs::OpenOptions::new();
        open.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open.custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            );
        }
        let handle = open.open(file)?;
        let meta = handle.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("source changed during capture"));
        }
        Ok(WorkingSource::File(handle, meta))
    }

    pub(crate) fn nested_link(&self, rel: &str) -> io::Result<Option<Self>> {
        let root = self.root.join(rel);
        if root.canonicalize()? != root {
            return Err(io::Error::other("linked submodule directory"));
        }
        let control = root.join(".git");
        let meta = match control.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !(meta.is_dir() || meta.is_file()) || control.canonicalize()? != control {
            return Err(io::Error::other("invalid submodule Git control path"));
        }
        // Reuse the superproject's trusted executable and PATH. A nested
        // core.worktree setting must not redirect capture beyond this path.
        let nested = Self {
            root,
            git: self.git.clone(),
            home: self.home.clone(),
            path: self.path.clone(),
        };
        let top = nested.read(&["rev-parse", "--show-toplevel"], 32768)?;
        let top = std::str::from_utf8(&top)
            .map_err(io::Error::other)?
            .trim_end_matches(['\r', '\n']);
        if Path::new(top).canonicalize()? != nested.root {
            return Err(io::Error::other(
                "submodule working tree differs from its tracked path",
            ));
        }
        Ok(Some(nested))
    }

    pub fn snapshot(
        &self,
        signal: &std::sync::atomic::AtomicUsize,
        local: bool,
    ) -> io::Result<Vec<u8>> {
        let cancelled = || {
            if signal.load(std::sync::atomic::Ordering::Acquire) != 0 {
                Err(io::Error::other("interrupted"))
            } else {
                Ok(())
            }
        };
        cancelled()?;
        let mut state = Sha256::new();
        let head = self.head_state()?;
        state.update(&head);
        let view = local
            .then(|| crate::local::snapshot_index(self, &head))
            .transpose()?;
        let path = view.as_ref().map(|dir| dir.path().join("index"));
        let index =
            self.index_metadata(&["ls-files", "--stage", "-z"], 16_000_000, path.as_deref())?;
        state.update((index.len() as u64).to_le_bytes());
        state.update(&index);
        let links = crate::gitlink::index_paths(&index)?;
        let files = self.files(true, 16_000_000, path.as_deref())?;
        state.update(files.boundaries);
        for raw in files.paths.split(|b| *b == 0).filter(|v| !v.is_empty()) {
            cancelled()?;
            let rel = std::str::from_utf8(raw).map_err(io::Error::other)?;
            if Path::new(rel)
                .components()
                .any(|p| !matches!(p, std::path::Component::Normal(_)))
            {
                return Err(io::Error::other("invalid working-tree snapshot path"));
            }
            state.update((raw.len() as u64).to_le_bytes());
            state.update(raw);
            if links.contains(raw) {
                let path = self.root.join(rel);
                if let Ok(meta) = path.symlink_metadata()
                    && meta.is_dir()
                {
                    state.update(b"gitlink-directory");
                    if let Some(nested) = self.nested_link(rel)? {
                        state.update(nested.snapshot(signal, local)?);
                    } else {
                        state.update(b"uninitialized");
                        state.update(meta.len().to_le_bytes());
                    }
                    continue;
                }
            }
            let (handle, meta) = match self.working_source(rel)? {
                WorkingSource::Absent => {
                    state.update(b"absent");
                    continue;
                }
                WorkingSource::Link(target) => {
                    // Preserve the link spelling. A target's contents may be
                    // outside the checkout and never belong to this snapshot.
                    let bytes = target.as_os_str().as_encoded_bytes();
                    state.update(b"link");
                    state.update((bytes.len() as u64).to_le_bytes());
                    state.update(bytes);
                    continue;
                }
                WorkingSource::File(handle, meta) => (handle, meta),
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                state.update(meta.permissions().mode().to_le_bytes());
            }
            state.update(b"file");
            let checked = CancelReader {
                inner: handle,
                check: &cancelled,
            };
            let (len, digest) = crate::capture::hash_stream(checked, |_| {})?;
            if len != meta.len() {
                return Err(io::Error::other("working file size changed during capture"));
            }
            state.update(len.to_le_bytes());
            state.update(digest);
        }
        Ok(state.finalize().to_vec())
    }

    pub fn head_state(&self) -> io::Result<String> {
        if let Ok(oid) = self.pin("HEAD") {
            return Ok(oid);
        }
        let bytes = self.read(&["symbolic-ref", "-q", "HEAD"], 32768)?;
        let name = std::str::from_utf8(&bytes)
            .map_err(io::Error::other)?
            .trim_end_matches(['\r', '\n']);
        if !name.starts_with("refs/") || name.bytes().any(|b| b.is_ascii_control()) {
            return Err(io::Error::other("invalid symbolic HEAD"));
        }
        // A missing object or a broken existing ref is not an empty branch.
        // Bind the full symbolic ref so switching unborn branches invalidates
        // the source even if their index and working files are identical.
        let status = self
            .git_command()
            .args(["show-ref", "--verify", "--quiet", name])
            .stdout(Stdio::null())
            .status()?;
        if status.code() != Some(1) {
            return Err(io::Error::other("cannot verify unborn HEAD"));
        }
        Ok(format!("unborn:{name}"))
    }

    pub fn pin(&self, revision: &str) -> io::Result<String> {
        if revision.is_empty()
            || revision.starts_with('-')
            || revision.contains(':')
            || revision.chars().any(char::is_whitespace)
        {
            return Err(io::Error::other("invalid commit revision"));
        }
        let bytes = self.read(
            &[
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{revision}^{{commit}}"),
            ],
            66,
        )?;
        let oid = std::str::from_utf8(&bytes)
            .map_err(io::Error::other)?
            .trim_end();
        if !oid_ok(oid) {
            return Err(io::Error::other("invalid Git commit identity"));
        }
        Ok(oid.to_owned())
    }

    pub fn capture(&self, revision: &str, limit: usize) -> io::Result<Candidate> {
        let commit = self.pin(revision)?;
        let bytes = self.read(&["cat-file", "commit", &commit], 4_000_000)?;
        verify_object("commit", &bytes, &commit)?;
        let mut headers = bytes.split(|&b| b == b'\n');
        let tree = headers
            .next()
            .and_then(|s| s.strip_prefix(b"tree "))
            .and_then(|s| std::str::from_utf8(s).ok());
        if !tree.is_some_and(|t| t.len() == commit.len() && oid_ok(t)) {
            return Err(io::Error::other("invalid raw commit tree"));
        }
        let mut parent = None;
        for line in headers.take_while(|s| s.starts_with(b"parent ")) {
            let p = std::str::from_utf8(&line[7..]).map_err(io::Error::other)?;
            if p.len() != commit.len() || !oid_ok(p) || parent.is_some() {
                return Err(io::Error::other(
                    "commit review requires a root or single-parent commit",
                ));
            }
            parent = Some(p.to_owned());
        }
        self.range(commit, parent, limit, None)
    }

    pub fn merge_base(&self, head: &str, base: &str) -> io::Result<String> {
        let raw = self.read(&["merge-base", head, base], 66)?;
        let oid = std::str::from_utf8(&raw)
            .map_err(io::Error::other)?
            .trim_end();
        if !oid_ok(oid) || oid.len() != head.len() {
            return Err(io::Error::other("invalid merge base"));
        }
        Ok(oid.to_owned())
    }

    pub fn range(
        &self,
        commit: String,
        parent: Option<String>,
        limit: usize,
        branch: Option<BranchCapture<'_>>,
    ) -> io::Result<Candidate> {
        let mut args = vec![
            "diff-tree",
            "--root",
            "--no-commit-id",
            "-r",
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-renames",
            "--ignore-submodules=none",
        ];
        if let Some(p) = &parent {
            if self.read(&["cat-file", "-t", p], 32).ok().as_deref() != Some(b"commit\n") {
                return Err(io::Error::other(
                    "missing or invalid parent commit; deepen the history and retry",
                ));
            }
            args.push(p);
        }
        args.push(&commit);
        let raw = self.read(&args, limit)?;
        let mut projection = compressed::Budget::default();
        let mut stat = args.clone();
        stat.splice(1..1, ["--no-textconv", "--no-ext-diff"]);
        *stat.iter_mut().find(|arg| **arg == "--raw").unwrap() = "--numstat";
        let frozen = FrozenDiff::new(self, &commit)?;
        let binary_paths = frozen.stream(&stat, |input| {
            let mut bytes = Vec::new();
            input.take(limit as u64 + 1).read_to_end(&mut bytes)?;
            if bytes.len() > limit {
                return Err(io::Error::other("Git numstat exceeds metadata limit"));
            }
            compressed::binary_paths(&bytes)
        })?;
        let records = if raw.is_empty() {
            &[][..]
        } else {
            raw.strip_suffix(&[0])
                .ok_or_else(|| io::Error::other("incomplete raw changes"))?
        };
        let mut entries = records.split(|b| *b == 0).filter(|_| !records.is_empty());
        let mut paths = BTreeSet::new();
        let mut omitted = 0;
        let mut evidence = Spool::new(&self.root)?;
        let mut files = Vec::new();
        let mut images = crate::images::Images::default();
        let mut links = None;
        let mut gitlink_manifest = None;
        let mut single_line_paths = BTreeSet::new();
        while let Some(header) = entries.next() {
            let fields: Vec<_> = std::str::from_utf8(header)
                .map_err(io::Error::other)?
                .strip_prefix(':')
                .unwrap_or("")
                .split_ascii_whitespace()
                .collect();
            let path = std::str::from_utf8(
                entries
                    .next()
                    .ok_or_else(|| io::Error::other("missing change path"))?,
            )
            .map_err(io::Error::other)?;
            let [old, new, before, after, kind] = fields.as_slice() else {
                return Err(io::Error::other("invalid raw change"));
            };
            let regular = [old, new]
                .into_iter()
                .all(|m| matches!(*m, "000000" | "100644" | "100755"));
            if !crate::path_policy::canonical(path) || !oid_ok(before) || !oid_ok(after) {
                return Err(io::Error::other("invalid raw change path or object"));
            }
            if crate::path_policy::sensitive(path, true, regular) {
                if binary_paths.contains(path) && *kind != "D" {
                    return Err(io::Error::other("cannot review a changed sensitive binary"));
                }
                omitted += 1;
                continue;
            }
            let link = (*old == "160000" || *new == "160000")
                && [old, new]
                    .iter()
                    .all(|m| matches!(**m, "000000" | "100644" | "100755" | "160000"));
            if !(regular && matches!(*kind, "A" | "D" | "M")
                || symlink_diff(old, new, kind)
                || link && matches!(*kind, "A" | "D" | "M" | "T"))
            {
                return Err(io::Error::other(
                    "unsupported file mode or status in native commit review",
                ));
            }
            let archive_kind = branch
                .as_ref()
                .filter(|_| regular)
                .and_then(|_| compressed::kind(path));
            let table = regular && branch.is_some() && tabular::path(path);
            if *kind == "D"
                && (*new != "000000"
                    || before.len() != after.len()
                    || !after.bytes().all(|b| b == b'0')
                    || before.bytes().all(|b| b == b'0'))
            {
                return Err(io::Error::other("invalid deleted object identity"));
            }
            if !paths.insert(path.to_owned()) {
                return Err(io::Error::other("duplicate change path"));
            }
            let mut span = crate::plan::FileSpan::new(path, evidence.len());
            let check = || {
                if branch.as_ref().is_some_and(|scope| {
                    scope.signal.load(std::sync::atomic::Ordering::Relaxed) != 0
                }) {
                    return Err(io::Error::other("committed source capture interrupted"));
                }
                Ok(())
            };
            let append_patch = |out: &mut Spool| -> io::Result<()> {
                let count = frozen.tree_diff(
                    parent.as_deref(),
                    &commit,
                    &["--patch", "--text", "--unified=3", "--diff-algorithm=myers"],
                    Some(path),
                    |input| {
                        out.append_text(
                            TextKind::Evidence,
                            CancelReader {
                                inner: input,
                                check: &check,
                            },
                            |_| {},
                        )
                    },
                )?;
                if count == 0 {
                    return Err(io::Error::other("missing unified diff for changed file"));
                }
                Ok(())
            };
            if link {
                if [old, new]
                    .iter()
                    .all(|m| matches!(**m, "000000" | "160000"))
                {
                    single_line_paths.insert(path.to_owned());
                }
                if binary_paths.contains(path) {
                    return Err(io::Error::other("unsupported binary gitlink type change"));
                }
                for (mode, oid) in [(*old, *before), (*new, *after)] {
                    if matches!(mode, "100644" | "100755") {
                        let text = text_blob::classify_blob(self, oid, &check)?;
                        if text.binary() || text.invalid {
                            return Err(io::Error::other(
                                "gitlink type change requires regular UTF-8 text",
                            ));
                        }
                    }
                }
                let transition = if branch.is_some() {
                    "merge-base -> HEAD"
                } else {
                    "parent -> commit"
                };
                let header = crate::gitlink::header(transition);
                if links.is_none() {
                    use crate::gitlink::{Mappings, Source};
                    links = Some(Mappings::read(
                        self,
                        parent.as_deref().map_or(Source::Absent, Source::Commit),
                        Source::Commit(&commit),
                    )?);
                    let mut manifest = Spool::new(&self.root)?;
                    manifest.append(&header)?;
                    gitlink_manifest = Some(manifest);
                }
                let row = links
                    .as_ref()
                    .unwrap()
                    .row(path, (*old, *before), (*new, *after));
                let manifest = gitlink_manifest.as_mut().unwrap();
                manifest.append("\n")?;
                manifest.append(&row)?;
                evidence.append(&header)?;
                evidence.append("\n")?;
                evidence.append(&row)?;
                evidence.append("\n")?;
                span.section(evidence.len(), "committed gitlink diff", true);
                append_patch(&mut evidence)?;
                files.push(span);
                continue;
            }
            if let Some(branch) = branch.as_ref().filter(|_| table || archive_kind.is_some()) {
                if archive_kind.is_some() && before == after && old != new {
                    evidence.append(&format!(
                        "Mode of {} changed from {old} to {new}; unchanged blob {before}.\n",
                        serde_json::to_string(path)?
                    ))?;
                    files.push(span);
                    continue;
                }
                let binary = binary_paths.contains(path);
                if table {
                    tabular::append(
                        &frozen,
                        branch.signal,
                        tabular::Change {
                            parent: parent
                                .as_deref()
                                .ok_or_else(|| io::Error::other("missing branch merge base"))?,
                            head: &commit,
                            sides: [(*old, *before), (*new, *after)],
                        },
                        branch.escape_non_utf8,
                        binary,
                        &mut span,
                        &mut evidence,
                    )?;
                    files.push(span);
                    continue;
                }
                if binary {
                    if *kind == "D" {
                        evidence.append(&format!(
                            "Deleted binary archive {} ({before}, mode {old}).\n",
                            serde_json::to_string(path)?
                        ))?;
                    } else {
                        projection.append(
                            self,
                            branch.signal,
                            archive_kind.unwrap(),
                            &mut span,
                            &mut evidence,
                            [(*old, *before), (*new, *after)],
                        )?;
                    }
                    files.push(span);
                    continue;
                }
            }
            let image = branch
                .as_ref()
                .filter(|scope| regular && (*kind != "D" || scope.review_deleted_images))
                .and_then(|_| crate::images::Format::from_path(path));
            let sides = [(*old, *before), (*new, *after)];
            let mut binary = binary_paths.contains(path);
            let attachment = image
                .map(|format| {
                    images
                        .checked_sizes(self, sides)
                        .map(|sizes| (format, sizes))
                })
                .transpose()?;
            if !binary {
                for (mode, oid) in [(*old, *before), (*new, *after)] {
                    if mode == "000000" {
                        continue;
                    }
                    let side = text_blob::classify_blob(self, oid, &check)?;
                    if side.binary() {
                        binary = true;
                    } else if side.invalid {
                        return Err(io::Error::other(
                            "committed source outside native text admission",
                        ));
                    }
                }
            }
            if binary {
                if let Some((format, sizes)) = attachment {
                    images.capture(self, path, format, kind, sides, sizes)?;
                    single_line_paths.insert(path.to_owned());
                    evidence.append(&format!("Binary image {} changed ({kind}, {old} {before} -> {new} {after}). See the attached image versions.\n", serde_json::to_string(path)?))?;
                    span.projected_binary = !binary_paths.contains(path);
                    files.push(span);
                    continue;
                }
                if *kind != "D" {
                    return Err(io::Error::other(
                        "candidate includes an unsupported binary change",
                    ));
                }
                span.projected_binary = !binary_paths.contains(path);
                evidence.append(&format!(
                    "Deleted binary {} (mode {old}, object {before}). Evaluate the removal using metadata only.\n",
                    serde_json::to_string(path)?
                ))?;
            } else {
                // Validate both complete Git objects above. Only their change
                // hunks belong in the spool, even if the prompt could fit more.
                span.section(evidence.len(), "committed diff", true);
                append_patch(&mut evidence)?;
            }
            files.push(span);
        }
        // The released commit bundle includes the log and diffstat. Both may
        // disclose omitted paths, so generate them only after path admission.
        if branch.is_none() && omitted == 0 {
            files.push(crate::plan::FileSpan::new(
                &format!("commit {commit}"),
                evidence.len(),
            ));
            evidence.append("\n# Commit summary\n")?;
            self.stream(
                &[
                    "log",
                    "-1",
                    "--no-patch",
                    "--no-notes",
                    "--no-decorate",
                    "--no-show-signature",
                    "--no-color",
                    "--format=fuller",
                    &commit,
                ],
                None,
                |input| evidence.append_text(TextKind::Evidence, input, |_| {}),
            )?;
            frozen.tree_diff(parent.as_deref(), &commit, &["--stat"], None, |input| {
                evidence.append_text(TextKind::Evidence, input, |_| {})
            })?;
        }
        Ok(Candidate {
            commit,
            parent,
            local_counts: None,
            paths,
            omitted: (omitted, 0),
            evidence,
            files,
            images,
            gitlink_manifest,
            single_line_paths,
            mixed: BTreeMap::new(),
        })
    }

    pub(crate) fn blob_size(&self, oid: &str) -> io::Result<usize> {
        let bytes = self.read(&["cat-file", "-s", oid], 32)?;
        std::str::from_utf8(&bytes)
            .map_err(io::Error::other)?
            .trim_end()
            .parse()
            .map_err(io::Error::other)
    }
    pub(crate) fn copy_blob(
        &self,
        spool: &mut Spool,
        size: usize,
        oid: &str,
        observe: impl FnMut(&[u8]),
    ) -> io::Result<()> {
        self.stream(&["cat-file", "blob", oid], None, |input| {
            append_blob(spool, input, size, oid, observe)
        })
    }
}

pub(crate) fn append_blob(
    spool: &mut Spool,
    input: impl Read,
    size: usize,
    oid: &str,
    observe: impl FnMut(&[u8]),
) -> io::Result<()> {
    if oid.len() == 40 {
        append_blob_with_hash::<Sha1>(spool, input, size, oid, observe)
    } else {
        append_blob_with_hash::<Sha256>(spool, input, size, oid, observe)
    }
}

fn append_blob_with_hash<D: Digest>(
    spool: &mut Spool,
    input: impl Read,
    size: usize,
    oid: &str,
    mut observe: impl FnMut(&[u8]),
) -> io::Result<()> {
    let mut hash = D::new();
    hash.update(format!("blob {size}\0").as_bytes());
    let count = spool.append_text(TextKind::Source, input, |bytes| {
        hash.update(bytes);
        observe(bytes);
    })?;
    if size != count || hex::encode(hash.finalize()) != oid {
        return Err(io::Error::other(
            "captured bytes do not match committed blob",
        ));
    }
    Ok(())
}

pub(crate) struct CancelReader<R, F> {
    pub(crate) inner: R,
    pub(crate) check: F,
}
impl<R: Read, F: Fn() -> io::Result<()>> Read for CancelReader<R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (self.check)()?;
        self.inner.read(buf)
    }
}
// Git records a symlink's literal target in a blob. Its path suffix and
// working-tree referent never select a binary decoder or an attachment.
pub(crate) fn symlink_diff(old: &str, new: &str, kind: &str) -> bool {
    [old, new].contains(&"120000")
        && [old, new]
            .iter()
            .all(|mode| matches!(*mode, "000000" | "100644" | "100755" | "120000"))
        && matches!(kind, "A" | "D" | "M" | "T")
}

pub(crate) fn oid_ok(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn verify_object(kind: &str, bytes: &[u8], oid: &str) -> io::Result<()> {
    let header = format!("{kind} {}\0", bytes.len());
    let hash = if oid.len() == 40 {
        hex::encode(
            Sha1::new()
                .chain_update(header)
                .chain_update(bytes)
                .finalize(),
        )
    } else {
        hex::encode(
            Sha256::new()
                .chain_update(header)
                .chain_update(bytes)
                .finalize(),
        )
    };
    if hash == oid {
        Ok(())
    } else {
        Err(io::Error::other("Git object identity mismatch"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_template_preserves_index_and_source_head_in_each_object_format() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        for format in ["sha1", "sha256"] {
            let root = temp.path().join(format);
            std::fs::create_dir(&root)?;
            let repo = Repository::resolve(&root, &[], true)?;
            let template = Path::new(
                repo.private_init_template()
                    .strip_prefix("--template=")
                    .unwrap(),
            );
            assert_eq!(template.file_name().unwrap(), "git-template");
            assert_eq!(std::fs::read_dir(template)?.count(), 1);
            assert!(template.join("HEAD").symlink_metadata()?.is_file());
            assert_eq!(
                std::fs::read(template.join("HEAD"))?,
                b"ref: refs/heads/main\n"
            );
            let bootstrap = |args: &[&str]| repo.read(args, 4096);
            let format_flag = format!("--object-format={format}");
            let sparse = temp.path().join(format!("sparse-{format}"));
            let sparse = sparse.to_str().unwrap();
            bootstrap(&[
                "init",
                "-q",
                repo.private_init_template(),
                &format_flag,
                sparse,
            ])?;
            assert_eq!(
                bootstrap(&["-C", sparse, "symbolic-ref", "-q", "HEAD"])?.trim_ascii(),
                b"refs/heads/main"
            );
            assert_eq!(
                bootstrap(&["-C", sparse, "rev-parse", "--show-object-format"])?.trim_ascii(),
                format.as_bytes()
            );
            bootstrap(&["init", "-q", "--template=", "-b", "source", &format_flag])?;
            std::fs::write(root.join("value.js"), "base\n")?;
            bootstrap(&["add", "value.js"])?;
            bootstrap(&[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-qm",
                "base",
            ])?;
            std::fs::write(root.join("value.js"), "staged\n")?;
            bootstrap(&["add", "value.js"])?;
            bootstrap(&["update-index", "--split-index"])?;
            std::fs::write(root.join("value.js"), "working\n")?;
            let index = std::fs::read(root.join(".git/index"))?;
            let base = repo.pin("HEAD")?;
            let signal = std::sync::atomic::AtomicUsize::new(0);
            let result = crate::local::capture(
                &repo,
                base.clone(),
                false,
                512_000,
                512_000,
                512_000,
                &signal,
            )?;
            let record = &result.mixed["value.js"];
            assert!(
                record
                    .index_removed
                    .row(1, record.base.body.as_ref().unwrap(), &signal)?
                    .unwrap()
                    .matches_excerpt(1, "base", &signal)?
            );
            assert!(
                record
                    .working_removed
                    .row(1, record.index.body.as_ref().unwrap(), &signal)?
                    .unwrap()
                    .matches_excerpt(1, "staged", &signal)?
            );
            assert_eq!(repo.pin("HEAD")?, base);
            assert_eq!(
                std::fs::read(root.join(".git/HEAD"))?,
                b"ref: refs/heads/source\n"
            );
            assert_eq!(std::fs::read(root.join(".git/index"))?, index);
            assert_eq!(std::fs::read(root.join("value.js"))?, b"working\n");
        }
        Ok(())
    }

    #[test]
    fn guest_git_home_keeps_repository_policy_and_expires_after_the_last_reader() -> io::Result<()>
    {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("checkout");
        std::fs::create_dir(&root)?;
        let repo = Repository::resolve(&root, &[], true)?;
        let home = repo.home.path().unwrap().to_owned();
        let storage = home.parent().unwrap().to_owned();
        assert!(!home.canonicalize()?.starts_with(root.canonicalize()?));
        assert_eq!(std::fs::read_dir(&home)?.count(), 0);
        let git = |args: &[&str]| -> io::Result<()> {
            assert!(repo.git_command().args(args).status()?.success());
            Ok(())
        };
        git(&["init", "--quiet", "--template=", "-b", "main"])?;
        git(&["config", "--local", "core.autocrlf", "input"])?;
        assert_eq!(repo.autocrlf(None)?, Some("input"));
        git(&[
            "config",
            "--local",
            "core.excludesFile",
            ".git/local-ignore",
        ])?;
        std::fs::create_dir_all(root.join(".git/info"))?;
        for (name, contents) in [
            (".gitignore", "from-gitignore\n"),
            (".git/info/exclude", "from-info\n"),
            (".git/local-ignore", "from-config\n"),
            ("from-gitignore", "ignored"),
            ("from-info", "ignored"),
            ("from-config", "ignored"),
            ("visible", "reviewed"),
        ] {
            std::fs::write(root.join(name), contents)?;
        }
        assert_eq!(
            repo.files(false, 32_768, None)?.paths,
            b".gitignore\0visible\0"
        );
        let nested = root.join("submodule");
        std::fs::create_dir(&nested)?;
        assert!(
            repo.git_command()
                .current_dir(&nested)
                .args(["init", "--quiet", "--template="])
                .status()?
                .success()
        );
        let nested = repo.nested_link("submodule")?.unwrap();
        assert_eq!(nested.home.path(), Some(home.as_path()));
        drop(repo);
        assert!(home.is_dir());
        drop(nested);
        assert!(!storage.try_exists()?);
        Ok(())
    }

    #[test]
    fn windows_guest_diagnostic_preserves_gits_ownership_refusal() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("private-fixture-path");
        std::fs::create_dir(&root)?;
        let repo = Repository::from_root(&root, &[])?;
        let empty_config = temp.path().join("empty-config");
        std::fs::write(&empty_config, [])?;
        let setup = repo
            .git_command()
            .env("GIT_CONFIG_GLOBAL", &empty_config)
            .args(["init", "--quiet", "--template=", "-b", "main"])
            .status()?;
        assert!(setup.success());
        for diagnose in [false, true] {
            let mut git = repo.git_command();
            // This Git test setting forces its real ownership check even
            // when the account running the fixture also owns the files.
            git.env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
                .env("GIT_CONFIG_GLOBAL", &empty_config);
            if diagnose {
                git.stderr(Stdio::piped());
            }
            let error = read_command(git, &["symbolic-ref", "-q", "HEAD"], |input| {
                bounded_metadata(input, 32768)
            })
            .unwrap_err()
            .to_string();
            assert_eq!(error.contains("Git refused repository ownership"), diagnose);
            assert_eq!(error.contains("git symbolic-ref failed"), !diagnose);
            assert!(!error.contains("private-fixture-path"));
            assert!(!error.contains("safe.directory"));
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn guest_checks_ownership_when_entering_an_initialized_submodule() -> io::Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = tempfile::tempdir()?;
        let parent = temp.path().join("parent");
        let submodule = parent.join("private-fixture-path");
        std::fs::create_dir_all(&submodule)?;
        let mut repo = Repository::from_root(&parent, &[])?;
        for cwd in [&parent, &submodule] {
            assert!(
                repo.git_command()
                    .current_dir(cwd)
                    .args(["init", "--quiet", "--template=", "-b", "main"])
                    .status()?
                    .success()
            );
        }

        // Force real Git to evaluate foreign ownership for the nested checkout
        // only, without changing file owners or the test process's environment.
        symlink(&repo.git, temp.path().join("real-git"))?;
        let shim = temp.path().join("fixture-git");
        std::fs::write(
            &shim,
            concat!(
                "#!/bin/sh\n",
                "case \"$PWD\" in */private-fixture-path) export GIT_TEST_ASSUME_DIFFERENT_OWNER=1;; esac\n",
                "exec \"${0%/*}/real-git\" \"$@\"\n",
            ),
        )?;
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700))?;
        repo.git = shim;
        for diagnose in [false, true] {
            if diagnose {
                repo.home = GitHome::guest(temp.path())?;
            }
            assert!(repo.head_state()?.contains("refs/heads/main"));
            let Err(error) = repo.nested_link("private-fixture-path") else {
                panic!("Git accepted the foreign-owned submodule");
            };
            let message = error.to_string();
            assert_eq!(
                message.contains("Git refused repository ownership"),
                diagnose
            );
            assert_eq!(message.contains("git rev-parse failed"), !diagnose);
            assert!(!message.contains("private-fixture-path"));
        }
        Ok(())
    }

    #[test]
    fn fixture_root_resolves_regular_files_and_refuses_directory_links() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("repo");
        let other = temp.path().join("other");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(&other)?;
        std::fs::write(root.join("plain.txt"), "reviewed")?;
        std::fs::write(other.join("plain.txt"), "outside")?;

        let repo = Repository::from_root(&root, &[])?;
        assert_eq!(repo.root, root.canonicalize()?);
        assert!(repo.open_working_file("plain.txt")?.is_some());
        #[cfg(unix)]
        std::os::unix::fs::symlink(&other, root.join("linked"))?;
        #[cfg(windows)]
        assert!(
            Command::new("cmd.exe")
                .current_dir(temp.path())
                .args(["/d", "/c", "mklink", "/J", "repo\\linked", "other"])
                .output()?
                .status
                .success()
        );
        assert_eq!(std::fs::read(root.join("linked/plain.txt"))?, b"outside");
        assert!(repo.open_working_file("linked/plain.txt").is_err());
        Ok(())
    }
}
