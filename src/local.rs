//! Capture local Git transitions separately so an index-only change remains reviewable.
mod index;
mod mixed;
use mixed::{Removed, Span, Store};
mod patch;
mod sparse;

use crate::commit::{Candidate, Repository, oid_ok};
use crate::spool::Spool;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;

#[derive(Clone)]
pub struct Version {
    pub id: String,
    pub body: Option<Span>,
}

impl Version {
    fn absent() -> Self {
        Self {
            id: "absent".into(),
            body: None,
        }
    }

    fn blob(
        repo: &Repository,
        mode: &str,
        oid: &str,
        store: &mut Store,
        limit: usize,
    ) -> io::Result<Self> {
        if mode == "000000" {
            return Ok(Self::absent());
        }
        let start = store.spool.len();
        let size = repo.blob_size(oid)?;
        if size > limit {
            return Err(mixed::capacity());
        }
        let signal = store.signal;
        patch::git_stream(repo, &["cat-file", "blob", oid], signal, |input| {
            crate::commit::append_blob(
                &mut store.spool,
                crate::commit::CancelReader {
                    inner: input,
                    check: || capture_active(signal),
                },
                size,
                oid,
                |_| {},
            )
        })?;
        Ok(Self {
            id: format!("git:{oid}:{mode}"),
            body: Some(store.since(start)),
        })
    }

    fn working(repo: &Repository, path: &str, limit: usize, store: &mut Store) -> io::Result<Self> {
        let Some((file, meta)) = repo.open_working_file(path)? else {
            return Ok(Self::absent());
        };
        if meta.len() > limit as u64 {
            return Err(io::Error::other("working source exceeds text admission"));
        }
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o100 != 0
        };
        #[cfg(not(unix))]
        let executable = false;
        let mode = if executable { "100755" } else { "100644" };
        let start = store.spool.len();
        let mut hash = Sha256::new();
        let offset_limit =
            start.saturating_add(usize::try_from(meta.len()).map_err(io::Error::other)?);
        let copied = store.spool.append_text_with_limit(
            crate::spool::TextKind::Source,
            crate::commit::CancelReader {
                inner: file,
                check: || capture_active(store.signal),
            },
            offset_limit,
            |bytes| hash.update(bytes),
        )?;
        if copied as u64 != meta.len() {
            return Err(io::Error::other(
                "working source size changed during capture",
            ));
        }
        Ok(Self {
            id: format!("sha256:{}:{mode}", hex::encode(hash.finalize())),
            body: Some(store.since(start)),
        })
    }
}

fn text(data: Vec<u8>) -> io::Result<String> {
    let s = String::from_utf8(data).map_err(io::Error::other)?;
    if s.chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return Err(io::Error::other("local review requires regular UTF-8 text"));
    }
    Ok(s)
}

pub struct Record {
    pub id: String,
    pub base: Version,
    pub index: Version,
    pub working: Version,
    pub index_removed: Removed,
    pub working_removed: Removed,
}

impl Record {
    fn freeze(
        repo: &Repository,
        path: &str,
        base: &str,
        c: &Change,
        patches: (&Span, &Span),
        working: Version,
        capture: mixed::Capture<'_, '_>,
    ) -> io::Result<Self> {
        let mixed::Capture { store, budget } = capture;
        // Re-adding text after a staged binary removal still establishes
        // distinct index and working identities. The removed binary has
        // no textual lines that a reviewer can cite or reproduce.
        let before = if c.binary_deletion {
            Version {
                id: format!("git:{}:{}", c.before, c.old_mode),
                body: None,
            }
        } else {
            Version::blob(repo, &c.old_mode, &c.before, store, budget)?
        };
        let index = Version::blob(repo, &c.new_mode, &c.after, store, budget)?;
        let (staged_patch, working_patch) = patches;
        let mut available = budget
            .checked_sub(index.body.as_ref().map_or(0, Span::len))
            .and_then(|n| n.checked_sub(working.body.as_ref().map_or(0, Span::len)))
            .ok_or_else(mixed::capacity)?;
        let index_removed =
            Removed::collect(staged_patch, before.body.as_ref(), store, &mut available)?;
        let working_removed =
            Removed::collect(working_patch, index.body.as_ref(), store, &mut available)?;
        let fields = [path, base, &before.id, &index.id, &working.id];
        // The released helper hashes Python's ensure_ascii JSON array,
        // including comma-space delimiters and the complete Git patch units.
        let mut hash = Sha256::new();
        hash.update(b"[");
        for (i, field) in fields.into_iter().enumerate() {
            if i > 0 {
                hash.update(b", ");
            }
            if base.starts_with("unborn:") && i == 1 {
                // The released record hashes a missing base revision as
                // JSON null; the separate worktree snapshot binds its ref.
                hash.update(b"null");
            } else {
                hash.update(ascii_json(field));
            }
        }
        for patch in [staged_patch, working_patch] {
            hash.update(b", \"");
            patch.visit(store.signal, |part| {
                let quoted = ascii_json(part);
                hash.update(&quoted.as_bytes()[1..quoted.len() - 1]);
                Ok(())
            })?;
            hash.update(b"\"");
        }
        hash.update(b"]");
        let id = hex::encode(hash.finalize());
        Ok(Self {
            id,
            base: before,
            index,
            working,
            index_removed,
            working_removed,
        })
    }

    fn append_context(
        &self,
        path: &str,
        evidence: &mut Spool,
        available: usize,
        signal: &AtomicUsize,
    ) -> io::Result<()> {
        let suffix = evidence.len();
        let opening = format!(
            "\nMixed source {} record_id={}\n",
            ascii_json(path),
            self.id
        );
        let bodies = [("index", &self.index), ("working_tree", &self.working)];
        let mut size = opening.len();
        for (label, version) in bodies {
            size = size
                .saturating_add(label.len() + " source_id=\n\n".len() + version.id.len())
                .saturating_add(version.body.as_ref().map_or("(absent)".len(), Span::len));
        }
        let base_header = format!("base source_id={}\nremoved base lines: ", self.base.id);
        let index_header = "\nremoved index lines: ";
        size = size
            .saturating_add(base_header.len() + index_header.len() + 1)
            .saturating_add(self.index_removed.json_len())
            .saturating_add(self.working_removed.json_len());
        if size > available {
            return Err(mixed::capacity());
        }
        evidence.append(&opening)?;
        for (label, version) in bodies {
            evidence.append(&format!("{label} source_id={}\n", version.id))?;
            if let Some(body) = &version.body {
                body.append_to(evidence, signal)?;
            } else {
                evidence.append("(absent)")?;
            }
            evidence.append("\n")?;
        }
        evidence.append(&base_header)?;
        self.index_removed
            .append_json(self.base.body.as_ref(), evidence, signal)?;
        evidence.append(index_header)?;
        self.working_removed
            .append_json(self.index.body.as_ref(), evidence, signal)?;
        evidence.append("\n")?;
        debug_assert_eq!(size, evidence.len() - suffix);
        Ok(())
    }

    pub fn matches(&self, other: &Self, signal: &AtomicUsize) -> io::Result<bool> {
        if self.id != other.id {
            return Ok(false);
        }
        for (a, b) in [
            (&self.base, &other.base),
            (&self.index, &other.index),
            (&self.working, &other.working),
        ] {
            if a.id != b.id || !mixed::same_spans(&a.body, &b.body, signal)? {
                return Ok(false);
            }
        }
        Ok(self.index_removed.matches(&other.index_removed, signal)?
            && self
                .working_removed
                .matches(&other.working_removed, signal)?)
    }

    pub fn source(&self, index: bool, removed: bool) -> &Version {
        match (index, removed) {
            (true, true) => &self.base,
            (true, false) | (false, true) => &self.index,
            (false, false) => &self.working,
        }
    }
}

type Changes = BTreeMap<String, Change>;

struct Change {
    position: usize,
    binary_deletion: bool,
    old_mode: String,
    new_mode: String,
    before: String,
    after: String,
    patch: Patch,
}

enum Patch {
    Spooled(Range<usize>),
    Bounded(String),
}

impl Change {
    fn link(&self) -> bool {
        self.old_mode == "160000" || self.new_mode == "160000"
    }
    fn pin_only(&self) -> bool {
        self.link()
            && [&self.old_mode, &self.new_mode]
                .into_iter()
                .all(|m| matches!(m.as_str(), "000000" | "160000"))
    }
    fn span(&self, patches: &mixed::Backing, store: &mut Store) -> io::Result<Span> {
        match &self.patch {
            Patch::Spooled(range) => Ok(Span::new(patches, range.clone())),
            Patch::Bounded(body) => store.save(body),
        }
    }

    fn bounded_text(&self) -> io::Result<&str> {
        match &self.patch {
            Patch::Bounded(body) => Ok(body),
            Patch::Spooled(_) => Err(io::Error::other("missing bounded local source patch")),
        }
    }

    fn append_patch(
        &self,
        patches: &Spool,
        target: &mut Spool,
        total_prompt_bytes: usize,
        signal: &AtomicUsize,
    ) -> io::Result<()> {
        let range = match &self.patch {
            Patch::Bounded(body) => return target.append(body),
            Patch::Spooled(range) => range,
        };
        let mut source = patches.reader()?;
        source.seek(io::SeekFrom::Start(range.start as u64))?;
        let count = target.append_text_with_limit(
            crate::spool::TextKind::Source,
            crate::commit::CancelReader {
                inner: source.take(range.len() as u64),
                check: || capture_active(signal),
            },
            total_prompt_bytes,
            |_| {},
        )?;
        if count != range.len() {
            return Err(io::Error::other("incomplete frozen local patch"));
        }
        Ok(())
    }

    fn ordinary_text(&self) -> bool {
        !self.binary_deletion
            && [&self.old_mode, &self.new_mode]
                .into_iter()
                .all(|mode| matches!(mode.as_str(), "100644" | "100755" | "000000"))
    }

    fn bind_working_pin(&mut self) -> io::Result<()> {
        if self.new_mode != "160000" {
            return Ok(());
        }
        let patch = self.bounded_text()?;
        let mut pins = patch
            .lines()
            .filter_map(|line| line.strip_prefix("+Subproject commit "))
            .filter(|p| oid_ok(p));
        let pin = pins
            .next()
            .filter(|p| p.len() == self.after.len() && !p.bytes().all(|b| b == b'0'))
            .ok_or_else(|| io::Error::other("missing working gitlink pin in captured patch"))?;
        if pins.next().is_some() || !(self.after.bytes().all(|b| b == b'0') || self.after == pin) {
            return Err(io::Error::other(
                "working gitlink differs from the captured change",
            ));
        }
        self.after = pin.to_owned();
        Ok(())
    }
    fn append_pin(
        &self,
        path: &str,
        label: &str,
        mapping: Option<&crate::gitlink::Mappings>,
        spool: &mut crate::spool::Spool,
    ) -> io::Result<()> {
        if self.link() {
            let row = mapping
                .ok_or_else(|| io::Error::other("missing gitlink mapping"))?
                .row(
                    path,
                    (&self.old_mode, &self.before),
                    (&self.new_mode, &self.after),
                );
            spool.append(&crate::gitlink::header(label))?;
            spool.append("\n")?;
            spool.append(&row)?;
            spool.append("\n")?;
        }
        Ok(())
    }
    fn deletion_identity(&self, spool: &mut crate::spool::Spool) -> io::Result<()> {
        if self.binary_deletion {
            spool.append(&format!(
                "Deleted binary (mode {}, object {}). Review the removal using metadata only.\n",
                self.old_mode, self.before
            ))?;
        }
        Ok(())
    }
}

struct QueueEntry {
    path: String,
    sensitive: bool,
    type_change: bool,
    change: Change,
}

fn queue_header(input: &mut impl BufRead, limit: usize) -> io::Result<Vec<QueueEntry>> {
    let mut result = Vec::new();
    let bad = || io::Error::other("cannot bind complete local Git patches");
    // Git emits all NUL-terminated raw/numstat fields before the first patch.
    // Keep metadata bounded independently of the spooled per-file patch bodies.
    let mut metadata = Vec::new();
    loop {
        let read = (&mut *input)
            .take((limit - metadata.len()) as u64 + 1)
            .read_until(0, &mut metadata)?;
        if metadata.len() > limit {
            return Err(io::Error::other(
                "Git output exceeds the native metadata limit",
            ));
        }
        if read == 0 && metadata.is_empty() {
            return Ok(result);
        }
        if read == 0 || metadata.last() != Some(&0) {
            return Err(bad());
        }
        if metadata.ends_with(b"\0\0") {
            break;
        }
    }
    let header = std::str::from_utf8(&metadata[..metadata.len() - 2]).map_err(io::Error::other)?;
    let mut fields = header.split('\0').peekable();
    let mut queue = Vec::new();
    while fields.peek().is_some_and(|s| s.starts_with(':')) {
        let f: Vec<_> = fields.next().unwrap()[1..]
            .split_ascii_whitespace()
            .collect();
        let [old, new, before, after, kind] = f.as_slice() else {
            return Err(bad());
        };
        let path = fields.next().ok_or_else(bad)?;
        let regular = [old, new]
            .into_iter()
            .all(|m| matches!(*m, "100644" | "100755" | "000000"));
        let link = (*old == "160000" || *new == "160000")
            && [old, new]
                .iter()
                .all(|m| matches!(**m, "160000" | "100644" | "100755" | "000000"));
        let supported = regular && matches!(*kind, "A" | "M" | "D")
            || crate::commit::symlink_diff(old, new, kind)
            || link && matches!(*kind, "A" | "M" | "D" | "T");
        let sensitive = crate::path_policy::sensitive(path, true, regular);
        if !crate::path_policy::canonical(path)
            || !sensitive && !supported
            || !oid_ok(before)
            || !oid_ok(after)
        {
            return Err(io::Error::other(
                "local candidate outside regular text admission",
            ));
        }
        queue.push((
            path,
            sensitive,
            *kind,
            Change {
                position: queue.len(),
                binary_deletion: false,
                old_mode: old.to_string(),
                new_mode: new.to_string(),
                before: before.to_string(),
                after: after.to_string(),
                patch: Patch::Spooled(0..0),
            },
        ));
    }
    for (path, sensitive, kind, mut change) in queue {
        let stats: Vec<_> = fields.next().ok_or_else(bad)?.splitn(3, '\t').collect();
        let deletion = kind == "D"
            && change.new_mode == "000000"
            && change.old_mode != "000000"
            && change.before.len() == change.after.len()
            && change.before.bytes().any(|b| b != b'0')
            && change.after.bytes().all(|b| b == b'0');
        if stats.len() != 3
            || stats[2] != path
            || !(stats[..2].iter().all(|n| n.parse::<u64>().is_ok())
                || deletion && stats[..2] == ["-", "-"])
        {
            return Err(bad());
        }
        change.binary_deletion = deletion && stats[..2] == ["-", "-"];
        result.push(QueueEntry {
            path: path.to_owned(),
            sensitive,
            type_change: kind == "T",
            change,
        });
    }
    if fields.next().is_some() {
        return Err(bad());
    }
    Ok(result)
}

struct PatchStore<'a> {
    signal: &'a AtomicUsize,
    spool: Spool,
    remaining: usize,
    max_prompt_bytes: usize,
    total_prompt_bytes: usize,
}

impl PatchStore<'_> {
    fn tracked(
        &mut self,
        repo: &Repository,
        dir: &str,
        base: &str,
        untracked: &BTreeSet<&str>,
        omitted: &mut BTreeSet<String>,
        limit: usize,
    ) -> io::Result<(Changes, Changes)> {
        let working_args = [
            dir,
            "--work-tree=.",
            "-c",
            "diff.suppressBlankEmpty=false",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--no-color",
            "--no-abbrev",
            "--submodule=short",
            "--ignore-submodules=dirty",
            "--raw",
            "--numstat",
            "--patch",
            "-z",
        ];
        let mut staged_args = working_args.to_vec();
        staged_args.push("--cached");
        if !base.starts_with("unborn:") {
            staged_args.push(base);
        }
        // Keep each header paired with its producing Git pipe. Knowing both path
        // queues before reading bodies admits large ordinary text without a second diff.
        let signal = self.signal;
        patch::git_stream(repo, &staged_args, signal, |input| {
            let mut index_input = BufReader::new(crate::commit::CancelReader {
                inner: input,
                check: || capture_active(signal),
            });
            let index_entries = queue_header(&mut index_input, limit)?;
            patch::git_stream(repo, &working_args, signal, |input| {
                let mut working_input = BufReader::new(crate::commit::CancelReader {
                    inner: input,
                    check: || capture_active(signal),
                });
                let working_entries = queue_header(&mut working_input, limit)?;
                let staged_by_path: BTreeMap<_, _> =
                    index_entries.iter().map(|e| (e.path.as_str(), e)).collect();
                // Full index and working text plus genuinely removed predecessor lines
                // must accompany every fragment of a mixed path. Reject impossible
                // budgets before either Git body is copied into private storage.
                let mut bounded: BTreeSet<String> = untracked
                    .iter()
                    .filter(|path| staged_by_path.contains_key(**path))
                    .map(|path| (*path).to_owned())
                    .collect();
                for entry in &working_entries {
                    capture_active(signal)?;
                    let Some(staged) = staged_by_path.get(entry.path.as_str()) else {
                        continue;
                    };
                    if entry.sensitive
                        || staged.sensitive
                        || !entry.change.ordinary_text()
                        || !staged.change.ordinary_text()
                        || bounded.contains(&entry.path)
                    {
                        bounded.insert(entry.path.clone());
                        continue;
                    }
                    let blob_size = |mode: &str, oid: &str| {
                        if mode == "000000" {
                            Ok(0)
                        } else {
                            repo.blob_size(oid)
                        }
                    };
                    let before = blob_size(&staged.change.old_mode, &staged.change.before)?;
                    let index = blob_size(&staged.change.new_mode, &staged.change.after)?;
                    let working = repo
                        .open_working_file(&entry.path)?
                        .map_or(Ok(0), |(_, meta)| {
                            usize::try_from(meta.len()).map_err(io::Error::other)
                        })?;
                    // Any excess of base over index must appear in the removed rows.
                    let minimum = before.max(index).saturating_add(working);
                    if minimum > self.max_prompt_bytes {
                        return Err(mixed::capacity());
                    }
                    self.total_prompt_bytes = self
                        .total_prompt_bytes
                        .checked_sub(minimum)
                        .ok_or_else(mixed::capacity)?;
                }
                Ok((
                    self.read(index_input, index_entries, &bounded, omitted, limit)?,
                    self.read(working_input, working_entries, &bounded, omitted, limit)?,
                ))
            })
        })
    }

    fn read(
        &mut self,
        input: impl BufRead,
        entries: Vec<QueueEntry>,
        bounded: &BTreeSet<String>,
        omitted: &mut BTreeSet<String>,
        limit: usize,
    ) -> io::Result<Changes> {
        let mut result = BTreeMap::new();
        let mut units = patch::Units::new(input);
        for QueueEntry {
            path,
            sensitive,
            type_change,
            mut change,
        } in entries
        {
            units.begin(type_change)?;
            if !sensitive && change.ordinary_text() && !bounded.contains(&path) {
                let start = self.spool.len();
                // Each ordinary patch byte must appear in at least one prompt. Stop
                // here when even all allowed passes cannot carry the tracked queues.
                self.spool.append_text_with_limit(
                    crate::spool::TextKind::Source,
                    &mut units,
                    self.total_prompt_bytes,
                    |_| {},
                )?;
                change.patch = Patch::Spooled(start..self.spool.len());
            } else {
                // Special entries and re-added untracked files retain their independent
                // metadata and text budgets before rendering.
                let budget = if sensitive { limit } else { self.remaining };
                let mut bytes = Vec::new();
                (&mut units)
                    .take(budget as u64 + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() > budget {
                    return Err(io::Error::other(
                        "local candidate exceeds the native capture limit",
                    ));
                }
                let patch = text(bytes)?;
                if sensitive {
                    omitted.insert(path);
                    continue;
                }
                if change.binary_deletion
                    && patch
                        .lines()
                        .any(|row| row.starts_with("@@ ") || row == "GIT binary patch")
                {
                    return Err(io::Error::other(
                        "binary deletion must contain only Git metadata",
                    ));
                }
                self.remaining -= patch.len();
                change.patch = Patch::Bounded(patch);
            }
            if result.insert(path, change).is_some() {
                return Err(io::Error::other("cannot bind complete local Git patches"));
            }
        }
        if !units.finished()? {
            return Err(io::Error::other("cannot bind complete local Git patches"));
        }
        Ok(result)
    }
}

fn path_from_git(repo: &Repository, name: &str) -> io::Result<PathBuf> {
    // --path-format=absolute resolves a linked leaf before our no-follow open.
    // Git's default spelling preserves the leaf and is relative to its cwd.
    let s = String::from_utf8(repo.read(&["rev-parse", "--git-path", name], 32768)?)
        .map_err(io::Error::other)?;
    let path = Path::new(s.trim_end_matches(['\r', '\n']));
    if path.file_name().is_none() {
        return Err(io::Error::other("invalid Git metadata path"));
    }
    Ok(repo.root.join(path))
}

fn quote_config(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\t', "\\t")
    )
}

fn project_diff_config(repo: &Repository, private_git: &Path) -> io::Result<()> {
    let items = repo.read(
        &["config", "--includes", "--null", "--get-regexp", "^diff\\."],
        1_000_000,
    )?;
    let items = std::str::from_utf8(&items).map_err(io::Error::other)?;
    let mut config = BufWriter::new(
        fs::OpenOptions::new()
            .append(true)
            .open(private_git.join("config"))?,
    );
    for item in items.split_terminator('\0') {
        let (key, value) = item
            .split_once('\n')
            .map_or((item, None), |(k, v)| (k, Some(v)));
        let field = key
            .strip_prefix("diff.")
            .ok_or_else(|| io::Error::other("invalid diff key"))?;
        let (driver, field) = field
            .rsplit_once('.')
            .map_or((None, field), |(d, f)| (Some(d), f));
        match (driver, field) {
            // Both the release and native Git invocation disable these commands.
            // Never copy their executable names into the private configuration.
            (None, "external") | (Some(_), "command" | "textconv") if value.is_some() => continue,
            // Only git difftool reads these selectors. The capture runs git diff.
            (None, "tool" | "guitool") => continue,
            // Select and copy the effective order file once, after scalar projection.
            (None, "orderfile") if value.is_some() => continue,
            (
                None,
                "renames"
                | "suppressblankempty"
                | "suppress-blank-empty"
                | "indentheuristic"
                | "noprefix"
                | "mnemonicprefix"
                | "srcprefix"
                | "dstprefix"
                | "autorefreshindex"
                | "trustexitcode"
                | "relative"
                | "context"
                | "interhunkcontext"
                | "algorithm"
                | "color"
                | "colormoved"
                | "colormovedws"
                | "wserrorhighlight"
                | "wordregex"
                | "dirstat"
                | "statnamewidth"
                | "statgraphwidth"
                | "renamelimit"
                | "submodule"
                | "ignoresubmodules",
            )
            | (
                Some(_),
                "algorithm" | "binary" | "cachetextconv" | "funcname" | "xfuncname" | "wordregex"
                | "trustexitcode",
            ) => {}
            _ => {
                return Err(io::Error::other(
                    "configured Git diff setting outside native local admission",
                ));
            }
        }
        // Keep source order and bare booleans. Only literal data enters these
        // sections. Git itself validates the values when reading the private diff.
        if let Some(driver) = driver {
            if driver.chars().any(char::is_control) {
                return Err(io::Error::other("invalid Git diff driver name"));
            }
            writeln!(config, "[diff {}]", quote_config(driver))?;
        } else {
            writeln!(config, "[diff]")?;
        }
        match value {
            Some(v) => writeln!(config, "\t{field} = {}", quote_config(v))?,
            None => writeln!(config, "\t{field}")?,
        }
    }
    config.flush()
}

fn project_filter_requirements(repo: &Repository, private_git: &str) -> io::Result<()> {
    let raw = repo.read(
        &[
            "config",
            "--includes",
            "--null",
            "--get-regexp",
            "^filter\\.",
        ],
        1_000_000,
    )?;
    let end = raw
        .strip_suffix(&[0])
        .ok_or_else(|| io::Error::other("incomplete Git filter configuration"))?;
    let mut effective = BTreeMap::new();
    for record in end.split(|&byte| byte == 0) {
        let boundary = record
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(record.len());
        let key = std::str::from_utf8(&record[..boundary]).map_err(io::Error::other)?;
        let Some((driver, field)) = key.strip_prefix("filter.").and_then(|s| s.rsplit_once('.'))
        else {
            continue;
        };
        if matches!(field, "clean" | "process" | "smudge") && boundary == record.len() {
            return Err(io::Error::other("Git filter command must have a value"));
        }
        if matches!(field, "clean" | "process" | "required") {
            // Git gives the final value precedence, including a final empty override.
            effective.insert((driver, field), record.len().saturating_sub(boundary) > 1);
        }
    }
    let mut required = BTreeSet::new();
    for ((driver, field), populated) in effective {
        let active = if field == "required" {
            let name = format!("filter.{driver}.required");
            repo.read(&["config", "--includes", "--type=bool", "--get", &name], 16)? == b"true\n"
        } else {
            populated
        };
        if active {
            required.insert(driver);
        }
    }
    // An unused configured driver has no effect. If Git needs its conversion
    // it must stop, even for an originally optional filter. Executable commands
    // never enter the private Git directory or the diff process.
    for driver in required {
        let key = format!("filter.{driver}.required");
        repo.read(&[private_git, "config", "--local", &key, "true"], 1024)?;
    }
    Ok(())
}

// A split overlay names a base in its own worktree's Git directory. Git merges
// both files in the private index, so staged changes remain independent of HEAD.
fn copy_indexes(repo: &Repository, destination: &Path, sha256: bool) -> io::Result<bool> {
    let index = path_from_git(repo, "index")?;
    match index.symlink_metadata() {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    let mut remaining = 32_000_000;
    copy_git_metadata(&index, &destination.join("index"), &mut remaining)?;
    let overlay = fs::read(destination.join("index"))?;
    let Some(oid) = index::shared_base(&overlay, if sha256 { 32 } else { 20 })? else {
        return Ok(false);
    };
    drop(overlay);
    let filename = format!("sharedindex.{oid}");
    let base = index.with_file_name(&filename);
    let copy = destination.join(&filename);
    copy_git_metadata(&base, &copy, &mut remaining)?;
    let mut file = fs::File::open(copy)?;
    if sha256 {
        verify_index_base::<Sha256>(&mut file, &oid)
    } else {
        verify_index_base::<sha1::Sha1>(&mut file, &oid)
    }?;
    Ok(true)
}

#[cfg(unix)]
fn open_git_metadata(source: &Path) -> io::Result<fs::File> {
    use rustix::fs::{Mode, OFlags, open, openat};
    let read = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let dir = open(
        source.parent().unwrap(),
        read | OFlags::DIRECTORY,
        Mode::empty(),
    )?;
    Ok(fs::File::from(openat(
        &dir,
        source.file_name().unwrap(),
        read,
        Mode::empty(),
    )?))
}

#[cfg(windows)]
fn open_git_metadata(source: &Path) -> io::Result<fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    // Keep the real directory open without delete sharing until the child is bound.
    // BACKUP_SEMANTICS permits opening a directory. OPEN_REPARSE_POINT opens the link itself.
    let open = |path: &Path, flags: u32| {
        let file = fs::OpenOptions::new()
            .read(true)
            .share_mode(3)
            .custom_flags(0x0020_0000 | flags)
            .open(path)?;
        if file.metadata()?.file_attributes() & 0x400 != 0 {
            return Err(io::Error::other("reparse point in Git metadata"));
        }
        Ok(file)
    };
    let _dir = open(source.parent().unwrap(), 0x0200_0000)?;
    open(source, 0)
}

fn copy_git_metadata(source: &Path, destination: &Path, remaining: &mut u64) -> io::Result<()> {
    let input = open_git_metadata(source)?;
    let metadata = input.metadata()?;
    if !metadata.is_file() || metadata.len() > *remaining {
        return Err(io::Error::other("unsafe or oversized Git metadata"));
    }
    let mut output = fs::File::create_new(destination)?;
    let bytes = io::copy(&mut input.take(metadata.len() + 1), &mut output)?;
    if bytes != metadata.len() {
        return Err(io::Error::other("Git metadata changed during capture"));
    }
    *remaining -= bytes;
    // Git uses the overlay mtime when deciding whether to reread same-size files.
    output.set_modified(metadata.modified()?)
}

fn verify_index_base<D: Digest>(file: &mut fs::File, oid: &str) -> io::Result<()> {
    let expected = hex::decode(oid).map_err(io::Error::other)?;
    let len = file
        .metadata()?
        .len()
        .checked_sub(expected.len() as u64)
        .ok_or_else(|| io::Error::other("truncated shared Git index"))?;
    let mut digest = D::new();
    let mut trailer = vec![0; expected.len()];
    let mut body = Read::by_ref(file).take(len);
    let mut buf = [0; 64 * 1024];
    loop {
        let count = body.read(&mut buf)?;
        if count == 0 {
            break;
        }
        digest.update(&buf[..count]);
    }
    file.read_exact(&mut trailer)?;
    if digest.finalize().as_slice() != expected || trailer != expected {
        return Err(io::Error::other(
            "shared Git index differs from its object ID",
        ));
    }
    Ok(())
}

fn prepare_index(repo: &Repository, base: &str, for_diff: bool) -> io::Result<(TempDir, String)> {
    let temp = crate::spool::temp_root(&repo.root)?;
    let mut builder = tempfile::Builder::new();
    builder.prefix("autoreview-index-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let git = builder.tempdir_in(temp)?;
    let dir = git
        .path()
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF-8 temporary path"))?;
    let sha256 = if base.starts_with("unborn:") {
        match repo
            .read(&["rev-parse", "--show-object-format"], 32)?
            .trim_ascii()
        {
            b"sha256" => true,
            b"sha1" => false,
            _ => return Err(io::Error::other("unsupported Git object format")),
        }
    } else {
        base.len() == 64
    };
    let format = if sha256 {
        "--object-format=sha256"
    } else {
        "--object-format=sha1"
    };
    let split = copy_indexes(repo, git.path(), sha256)?;
    let owned = format!("--git-dir={dir}");
    if for_diff || split {
        repo.read(
            &[
                "init",
                "-q",
                "--bare",
                repo.private_init_template(),
                format,
                dir,
            ],
            1024,
        )?;
        let objects = path_from_git(repo, "objects")?;
        let objects = objects
            .to_str()
            .filter(|p| !p.contains(['\r', '\n']))
            .ok_or_else(|| io::Error::other("invalid Git object store path"))?;
        // Alternates are read-only for this queue. Only the private index may be refreshed.
        fs::write(
            git.path().join("objects/info/alternates"),
            format!("{}\n", objects.replace(std::path::MAIN_SEPARATOR, "/")),
        )?;
        // Check the same private index the diff will consume. Masked entries can
        // hide working edits. Inspect indexed gitlinks through the separate nested
        // state check, using the same copied index as the parent diff.
    }
    if split {
        // A GIT_INDEX_FILE still prefers a shared base from the source Git
        // directory. Flatten the private pair before handing it to ls-files,
        // which must use the original repository’s exclude rules.
        let index = git.path().join("index");
        let modified = index.metadata()?.modified()?;
        repo.read(
            &[&owned, "--work-tree=.", "update-index", "--no-split-index"],
            1024,
        )?;
        fs::OpenOptions::new()
            .write(true)
            .open(index)?
            .set_modified(modified)?;
    }
    Ok((git, owned))
}

struct LocalGit {
    dir: TempDir,
    links: Vec<String>,
    has_ignore_config: bool,
    global_ignore: crate::gitlink::Ignore,
    show_untracked: bool,
}

// Git may run repository-configured clean filters even for ordinary working-tree
// diffs. Read the index through a private Git directory with no executable drivers.
fn local_git(
    repo: &Repository,
    base: &str,
    for_capture: bool,
    projected_autocrlf: Option<&str>,
) -> io::Result<LocalGit> {
    let keys = repo.read(
        &["config", "--includes", "--name-only", "--null", "--list"],
        1_000_000,
    )?;
    let keys = std::str::from_utf8(&keys).map_err(io::Error::other)?;
    let (git, owned) = prepare_index(repo, base, true)?;
    if for_capture && keys.split('\0').any(|k| k.starts_with("diff.")) {
        project_diff_config(repo, git.path())?;
    }
    if keys.split('\0').any(|k| k.starts_with("filter.")) {
        project_filter_requirements(repo, &owned)?;
    }
    // No consumer opens this private Git directory until the full projection is
    // flushed. Keep Git's typed reads, and write the selected values together.
    let mut config = BufWriter::new(
        fs::OpenOptions::new()
            .append(true)
            .open(git.path().join("config"))?,
    );
    let mut setting = |key: &str, value: &str| {
        let (section, field) = key.split_once('.').expect("built-in Git config key");
        writeln!(config, "[{section}]\n\t{field} = {}", quote_config(value))
    };
    let autocrlf = match projected_autocrlf {
        Some(value) => value,
        None => repo.autocrlf(None)?.unwrap_or("false"),
    };
    setting("core.autocrlf", autocrlf)?;
    let mut sparse = false;
    for key in [
        "core.bigfilethreshold",
        "core.filemode",
        "core.eol",
        "core.ignorecase",
        "core.precomposeunicode",
        "core.quotepath",
        "core.symlinks",
        "core.sparsecheckout",
        "core.sparsecheckoutcone",
        "index.sparse",
    ] {
        if keys.split('\0').any(|k| k == key) {
            let kind = match key {
                // Git diff owns the size syntax and uses it to classify regular files as binary.
                "core.bigfilethreshold" => "--no-type",
                "core.eol" => "--type=bool-or-str",
                _ => "--type=bool",
            };
            let value = repo.read(&["config", "--includes", "--null", kind, "--get", key], 128)?;
            let value = std::str::from_utf8(&value)
                .map_err(io::Error::other)?
                .strip_suffix('\0')
                .ok_or_else(|| io::Error::other("invalid Git config response"))?;
            if key == "core.sparsecheckout" {
                sparse = value == "true";
            }
            setting(key, value)?;
        }
    }
    let attrs = path_from_git(repo, "info/attributes")?;
    // Git gives this file priority over every working-tree .gitattributes.
    // Copy only the attribute rules. The private config still owns all drivers.
    let private_info = git.path().join("info");
    fs::create_dir_all(&private_info)?;
    let mut metadata_budget = 16_000_000;
    let ordered = for_capture && keys.split('\0').any(|k| k == "diff.orderfile");
    for (key, filename, selected) in [
        (
            "core.attributesfile",
            "configured-attributes",
            keys.split('\0').any(|k| k == "core.attributesfile"),
        ),
        ("diff.orderfile", "configured-order", ordered),
    ] {
        if !selected {
            continue;
        }
        let configured_path = repo.read(
            &[
                "config",
                "--includes",
                "--null",
                "--type=path",
                "--get",
                key,
            ],
            32768,
        )?;
        let raw = configured_path
            .strip_suffix(&[0])
            .ok_or_else(|| io::Error::other("invalid configured Git rules path"))?;
        let dest = private_info.join(filename);
        let copied = crate::evidence::copy_git_rules(
            repo,
            std::str::from_utf8(raw).map_err(io::Error::other)?,
            &mut fs::File::create_new(&dest)?,
            &mut metadata_budget,
        )?;
        // An unreadable attributes file suppresses the user's default rules.
        // Git opens the order file only for a nonempty tracked diff queue.
        if !copied && key == "diff.orderfile" {
            fs::remove_file(&dest)?;
        }
        let path = dest
            .to_str()
            .ok_or_else(|| io::Error::other("invalid private Git rules path"))?;
        setting(key, path)?;
    }
    config.flush()?;
    if sparse {
        // The sparse file is per worktree. Git must classify skipped paths
        // with the same rules that the private index's diff will use.
        copy_git_metadata(
            &path_from_git(repo, "info/sparse-checkout")?,
            &private_info.join("sparse-checkout"),
            &mut metadata_budget,
        )?;
    }
    if let Err(e) = copy_git_metadata(
        &attrs,
        &private_info.join("attributes"),
        &mut metadata_budget,
    ) && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e);
    }
    let tracked = repo.read(
        &[&owned, "--work-tree=.", "ls-files", "-v", "--stage", "-z"],
        16_000_000,
    )?;
    let mut skipped = if sparse {
        Some(BufWriter::new(tempfile::tempfile_in(git.path())?))
    } else {
        None
    };
    for entry in tracked.split(|&b| b == 0).filter(|entry| !entry.is_empty()) {
        let mut fields = entry.splitn(2, |&byte| byte == b'\t');
        let metadata = fields.next().unwrap();
        if metadata.ends_with(b" 0")
            && [b"H 100644 ", b"H 100755 ", b"H 120000 ", b"H 160000 "]
                .iter()
                .any(|prefix| metadata.starts_with(*prefix))
        {
            continue;
        }
        if let (Some(input), Some(path)) = (skipped.as_mut(), fields.next())
            && metadata.starts_with(b"S ")
            && metadata.ends_with(b" 0")
        {
            input.write_all(path)?;
            input.write_all(&[0])?;
            continue;
        }
        return Err(io::Error::other(
            "masked, unmerged or nonregular entry outside native local admission",
        ));
    }
    if let Some(writer) = skipped {
        let mut input = writer.into_inner()?;
        if input.stream_position()? != 0 {
            input.rewind()?;
            if sparse::includes_skipped(repo, git.path(), &owned, input)? {
                return Err(io::Error::other(
                    "masked index entry inside the sparse checkout",
                ));
            }
        }
    }
    let links = crate::gitlink::index_paths(&tracked)?
        .into_iter()
        .map(|p| {
            std::str::from_utf8(p)
                .map(str::to_owned)
                .map_err(io::Error::other)
        })
        .collect::<io::Result<_>>()?;
    let status_keys = if for_capture { "" } else { keys };
    Ok(LocalGit {
        dir: git,
        links,
        has_ignore_config: status_keys
            .split('\0')
            .any(|k| k.starts_with("submodule.") && k.ends_with(".ignore")),
        global_ignore: if status_keys
            .split('\0')
            .any(|k| k == "diff.ignoresubmodules")
        {
            ordered_status_setting(
                repo,
                "diff.ignoreSubmodules",
                "--no-type",
                crate::gitlink::Ignore::None,
                crate::gitlink::Ignore::parse,
            )?
        } else {
            crate::gitlink::Ignore::None
        },
        show_untracked: !status_keys
            .split('\0')
            .any(|k| k == "status.showuntrackedfiles")
            || nested_shows_untracked(repo)?,
    })
}

pub(crate) fn snapshot_index(repo: &Repository, head: &str) -> io::Result<TempDir> {
    Ok(prepare_index(repo, head, false)?.0)
}

// Automatic selection follows the parent's submodule ignore settings. Explicit
// evidence requires clean child contents as reported by --ignore-submodules=none.
#[derive(Clone, Copy)]
enum DirtyCheck {
    Auto,
    Nested { untracked: bool },
    Evidence,
}

fn dirty_link(
    repo: &Repository,
    rel: &str,
    check: DirtyCheck,
    projected_autocrlf: Option<&str>,
) -> io::Result<bool> {
    if !crate::path_policy::canonical(rel) {
        return Err(io::Error::other("invalid tracked gitlink path"));
    }
    let path = repo.root.join(rel);
    match path.symlink_metadata() {
        Ok(meta) if meta.is_dir() => repo.nested_link(rel)?.map_or(Ok(false), |nested| {
            check_dirty(&nested, check, projected_autocrlf)
        }),
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn dirty(repo: &Repository) -> io::Result<bool> {
    check_dirty(repo, DirtyCheck::Auto, repo.projected_autocrlf()?)
}

// Git validates every status/diff declaration, even for a repository without
// links. The last value wins only after all preceding values parsed successfully.
fn ordered_status_setting<T>(
    repo: &Repository,
    key: &str,
    kind: &str,
    default: T,
    parse: impl Fn(&str) -> Option<T>,
) -> io::Result<T> {
    let raw = repo.read(
        &["config", "--includes", "--null", kind, "--get-all", key],
        1_000_000,
    )?;
    std::str::from_utf8(&raw)
        .map_err(io::Error::other)?
        .split_terminator('\0')
        .try_fold(default, |_, value| {
            parse(value).ok_or_else(|| io::Error::other(format!("invalid Git {key} setting")))
        })
}

fn nested_shows_untracked(repo: &Repository) -> io::Result<bool> {
    ordered_status_setting(
        repo,
        "status.showUntrackedFiles",
        "--type=bool-or-str",
        true,
        |value| match value {
            "false" => Some(false),
            "true" | "normal" | "all" => Some(true),
            _ => None,
        },
    )
}

fn check_dirty(
    repo: &Repository,
    check: DirtyCheck,
    projected_autocrlf: Option<&str>,
) -> io::Result<bool> {
    use crate::gitlink::Ignore;
    let head = repo.head_state()?;
    let local = local_git(repo, &head, false, projected_autocrlf)?;
    let show_untracked = match check {
        DirtyCheck::Nested { untracked: true } | DirtyCheck::Evidence => local.show_untracked,
        DirtyCheck::Nested { untracked: false } => false,
        DirtyCheck::Auto => true,
    };
    if show_untracked
        && !repo
            .files(false, 16_000_000, Some(&local.dir.path().join("index")))?
            .paths
            .is_empty()
    {
        return Ok(true);
    }
    let dir = format!("--git-dir={}", local.dir.path().display());
    // Parent Git compares only tracked paths and pins. Each nested repository
    // gets its own private index and cannot supply executable filter settings.
    let changed = |staged| {
        let mut args = vec![
            dir.as_str(),
            "--work-tree=.",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--ignore-submodules=dirty",
            "--name-only",
            "-z",
        ];
        if staged {
            args.push("--cached");
            if !head.starts_with("unborn:") {
                args.push(&head);
            }
        }
        repo.read(&args, 16_000_000)
    };
    // Git status always reports a staged pin, including an ignore=all link.
    if !changed(true)?.is_empty() {
        return Ok(true);
    }
    let working = changed(false)?;
    let policies = if matches!(check, DirtyCheck::Evidence) {
        BTreeMap::new()
    } else {
        crate::gitlink::status_policies(
            repo,
            &local.links,
            &dir,
            local.has_ignore_config,
            local.global_ignore,
            matches!(check, DirtyCheck::Nested { .. }) && show_untracked,
        )?
    };
    for path in working.split(|&b| b == 0).filter(|p| !p.is_empty()) {
        if policies.get(std::str::from_utf8(path).map_err(io::Error::other)?) != Some(&Ignore::All)
        {
            return Ok(true);
        }
    }
    for rel in local.links {
        let nested = match policies.get(&rel) {
            Some(Ignore::All | Ignore::Dirty) => continue,
            Some(policy) => DirtyCheck::Nested {
                untracked: *policy == Ignore::None,
            },
            None => DirtyCheck::Evidence,
        };
        if dirty_link(repo, &rel, nested, projected_autocrlf)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ascii_json(s: &str) -> String {
    use std::fmt::Write;
    let quoted = serde_json::to_string(s).expect("string serialization");
    let mut out = String::new();
    for c in quoted.chars() {
        if c < '\u{7f}' {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                write!(out, "\\u{unit:04x}").unwrap();
            }
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq)]
enum Layer {
    Both,
    Index,
    Working,
}

fn render_order<'a>(
    paths: &'a BTreeSet<String>,
    staged: &'a Changes,
    unstaged: &'a Changes,
    untracked: &BTreeSet<&str>,
) -> Vec<(&'a String, Layer)> {
    // The release emits Git's staged queue, then its working queue, then
    // untracked paths. Merge adjacent transitions only, preserving this order.
    let mut ranked = Vec::new();
    for (path, change) in staged {
        ranked.push((0, change.position, path));
    }
    for (path, change) in unstaged {
        if !untracked.contains(path.as_str()) {
            ranked.push((1, change.position, path));
        }
    }
    ranked.extend(
        paths
            .iter()
            .filter(|path| untracked.contains(path.as_str()))
            .map(|path| (2, 0, path)),
    );
    ranked.sort_unstable();
    let mut units = Vec::with_capacity(ranked.len());
    for (queue, _, path) in ranked {
        if let Some((_, layer)) = units.last_mut().filter(|(prior, _)| *prior == path) {
            *layer = Layer::Both;
        } else {
            units.push((
                path,
                if queue == 0 {
                    Layer::Index
                } else {
                    Layer::Working
                },
            ));
        }
    }
    units
}

#[derive(PartialEq, Eq)]
pub struct ChangeCounts {
    pub staged: usize,
    pub unstaged: usize,
    pub untracked: usize,
}

fn capture_active(signal: &AtomicUsize) -> io::Result<()> {
    if signal.load(Ordering::Acquire) != 0 {
        return Err(io::Error::other("local source capture interrupted"));
    }
    Ok(())
}

pub fn capture(
    repo: &Repository,
    base: String,
    explicit: bool,
    limit: usize,
    max_prompt_bytes: usize,
    total_prompt_bytes: usize,
    signal: &AtomicUsize,
) -> io::Result<Candidate> {
    capture_active(signal)?;
    let projected_autocrlf = repo.projected_autocrlf()?;
    let LocalGit {
        dir: tmp, links, ..
    } = local_git(repo, &base, true, projected_autocrlf)?;
    let dir = format!("--git-dir={}", tmp.path().display());
    let mut omitted_tracked = BTreeSet::new();
    // Inspect nested contents through their own private indexes. Parent Git
    // captures only pointer transitions, so its diff never runs nested filters.
    for rel in links {
        if dirty_link(repo, &rel, DirtyCheck::Evidence, projected_autocrlf)? {
            if crate::path_policy::sensitive(&rel, true, false) {
                omitted_tracked.insert(rel);
            } else {
                return Err(io::Error::other(
                    "uncommitted submodule contents are not bundled; commit them or use branch mode",
                ));
            }
        }
    }
    let extra = repo
        .files(false, limit, Some(&tmp.path().join("index")))?
        .paths;
    let mut untracked: BTreeSet<_> = std::str::from_utf8(&extra)
        .map_err(io::Error::other)?
        .split_terminator('\0')
        .collect();
    let untracked_count = untracked.len();
    untracked.retain(|path| {
        !crate::path_policy::sensitive(path, false, true) && !repo.root.join(path).is_symlink()
    });
    let mut patches = PatchStore {
        signal,
        spool: Spool::new(&repo.root)?,
        remaining: limit,
        max_prompt_bytes,
        total_prompt_bytes,
    };
    let (staged, mut unstaged) =
        patches.tracked(repo, &dir, &base, &untracked, &mut omitted_tracked, limit)?;
    let unborn = base.starts_with("unborn:");
    for c in unstaged.values_mut() {
        c.bind_working_pin()?;
    }
    use crate::gitlink::{Mappings, Source};
    let staged_pins = staged
        .values()
        .any(Change::link)
        .then(|| {
            Mappings::read(
                repo,
                if unborn {
                    Source::Absent
                } else {
                    Source::Commit(&base)
                },
                Source::Index(&dir),
            )
        })
        .transpose()?;
    let working_pins = unstaged
        .values()
        .any(Change::link)
        .then(|| Mappings::read(repo, Source::Index(&dir), Source::Working))
        .transpose()?;

    let omitted = (omitted_tracked.len(), untracked_count - untracked.len());
    let paths: BTreeSet<_> = staged
        .keys()
        .chain(unstaged.keys())
        .map(String::as_str)
        .chain(untracked.iter().copied())
        .map(str::to_owned)
        .collect();
    if paths.is_empty() && omitted == (0, 0) && !explicit {
        return Err(io::Error::other("no local changes to review"));
    }
    let mut evidence = crate::spool::Spool::new(&repo.root)?;
    if paths.is_empty() && omitted == (0, 0) {
        evidence.append(&format!("# Selected Local Scope\nbase: {base}\nZero selected changes: base, index and working tree agree; no untracked inputs.\n"))?;
    }
    let mut sources = Store::new(&repo.root, signal)?;
    let patch_reader = std::sync::Arc::new(std::sync::Mutex::new(patches.spool.reader()?));
    let mut files = Vec::new();
    let mut mixed = BTreeMap::new();
    let mut single_line_paths = BTreeSet::new();
    let mut bounded_bytes = 0;
    for (path, layer) in render_order(&paths, &staged, &unstaged, &untracked) {
        let mut span = crate::plan::FileSpan::new(path, evidence.len());
        let a = staged.get(path);
        let b = unstaged.get(path);
        let new = untracked.contains(path.as_str());
        // Only regular tracked queues can have a spooled patch. Special entries
        // and untracked source still share the bounded metadata/text allowance.
        let streamed = a
            .or(b)
            .is_some_and(|change| matches!(change.patch, Patch::Spooled(_)));
        let start = evidence.len();
        let remaining = limit - bounded_bytes;
        if a.is_some_and(Change::pin_only) || b.is_some_and(Change::pin_only) {
            single_line_paths.insert(path.clone());
        }
        if a.is_some_and(Change::link) && (new || b.is_some())
            || b.is_some_and(Change::link) && a.is_some()
        {
            return Err(io::Error::other(
                "mixed gitlink transitions have no line-attributable source versions",
            ));
        }
        if let Some(staged) = a.filter(|_| new || b.is_some()) {
            // Mixed findings cite regular base and index versions. A link
            // blob is a target name, even on hosts that check it out as a file.
            if [staged.old_mode.as_str(), staged.new_mode.as_str()].contains(&"120000") {
                return Err(io::Error::other("mixed source requires regular Git blobs"));
            }
        }
        if !crate::path_policy::canonical(path) {
            return Err(io::Error::other("local path outside native admission"));
        }
        let source_limit = if streamed {
            max_prompt_bytes
        } else {
            remaining
        };
        let cached = mixed.get(path).map(|record: &Record| &record.working);
        let fresh = if cached.is_none()
            && (new || (a.is_some() && b.is_some()) || a.is_some_and(|c| c.new_mode == "000000"))
        {
            Some(Version::working(repo, path, source_limit, &mut sources)?)
        } else {
            None
        };
        let working = cached.or(fresh.as_ref());
        if a.is_some_and(|c| c.new_mode == "000000")
            && working.as_ref().is_some_and(|v| v.body.is_some())
            && !new
        {
            return Err(io::Error::other(
                "staged deletion was re-added outside untracked membership",
            ));
        }
        if let Some(c) = a.filter(|_| layer != Layer::Working) {
            span.section(evidence.len(), "staged diff", true);
            evidence.append("\n# Staged Diff\n")?;
            c.deletion_identity(&mut evidence)?;
            c.append_pin(path, "base -> index", staged_pins.as_ref(), &mut evidence)?;
            c.append_patch(&patches.spool, &mut evidence, total_prompt_bytes, signal)?;
        }
        let untracked_section = if new {
            let content = working
                .as_ref()
                .and_then(|v| v.body.as_ref())
                .ok_or_else(|| io::Error::other("untracked file disappeared"))?
                .bounded_string(remaining, signal)?;
            use std::fmt::Write;
            let mut section = format!("# Untracked File\npath: {}", ascii_json(path));
            let lines = content
                .split_inclusive('\n')
                .chain(content.is_empty().then_some(""));
            for (i, line) in lines.enumerate() {
                write!(section, "\nsource-line {}: {}", i + 1, ascii_json(line)).unwrap();
                if section.len() > remaining.saturating_sub(evidence.len() - start) {
                    return Err(io::Error::other(
                        "untracked candidate exceeds the native capture limit",
                    ));
                }
            }
            Some(section)
        } else {
            None
        };
        if (new || b.is_some()) && layer != Layer::Index {
            span.section(
                evidence.len(),
                if new {
                    "numbered untracked source"
                } else {
                    "unstaged diff"
                },
                !new,
            );
            evidence.append("\n# Unstaged Diff\n")?;
            if let Some(change) = b {
                change.deletion_identity(&mut evidence)?;
                change.append_pin(
                    path,
                    "index -> working_tree",
                    working_pins.as_ref(),
                    &mut evidence,
                )?;
            }
            if let Some(section) = &untracked_section {
                evidence.append(section)?;
            } else if let Some(change) = b {
                change.append_patch(&patches.spool, &mut evidence, total_prompt_bytes, signal)?;
            }
        }
        if let Some(c) = a.filter(|_| new || b.is_some()) {
            let record = match mixed.entry(path.clone()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    if b.is_some_and(|v| v.before != c.after || v.old_mode != c.new_mode) {
                        return Err(io::Error::other("staged and unstaged queues disagree"));
                    }
                    let staged_patch = c.span(&patch_reader, &mut sources)?;
                    let working_patch = match &untracked_section {
                        Some(section) => sources.save(section)?,
                        None => b
                            .ok_or_else(|| io::Error::other("missing mixed working patch"))?
                            .span(&patch_reader, &mut sources)?,
                    };
                    let allowance = if streamed {
                        source_limit
                    } else {
                        max_prompt_bytes.min(source_limit.saturating_sub(evidence.len() - start))
                    };
                    entry.insert(Record::freeze(
                        repo,
                        path,
                        &base,
                        c,
                        (&staged_patch, &working_patch),
                        fresh.ok_or_else(|| io::Error::other("missing mixed working snapshot"))?,
                        mixed::Capture {
                            store: &mut sources,
                            budget: allowance,
                        },
                    )?)
                }
            };
            let suffix = evidence.len();
            span.repeated_suffix = Some(suffix);
            record.append_context(
                path,
                &mut evidence,
                max_prompt_bytes.min(total_prompt_bytes.saturating_sub(suffix)),
                signal,
            )?;
        }
        let span_bytes = evidence.len() - start;
        if !streamed {
            if span_bytes > remaining {
                return Err(io::Error::other(
                    "local candidate exceeds the native capture limit",
                ));
            }
            bounded_bytes += span_bytes;
        }
        files.push(span);
    }
    Ok(Candidate {
        local_counts: Some(ChangeCounts {
            staged: staged.len(),
            unstaged: unstaged.len(),
            untracked: untracked.len(),
        }),
        gitlink_manifest: None,
        single_line_paths,
        images: Default::default(),
        commit: base,
        parent: None,
        paths,
        omitted,
        evidence,
        files,
        mixed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(
        repo: &Repository,
        base: String,
        explicit: bool,
        limit: usize,
        prompt_budget: usize,
        capacity: usize,
    ) -> io::Result<Candidate> {
        super::capture(
            repo,
            base,
            explicit,
            limit,
            prompt_budget,
            capacity,
            &AtomicUsize::new(0),
        )
    }
    use std::process::Command;

    fn git(repo: &Path, args: &[&str]) {
        assert!(
            Command::new("git")
                .current_dir(repo)
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgSign=false"
                ])
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        );
    }

    fn rejects_mixed_before_spooling(limit: usize) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        git(root, &["init", "-q", "--template="]);
        let path = root.join("mixed.txt");
        fs::write(&path, "base\n").unwrap();
        git(root, &["add", "--", "mixed.txt"]);
        git(root, &["commit", "-qm", "base"]);
        let repo = Repository::open(root).unwrap();
        let head = repo.pin("HEAD").unwrap();
        for stage in ["index", "working"] {
            let body = format!("{stage} {}\n", "x".repeat(490));
            let mut out = BufWriter::new(fs::OpenOptions::new().append(true).open(&path).unwrap());
            let rows = (limit / 2 + limit / 16) / body.len();
            for _ in 0..rows {
                out.write_all(body.as_bytes()).unwrap();
            }
            out.flush().unwrap();
            // Git for Windows can see stale file metadata while a writer is open.
            drop(out);
            let args = if stage == "index" {
                git(root, &["add", "--", "mixed.txt"]);
                &["diff", "--cached", "--numstat", "--", "mixed.txt"][..]
            } else {
                &["diff", "--numstat", "--", "mixed.txt"][..]
            };
            assert_eq!(
                repo.read(args, 128).unwrap(),
                format!("{rows}\t0\tmixed.txt\n").as_bytes(),
                "Git did not observe the expected {stage} rows"
            );
        }
        let private = local_git(&repo, &head, true, repo.projected_autocrlf().unwrap())
            .unwrap()
            .dir;
        let mut store = PatchStore {
            signal: &AtomicUsize::new(0),
            spool: Spool::new(root).unwrap(),
            remaining: limit,
            max_prompt_bytes: limit,
            total_prompt_bytes: usize::MAX,
        };
        let err = match store.tracked(
            &repo,
            &format!("--git-dir={}", private.path().display()),
            &head,
            &BTreeSet::new(),
            &mut BTreeSet::new(),
            limit,
        ) {
            Ok((index, working)) => panic!(
                "admitted over-budget mixed evidence: index {:?}, working {:?}, spooled {} bytes",
                index.keys(),
                working.keys(),
                store.spool.len()
            ),
            Err(err) => err,
        };
        assert_eq!(err.to_string(), mixed::capacity().to_string());
        assert_eq!(store.remaining, limit);
        assert_eq!(store.spool.reader().unwrap().metadata().unwrap().len(), 0);
    }

    #[test]
    fn mixed_queues_share_a_budget_before_spooling() {
        rejects_mixed_before_spooling(16 * 1024);
    }

    #[test]
    #[ignore = "large Git fixture for local capture qualification"]
    fn large_mixed_queues_are_rejected_before_spooling() {
        rejects_mixed_before_spooling(crate::plan::CAPTURE_LIMIT);
    }

    #[test]
    fn tracked_patches_stream_past_the_limit_while_mixed_snapshots_stay_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        git(root, &["init", "-q", "--template="]);
        let paths = ["a.txt", "b.txt", "c.txt", "d.txt"];
        for path in paths {
            fs::write(root.join(path), "base\n").unwrap();
        }
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "base"]);
        let repo = Repository::open(root).unwrap();
        let head = repo.pin("HEAD").unwrap();
        for path in paths {
            fs::write(
                root.join(path),
                format!(
                    "base\n{path} {}\ndiff --git literal source payload 界",
                    "x".repeat(3200)
                ),
            )
            .unwrap();
        }
        for staged in [0, 2, 4] {
            git(root, &["reset", "-q", "HEAD", "--", "."]);
            for path in &paths[..staged] {
                git(root, &["add", "--", path]);
            }
            let candidate = capture(&repo, head.clone(), false, 8192, 8192, 32_768).unwrap();
            assert!(candidate.evidence.len() > 8192);
            let mut reader = candidate.evidence.reader().unwrap();
            reader.rewind().unwrap();
            let mut evidence = String::new();
            reader.read_to_string(&mut evidence).unwrap();
            assert_eq!(
                evidence
                    .matches("+diff --git literal source payload 界\n\\ No newline at end of file")
                    .count(),
                paths.len()
            );
            let mut rest = evidence.as_str();
            for (file, path) in candidate.files.iter().zip(paths) {
                assert_eq!(file.path, path);
                rest = rest.split_once(&format!("+{path} ")).unwrap().1;
            }
            assert_eq!(candidate.files.len(), 4);
            if staged == 2 {
                // Each queue fits separately. Together they exceed what the
                // requested passes could carry, before any per-pass framing.
                let err = capture(&repo, head.clone(), false, 8192, 8192, 8192)
                    .err()
                    .expect("combined ordinary patches must exceed the prompt capacity");
                assert!(err.to_string().contains("total prompt capacity"));
            }
        }
        fs::write(root.join("a.txt"), "oversize\n".repeat(1200)).unwrap();
        assert!(capture(&repo, head.clone(), false, 8192, 8192, 32_768).is_err()); // mixed snapshots remain bounded
        git(root, &["reset", "-q", "HEAD", "--", "."]);
        assert!(
            capture(&repo, head, false, 8192, 8192, 32_768)
                .unwrap()
                .evidence
                .len()
                > 8192
        );
    }

    #[test]
    fn status_honors_submodule_visibility_without_hiding_local_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let nested = root.join("dep");
        fs::create_dir(&nested).unwrap();
        for repo in [root, &nested] {
            git(repo, &["init", "-q", "--template="]);
            git(repo, &["config", "core.autocrlf", "false"]);
        }
        fs::write(nested.join("tracked"), "base\n").unwrap();
        git(&nested, &["add", "tracked"]);
        git(&nested, &["commit", "-qm", "base"]);
        fs::write(root.join(".gitmodules"),
            "[submodule \"named.dependency\"]\n path = dep\n url = https://example.invalid/dep.git\n"
        ).unwrap();
        git(root, &["add", ".gitmodules", "dep"]);
        git(root, &["commit", "-qm", "base"]);
        let repo = Repository::open(root).unwrap();
        let ignores = |value| {
            git(
                root,
                &["config", "submodule.named.dependency.ignore", value],
            )
        };
        let selected = || dirty(&repo).unwrap();
        let strict = || {
            check_dirty(
                &repo,
                DirtyCheck::Evidence,
                repo.projected_autocrlf().unwrap(),
            )
            .unwrap()
        };

        fs::write(nested.join("new"), "untracked\n").unwrap();
        assert!(!selected() && strict());
        ignores("none");
        assert!(selected());
        git(&nested, &["config", "status.showUntrackedFiles", "no"]);
        assert!(!selected() && !strict());
        fs::write(nested.join("tracked"), "child edit\n").unwrap();
        for staged in [false, true] {
            if staged {
                git(&nested, &["add", "tracked"]);
            }
            for policy in ["none", "untracked", "dirty", "all"] {
                ignores(policy);
                assert!(strict());
            }
        }
        git(&nested, &["reset", "--hard", "HEAD"]);
        let child = repo.nested_link("dep").unwrap().unwrap();
        for (value, expected) in [
            ("off", false),
            ("false", false),
            ("yes", true),
            ("true", true),
        ] {
            git(&nested, &["config", "status.showUntrackedFiles", value]);
            assert_eq!(nested_shows_untracked(&child).unwrap(), expected);
        }
        git(&nested, &["config", "--unset", "status.showUntrackedFiles"]);
        let config = nested.join(".git/config");
        let mut declared = fs::read_to_string(&config).unwrap();
        declared.push_str("\n[status]\nshowUntrackedFiles\n");
        fs::write(config, declared).unwrap();
        assert!(nested_shows_untracked(&child).unwrap());
        git(&nested, &["config", "--unset", "status.showUntrackedFiles"]);
        let key = "status.showUntrackedFiles";
        for (first, last, expected) in [
            ("off", "all", Some(true)),
            ("normal", "true", Some(true)),
            ("all", "off", Some(false)),
            ("typo", "no", None),
        ] {
            git(&nested, &["config", "--add", key, first]);
            git(&nested, &["config", "--add", key, last]);
            assert_eq!(nested_shows_untracked(&child).ok(), expected);
            git(&nested, &["config", "--unset-all", key]);
        }
        ignores("untracked");
        assert!(!selected(), "auto status should ignore the untracked child");
        assert!(
            strict(),
            "local evidence should account for the untracked child"
        );
        fs::write(nested.join("tracked"), "working\n").unwrap();
        assert!(selected());
        for policy in ["dirty", "all"] {
            ignores(policy);
            assert!(!selected() && strict());
            assert!(
                capture(
                    &repo,
                    repo.head_state().unwrap(),
                    false,
                    1_000_000,
                    1_000_000,
                    1_000_000
                )
                .is_err()
            );
        }
        git(&nested, &["commit", "-qam", "new pin"]);
        assert!(!selected());
        ignores("dirty");
        assert!(selected());
        ignores("all");
        git(root, &["add", "dep"]);
        assert!(selected());
        git(root, &["commit", "-qm", "pin"]);
        // The mapping name is independent of the path. Local config overrides
        // the committed .gitmodules setting; it can restore visibility as well.
        git(
            root,
            &[
                "config",
                "--file",
                ".gitmodules",
                "submodule.named.dependency.ignore",
                "all",
            ],
        );
        git(root, &["commit", "-qam", "ignore dep"]);
        git(
            root,
            &["config", "--unset", "submodule.named.dependency.ignore"],
        );
        assert!(!selected());
        git(root, &["sparse-checkout", "set", "--no-cone", "/dep"]);
        assert!(!root.join(".gitmodules").exists());
        fs::write(nested.join("tracked"), "sparse working change\n").unwrap();
        assert!(!selected() && strict());
        ignores("none");
        assert!(selected());
        git(root, &["sparse-checkout", "disable"]);
        let visible = "[submodule \"libs/api..v2\"]\npath=dep\nignore=none\n";
        let hidden = "[submodule \"zulu\"]\npath=dep\nignore=dirty\n";
        for (first, last, dirty) in [(visible, hidden, false), (hidden, visible, true)] {
            fs::write(root.join(".gitmodules"), format!("{first}{last}")).unwrap();
            git(root, &["commit", "-qam", "ordered path mapping"]);
            assert_eq!(selected(), dirty);
            assert!(strict());
        }
        fs::write(
            root.join(".gitmodules"),
            format!("{visible}[submodule \"\"]\npath=dep\nignore=dirty\n"),
        )
        .unwrap();
        git(root, &["commit", "-qam", "unnamed section"]);
        assert!(selected());
        git(
            root,
            &["config", "--add", "submodule.libs/api..v2.ignore", "typo"],
        );
        git(
            root,
            &["config", "--add", "submodule.libs/api..v2.ignore", "dirty"],
        );
        assert!(!selected());
        git(root, &["rm", "--cached", "dep"]);
        git(root, &["commit", "-qm", "remove gitlink"]);
        git(root, &["config", "--add", "diff.ignoreSubmodules", "typo"]);
        git(root, &["config", "--add", "diff.ignoreSubmodules", "dirty"]);
        assert!(
            dirty(&repo)
                .unwrap_err()
                .to_string()
                .contains("invalid Git diff.ignoreSubmodules")
        );
    }

    #[test]
    fn private_attributes_bind_repository_rules_and_keep_git_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        git(root, &["init", "-q", "--template="]);
        git(root, &["config", "core.attributesFile", "./rules/attrs"]);
        fs::create_dir(root.join("rules")).unwrap();
        fs::write(root.join("rules/attrs"), "*.txt -diff\n").unwrap();
        fs::write(root.join(".gitattributes"), "visible.txt diff\n").unwrap();
        let repo = Repository::open(root).unwrap();
        let head = repo.head_state().unwrap();
        let private = local_git(&repo, &head, true, None).unwrap().dir;
        fs::write(root.join("rules/attrs"), "*.txt diff\n").unwrap();
        let flag = format!("--git-dir={}", private.path().display());
        assert_eq!(
            repo.read(
                &[
                    &flag,
                    "--work-tree=.",
                    "check-attr",
                    "diff",
                    "--",
                    "visible.txt",
                    "other.txt"
                ],
                1024
            )
            .unwrap(),
            b"visible.txt: diff: set\nother.txt: diff: unset\n"
        );
        let outside = tempfile::NamedTempFile::new().unwrap();
        git(
            root,
            &[
                "config",
                "core.attributesFile",
                outside.path().to_str().unwrap(),
            ],
        );
        assert!(local_git(&repo, &head, true, None).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("rules"), root.join("linked")).unwrap();
            git(root, &["config", "core.attributesFile", "linked/attrs"]);
            assert!(local_git(&repo, &head, true, None).is_err());
        }
    }

    #[test]
    fn private_diff_settings_round_trip_through_git() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        git(root, &["init", "-q", "--template="]);
        let key = r#"diff.Guide."v2"\notes.xfuncname"#;
        let values = ["!^old\n^[a-z]+", "  ^(guide|note)\t# \\"];
        for value in values {
            git(root, &["config", "--add", key, value]);
        }
        git(
            root,
            &["config", "diff.Guide.textconv", "unused-fixture-command"],
        );
        git(root, &["config", "diff.tool", "unused-fixture-tool"]);
        let repo = Repository::open(root).unwrap();
        let (private, flag) = prepare_index(&repo, &repo.head_state().unwrap(), true).unwrap();
        project_diff_config(&repo, private.path()).unwrap();
        assert_eq!(
            repo.read(&[&flag, "config", "--null", "--get-all", key], 2048)
                .unwrap(),
            repo.read(&["config", "--null", "--get-all", key], 2048)
                .unwrap()
        );
        let config = fs::read_to_string(private.path().join("config")).unwrap();
        assert!(!config.contains("unused-fixture-command"));
        assert!(!config.contains("unused-fixture-tool"));
    }

    #[test]
    fn captures_staged_unstaged_untracked_and_empty_explicit_scope() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        git(root, &["init", "-q", "--template="]);
        for path in ["staged.js", "unstaged.js", "mixed.js", "readded.js"] {
            fs::write(root.join(path), "// base\n").unwrap();
        }
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "base"]);
        let repo = Repository::open(root).unwrap();
        let head = repo.pin("HEAD").unwrap();
        assert!(capture(&repo, head.clone(), false, 512000, 512000, 512000).is_err());
        assert!(
            capture(&repo, head.clone(), true, 512000, 512000, 512000)
                .unwrap()
                .paths
                .is_empty()
        );
        for path in ["staged.js", "mixed.js"] {
            fs::write(root.join(path), "// index α\n").unwrap();
        }
        git(root, &["add", "staged.js", "mixed.js"]);
        git(root, &["rm", "--cached", "--", "readded.js"]);
        for path in ["unstaged.js", "mixed.js", "new.js", "readded.js"] {
            fs::write(root.join(path), "// working β\n").unwrap();
        }
        let result = capture(&repo, head.clone(), false, 512000, 512000, 512000).unwrap();
        assert_eq!(result.paths.len(), 5);
        assert_eq!(
            result
                .files
                .iter()
                .map(|file| file.path.as_str())
                .collect::<Vec<_>>(),
            [
                "mixed.js",
                "readded.js",
                "staged.js",
                "mixed.js",
                "unstaged.js",
                "new.js",
                "readded.js"
            ]
        );
        assert_eq!(result.mixed.len(), 2);
        let active = AtomicUsize::new(0);
        let m = &result.mixed["mixed.js"];
        assert_eq!(
            m.index_removed
                .row(1, m.base.body.as_ref().unwrap(), &active)
                .unwrap()
                .unwrap()
                .bounded_string(64, &active)
                .unwrap(),
            "// base"
        );
        assert_eq!(
            m.working_removed
                .row(1, m.index.body.as_ref().unwrap(), &active)
                .unwrap()
                .unwrap()
                .bounded_string(64, &active)
                .unwrap(),
            "// index α"
        );
        let readded = &result.mixed["readded.js"];
        assert!(readded.index.body.is_none());
        assert_eq!(
            readded
                .working
                .body
                .as_ref()
                .unwrap()
                .bounded_string(64, &active)
                .unwrap(),
            "// working β\n"
        );

        git(root, &["config", "diff.custom.textconv", "fixture"]);
        assert_eq!(
            capture(&repo, head.clone(), false, 512000, 512000, 512000)
                .unwrap()
                .paths,
            result.paths
        );
        git(root, &["config", "diff.orderFile", "order"]);
        assert!(capture(&repo, head.clone(), false, 512000, 512000, 512000).is_err());
        fs::write(root.join("order"), "staged.js\nmixed.js\nreadded.js\n").unwrap();
        let ordered = capture(&repo, head, false, 512000, 512000, 512000).unwrap();
        assert_eq!(
            ordered
                .files
                .iter()
                .map(|file| file.path.as_str())
                .collect::<Vec<_>>(),
            [
                "staged.js",
                "mixed.js",
                "readded.js",
                "mixed.js",
                "unstaged.js",
                "new.js",
                "order",
                "readded.js"
            ]
        );
    }
}
