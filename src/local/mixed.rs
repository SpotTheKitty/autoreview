//! References into the private capture file. Every reader tracks its own offset;
//! Git patches, predecessor lines and retained source versions can be read together.
use crate::commit::segments;
use crate::spool::{Spool, TextKind};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex};

pub(super) type Backing = Arc<Mutex<File>>;

pub(super) fn capacity() -> io::Error {
    io::Error::other("mixed source context exceeds the selected prompt budget")
}

pub(super) struct Capture<'a> {
    pub store: &'a mut Store,
    pub budget: usize,
}

pub(super) struct Store {
    pub spool: Spool,
    backing: Backing,
}

impl Store {
    pub fn new(root: &Path) -> io::Result<Self> {
        let spool = Spool::new(root)?;
        let backing = Arc::new(Mutex::new(spool.reader()?));
        Ok(Self { spool, backing })
    }

    pub fn since(&self, start: usize) -> Span {
        Span::new(&self.backing, start..self.spool.len())
    }

    pub fn save(&mut self, text: &str) -> io::Result<Span> {
        let start = self.spool.len();
        self.spool.append(text)?;
        Ok(self.since(start))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Span {
    backing: Backing,
    range: Range<usize>,
}

impl Span {
    pub(super) fn new(backing: &Backing, range: Range<usize>) -> Self {
        Self {
            backing: Arc::clone(backing),
            range,
        }
    }

    pub fn len(&self) -> usize {
        self.range.len()
    }

    fn slice(&self, range: Range<usize>) -> Self {
        debug_assert!(range.end <= self.len());
        Self::new(
            &self.backing,
            self.range.start + range.start..self.range.start + range.end,
        )
    }

    pub(super) fn reader(&self) -> impl Read + '_ {
        SpanReader {
            span: self,
            offset: 0,
        }
    }

    pub(super) fn append_to(&self, target: &mut Spool) -> io::Result<()> {
        target.append_text(TextKind::Source, self.reader(), |_| {})?;
        Ok(())
    }

    pub(super) fn visit(&self, mut consume: impl FnMut(&str) -> io::Result<()>) -> io::Result<()> {
        segments(self.reader(), |text, invalid| {
            if !invalid.is_empty() {
                return Err(io::Error::other("invalid frozen source text"));
            }
            consume(text)
        })
    }

    pub(super) fn bounded_string(&self, limit: usize) -> io::Result<String> {
        if self.len() > limit {
            return Err(io::Error::other(
                "untracked source exceeds the native capture limit",
            ));
        }
        let mut text = String::new();
        self.reader().read_to_string(&mut text)?;
        Ok(text)
    }

    pub fn line(&self, number: u64) -> io::Result<Option<Self>> {
        if self.len() == 0 {
            return Ok((number == 1).then(|| self.clone()));
        }
        let mut lines = Lines::new(self)?;
        let mut n = 0;
        while let Some(row) = lines.next()? {
            n += 1;
            if n == number {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    pub fn matches_excerpt(&self, column: u64, excerpt: &str) -> io::Result<bool> {
        if excerpt.is_empty() {
            return Ok(column == 1 && self.len() == 0);
        }
        if column == 0 || excerpt.contains('\n') {
            return Ok(false);
        }
        let mut left = column - 1;
        let mut input = BufReader::new(self.reader());
        loop {
            let bytes = input.fill_buf()?;
            if bytes.is_empty() {
                return Ok(false);
            }
            let mut position = None;
            for (i, &b) in bytes.iter().enumerate() {
                if b & 0xc0 != 0x80 {
                    if left == 0 {
                        position = Some(i);
                        break;
                    }
                    left -= 1;
                }
            }
            let used = position.unwrap_or(bytes.len());
            input.consume(used);
            if position.is_some() {
                break;
            }
        }
        let mut expected = excerpt.as_bytes();
        while !expected.is_empty() {
            let buf = input.fill_buf()?;
            let n = buf.len().min(expected.len());
            if n == 0 || buf[..n] != expected[..n] {
                return Ok(false);
            }
            input.consume(n);
            expected = &expected[n..];
        }
        Ok(true)
    }
}

struct SpanReader<'a> {
    span: &'a Span,
    offset: usize,
}

impl Read for SpanReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(self.span.len() - self.offset);
        if n == 0 {
            return Ok(0);
        }
        let mut f = self
            .span
            .backing
            .lock()
            .map_err(|_| io::Error::other("frozen file unavailable"))?;
        f.seek(SeekFrom::Start(
            (self.span.range.start + self.offset) as u64,
        ))?;
        f.read_exact(&mut out[..n])?;
        self.offset += n;
        Ok(n)
    }
}

impl PartialEq for Span {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        let mut a = self.reader();
        let mut b = other.reader();
        let (mut left, mut right) = ([0; 8192], [0; 8192]);
        let mut remaining = self.len();
        while remaining > 0 {
            let n = remaining.min(left.len());
            if a.read_exact(&mut left[..n]).is_err()
                || b.read_exact(&mut right[..n]).is_err()
                || left[..n] != right[..n]
            {
                return false;
            }
            remaining -= n;
        }
        true
    }
}
impl Eq for Span {}

struct Lines<'a> {
    source: &'a Span,
    reader: BufReader<SpanReader<'a>>,
    pos: usize,
    has_final_lf: bool,
}

impl<'a> Lines<'a> {
    fn new(source: &'a Span) -> io::Result<Self> {
        let mut last = [0u8];
        if source.len() > 0 {
            source
                .slice(source.len() - 1..source.len())
                .reader()
                .read_exact(&mut last)?;
        }
        Ok(Self {
            source,
            reader: BufReader::new(SpanReader {
                span: source,
                offset: 0,
            }),
            pos: 0,
            has_final_lf: last == *b"\n",
        })
    }

    fn next(&mut self) -> io::Result<Option<Span>> {
        let n = self.reader.skip_until(b'\n')?;
        if n == 0 {
            return Ok(None);
        }
        let start = self.pos;
        self.pos += n;
        let lf = self.pos < self.source.len() || self.has_final_lf;
        Ok(Some(self.source.slice(start..self.pos - usize::from(lf))))
    }
}

// A fixed-width removal index keeps even a patch with millions of removed
// lines off the heap. Offsets address validated slices of the frozen predecessor.
const INDEX_BYTES: usize = 49;

#[derive(Default, PartialEq, Eq)]
pub(crate) struct Removed {
    entries: Option<Span>,
    content_len: usize,
}

impl Removed {
    pub(super) fn collect(
        patch: &Span,
        source: Option<&Span>,
        store: &mut Store,
        available: &mut usize,
    ) -> io::Result<Self> {
        use std::fmt::Write;
        let mut patch_lines = Lines::new(patch)?;
        let mut source_lines = source.map(Lines::new).transpose()?;
        let start = store.spool.len();
        let mut index = String::new();
        let mut content_len: usize = 0;
        let (mut old, mut at) = (None, 0_u64);
        while let Some(row) = patch_lines.next()? {
            let mut prefix = [0u8; 96];
            let n = row.reader().read(&mut prefix)?;
            let head = &prefix[..n];
            if let Some(hunk) = head.strip_prefix(b"@@ -") {
                let number = hunk
                    .split(|b| matches!(b, b',' | b' '))
                    .next()
                    .unwrap_or_default();
                old = Some(
                    std::str::from_utf8(number)
                        .map_err(io::Error::other)?
                        .parse::<u64>()
                        .map_err(io::Error::other)?,
                );
                continue;
            }
            let Some(n) = old else { continue };
            if head.first() == Some(&b'-') {
                let err = || io::Error::other("removed local line differs from its frozen source");
                if n <= at {
                    return Err(err());
                }
                let lines = source_lines.as_mut().ok_or_else(err)?;
                let actual = loop {
                    let line = lines.next()?.ok_or_else(err)?;
                    at += 1;
                    if at == n {
                        break line;
                    }
                };
                if actual != row.slice(1..row.len()) {
                    return Err(err());
                }
                let mut entry_len = n.to_string().len() + 5 + usize::from(content_len != 0);
                actual.visit(|part| {
                    entry_len = entry_len.saturating_add(serde_json::to_string(part)?.len() - 2);
                    if entry_len > *available {
                        return Err(capacity());
                    }
                    Ok(())
                })?;
                *available = available.checked_sub(entry_len).ok_or_else(capacity)?;
                content_len += entry_len;
                let offset = actual.range.start - source.unwrap().range.start;
                writeln!(index, "{n:016x}{offset:016x}{:016x}", actual.len()).unwrap();
                if index.len() >= 64 * 1024 {
                    store.spool.append(&index)?;
                    index.clear();
                }
            }
            if matches!(head.first(), Some(b'-' | b' ')) {
                old = n.checked_add(1);
            }
        }
        store.spool.append(&index)?;
        Ok(Self {
            entries: (start != store.spool.len()).then(|| store.since(start)),
            content_len,
        })
    }

    fn decode(bytes: &[u8; INDEX_BYTES], source: &Span) -> io::Result<(u64, Span)> {
        let number = |part: &[u8]| {
            u64::from_str_radix(std::str::from_utf8(part).map_err(io::Error::other)?, 16)
                .map_err(io::Error::other)
        };
        let line = number(&bytes[..16])?;
        let offset = usize::try_from(number(&bytes[16..32])?).map_err(io::Error::other)?;
        let len = usize::try_from(number(&bytes[32..48])?).map_err(io::Error::other)?;
        let end = offset
            .checked_add(len)
            .filter(|end| *end <= source.len())
            .ok_or_else(|| io::Error::other("invalid frozen removal offset"))?;
        Ok((line, source.slice(offset..end)))
    }

    pub fn row(&self, number: u64, source: &Span) -> io::Result<Option<Span>> {
        let Some(map) = &self.entries else {
            return Ok(None);
        };
        let mut range = 0..map.len() / INDEX_BYTES;
        let mut bytes = [0; INDEX_BYTES];
        while !range.is_empty() {
            let mid = range.start + range.len() / 2;
            map.slice(mid * INDEX_BYTES..(mid + 1) * INDEX_BYTES)
                .reader()
                .read_exact(&mut bytes)?;
            let (n, row) = Self::decode(&bytes, source)?;
            match number.cmp(&n) {
                std::cmp::Ordering::Equal => return Ok(Some(row)),
                std::cmp::Ordering::Less => range.end = mid,
                std::cmp::Ordering::Greater => range.start = mid + 1,
            }
        }
        Ok(None)
    }

    pub(super) fn json_len(&self) -> usize {
        self.content_len.saturating_add(2)
    }

    pub(super) fn append_json(&self, source: Option<&Span>, target: &mut Spool) -> io::Result<()> {
        target.append("{")?;
        if let Some(map) = &self.entries {
            let mut rows = BufReader::new(map.reader());
            let mut bytes = [0; INDEX_BYTES];
            let source = source.ok_or_else(|| io::Error::other("missing removal predecessor"))?;
            for i in 0..map.len() / INDEX_BYTES {
                rows.read_exact(&mut bytes)?;
                let (line, row) = Self::decode(&bytes, source)?;
                target.append(&format!("{}\"{line}\":\"", if i == 0 { "" } else { "," }))?;
                row.visit(|part| {
                    let json = serde_json::to_string(part)?;
                    target.append(&json[1..json.len() - 1])
                })?;
                target.append("\"")?;
            }
        }
        target.append("}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removed_rows_bind_unicode_columns_hunks_and_literal_headers() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::new(root.path())?;
        let source = store.save("intro\n界🔧diff --git \"quoted\"\r\nkept\n@@ -literal")?;
        let patch = store.save("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n intro\n-界🔧diff --git \"quoted\"\r\n+fixed\n@@ -4 +4 @@\n-@@ -literal\n\\ No newline at end of file\n+tail\n")?;
        let map = Removed::collect(&patch, Some(&source), &mut store, &mut 1024)?;
        assert!(map.row(1, &source)?.is_none());
        assert!(map.row(3, &source)?.is_none());
        let removed = map.row(2, &source)?.unwrap();
        assert!(removed.matches_excerpt(2, "🔧diff")?);
        assert!(!removed.matches_excerpt(3, "🔧")?);
        assert!(
            map.row(4, &source)?
                .unwrap()
                .matches_excerpt(1, "@@ -literal")?
        );
        assert!(source.line(3)?.unwrap().matches_excerpt(1, "kept")?);
        let mut rendered = Store::new(root.path())?;
        map.append_json(Some(&source), &mut rendered.spool)?;
        let text = rendered.since(0).bounded_string(1024)?;
        assert_eq!(map.json_len(), text.len());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text)?,
            serde_json::json!({"2":"界🔧diff --git \"quoted\"\r","4":"@@ -literal"})
        );
        let changed = store.save("intro\nother\nkept\n@@ -literal")?;
        assert!(Removed::collect(&patch, Some(&changed), &mut store, &mut 1024).is_err());
        assert!(Removed::collect(&patch, Some(&source), &mut store, &mut 8).is_err());
        Ok(())
    }
}
