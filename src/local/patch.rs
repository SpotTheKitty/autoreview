//! Frame one raw/numstat entry's patch body without retaining whole Git lines.
use std::io::{self, BufRead, Read};
use std::process::{ChildStdout, Stdio};
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

pub(super) fn git_stream<T: Send>(
    repo: &crate::commit::Repository,
    args: &[&str],
    signal: &AtomicUsize,
    consume: impl FnOnce(ChildStdout) -> io::Result<T> + Send,
) -> io::Result<T> {
    const POLL: Duration = Duration::from_millis(20);
    super::capture_active(signal)?;
    let mut cmd = repo.git_command();
    cmd.args(args).stdout(Stdio::piped());
    let mut child = crate::reviewer::owned_command(cmd).spawn()?;
    let stdout = child.stdout().take().expect("piped Git diff");
    thread::scope(|scope| {
        // Reading a paused pipe cannot observe a process-directed interrupt.
        // Retain the group/job handle here until the reader and producer finish.
        let result = (|| {
            let (send, receive) = mpsc::sync_channel(1);
            thread::Builder::new().spawn_scoped(scope, move || {
                let _ = send.send(consume(stdout));
            })?;
            let value = loop {
                super::capture_active(signal)?;
                match receive.recv_timeout(POLL) {
                    Ok(value) => break value?,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => {
                        return Err(io::Error::other("Git diff reader stopped"));
                    }
                }
            };
            while !crate::reviewer::group_leader_exited(&mut *child)? {
                super::capture_active(signal)?;
                thread::sleep(POLL);
            }
            Ok(value)
        })();
        // Close the owned producers before the scoped reader is joined, including
        // on a parse error while another Git process still holds the write end.
        let finished =
            crate::reviewer::stop_owned_group(&mut *child).and_then(|()| child.inner_mut().wait());
        super::capture_active(signal)?;
        // A reader can reject the patch before Git observes its closed pipe.
        // Reap the producer above and retain the original admission diagnostic.
        let value = result?;
        let status = finished?;
        if !status.success() {
            return Err(io::Error::other(format!("git diff failed ({status})")));
        }
        Ok(value)
    })
}

pub(super) struct Units<R> {
    input: R,
    block: Vec<u8>,
    offset: usize,
    header: bool,
    headers_left: usize,
}

impl<R: BufRead> Units<R> {
    pub(super) fn new(input: R) -> Self {
        Self {
            input,
            block: Vec::new(),
            offset: 0,
            header: false,
            headers_left: 0,
        }
    }

    fn fill(&mut self) -> io::Result<()> {
        if self.offset == self.block.len() {
            let line_start = self.block.is_empty() || self.block.ends_with(b"\n");
            self.block.clear();
            // Read across underlying buffers far enough to recognize the literal
            // Git header, even when a single source line is larger than a block.
            (&mut self.input)
                .take(64 * 1024)
                .read_until(b'\n', &mut self.block)?;
            self.header = line_start && self.block.starts_with(b"diff --git ");
            self.offset = 0;
        }
        Ok(())
    }

    pub(super) fn begin(&mut self, type_change: bool) -> io::Result<()> {
        self.fill()?;
        if !self.header {
            return Err(io::Error::other("cannot bind complete local Git patches"));
        }
        // A type change has two patch headers, for deletion and addition.
        self.headers_left = if type_change { 2 } else { 1 };
        Ok(())
    }

    pub(super) fn finished(&mut self) -> io::Result<bool> {
        self.fill()?;
        Ok(self.block.is_empty() && self.headers_left == 0)
    }
}

impl<R: BufRead> Read for Units<R> {
    fn read(&mut self, mut output: &mut [u8]) -> io::Result<usize> {
        let available = output.len();
        while !output.is_empty() {
            self.fill()?;
            if self.block.is_empty() {
                if self.headers_left != 0 {
                    return Err(io::Error::other("cannot bind complete local Git patches"));
                }
                break;
            }
            // Keep the first header of the next file buffered for begin().
            if self.header {
                if self.headers_left == 0 {
                    break;
                }
                self.headers_left -= 1;
                self.header = false;
            }
            let n = output.len().min(self.block.len() - self.offset);
            output[..n].copy_from_slice(&self.block[self.offset..self.offset + n]);
            self.offset += n;
            output = &mut output[n..];
        }
        Ok(available - output.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};

    #[test]
    fn only_real_line_starts_split_patch_units() {
        let mut first = b"diff --git a/a b/a\n+".to_vec();
        first.resize(first.len() - 1 + 64 * 1024, b'x');
        first.extend_from_slice(b"diff --git inside a long added line\n");
        let second = b"diff --git a/b b/b\ndeleted file mode 100644\n";
        let third = b"diff --git a/b b/b\nnew file mode 120000\n";
        let source = [&first[..], second, third].concat();
        let mut units = Units::new(BufReader::with_capacity(3, Cursor::new(source)));
        let mut body = Vec::new();
        units.begin(false).unwrap();
        units.read_to_end(&mut body).unwrap();
        assert_eq!(body, first);
        body.clear();
        units.begin(true).unwrap();
        units.read_to_end(&mut body).unwrap();
        assert_eq!(body, [&second[..], third].concat());
        assert!(units.finished().unwrap());
    }
}
