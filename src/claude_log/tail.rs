//! Tails JSONL logs by file identity and offset, with persisted cursors.
//!
//! Why: issue #8. A sampler that restarts, or a log that rotates or is truncated, must
//! neither skip records silently nor feed the same record twice as new evidence. Cursors
//! are saved only after the events of a batch are durable in the store.
//! What: a `Cursor` per path holds `(dev, ino, offset, size, head)`, where `head` is a
//! SHA-256 of the file's first bytes. `read` returns the complete lines after the cursor
//! and a proposed cursor; `commit` adopts it. A changed inode is a rotation, a size below
//! the offset a truncation, a changed head a rewrite: each restarts at 0 and is a gap. An
//! unterminated last line is left for the next read. A line over `LINE_MAX` is skipped
//! to its newline and is a gap. At most `READ_MAX` bytes are read per file per call, and
//! a file first seen above `BACKFILL_MAX` starts at its end, with a gap.
//! Test: `partial_line_waits_for_its_newline`, `rotation_and_truncation_restart_with_a_gap`,
//! `oversize_line_is_skipped_as_a_gap`, `cursors_persist_and_large_new_files_start_at_end`,
//! `deleted_file_with_unread_bytes_is_a_gap`.
// See #8

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::event::{Gap, sha256_hex};

/// Bytes hashed at the start of a file to notice an in-place rewrite.
const HEAD_BYTES: u64 = 64;
/// Longest line decoded; a longer one is skipped as a gap.
pub const LINE_MAX: usize = 1024 * 1024;
/// Most bytes read from one file per call.
pub const READ_MAX: u64 = 4 * 1024 * 1024;
/// A file first seen larger than this starts at its end.
pub const BACKFILL_MAX: u64 = 8 * 1024 * 1024;

/// Read position in one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub dev: u64,
    pub ino: u64,
    pub offset: u64,
    /// File size at the last read, for the deleted-file gap.
    pub size: u64,
    /// `sha256:<hex>` of the first `head_len` bytes.
    pub head: String,
    pub head_len: u64,
    /// Lines consumed so far in this file identity.
    pub line: u64,
    /// Inside an oversize line: discard up to the next newline.
    pub skipping: bool,
}

/// One complete line read from a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub offset: u64,
    pub line: u64,
    pub bytes: Vec<u8>,
}

/// The result of reading one file.
#[derive(Debug, Default)]
pub struct Chunk {
    pub file_id: String,
    pub lines: Vec<Line>,
    pub gaps: Vec<Gap>,
    /// The cursor to commit once the lines' events are durable; `None` on a read error.
    pub next: Option<Cursor>,
}

/// All cursors, keyed by path.
#[derive(Debug, Default)]
pub struct Tailer {
    cursors: BTreeMap<PathBuf, Cursor>,
}

fn head_of(f: &mut File, len: u64) -> io::Result<String> {
    let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
    f.seek(SeekFrom::Start(0))?;
    f.read_exact(&mut buf)?;
    Ok(sha256_hex(&buf))
}

fn gap(reason: &'static str, bytes: u64) -> Gap {
    let mut g = Gap::new(reason, 1);
    g.bytes = bytes;
    g
}

impl Tailer {
    /// Loads `cursors.json`; a missing or unreadable file starts empty.
    pub fn load(path: &Path) -> Tailer {
        let mut t = Tailer::default();
        let Ok(text) = std::fs::read_to_string(path) else {
            return t;
        };
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            return t;
        };
        for (p, c) in v["cursors"].as_object().into_iter().flatten() {
            let n = |k: &str| c[k].as_u64().unwrap_or(0);
            t.cursors.insert(
                PathBuf::from(p),
                Cursor {
                    dev: n("dev"),
                    ino: n("ino"),
                    offset: n("offset"),
                    size: n("size"),
                    head: c["head"].as_str().unwrap_or("").to_string(),
                    head_len: n("head_len"),
                    line: n("line"),
                    skipping: c["skipping"].as_bool().unwrap_or(false),
                },
            );
        }
        t
    }

    /// Writes `cursors.json` atomically (0600).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let cursors: serde_json::Map<String, Value> = self
            .cursors
            .iter()
            .map(|(p, c)| {
                (
                    p.to_string_lossy().into_owned(),
                    json!({"dev": c.dev, "ino": c.ino, "offset": c.offset, "size": c.size,
                        "head": c.head, "head_len": c.head_len, "line": c.line,
                        "skipping": c.skipping}),
                )
            })
            .collect();
        let body = json!({"v": 1, "cursors": cursors}).to_string();
        crate::state::write_atomic(path, body.as_bytes())
    }

    /// Adopts a cursor proposed by `read`.
    pub fn commit(&mut self, path: &Path, c: Cursor) {
        self.cursors.insert(path.to_path_buf(), c);
    }

    /// Drops cursors for paths not in `live`; a dropped file with unread bytes is a gap.
    pub fn forget_missing(&mut self, live: &[PathBuf]) -> Vec<Gap> {
        let mut gaps = Vec::new();
        self.cursors.retain(|p, c| {
            let keep = live.contains(p);
            if !keep && c.size > c.offset {
                gaps.push(gap("deleted_unread", c.size - c.offset));
            }
            keep
        });
        gaps
    }

    /// Reads complete lines after the cursor of `path`; see the module doc for the rules.
    pub fn read(&self, path: &Path) -> Chunk {
        let mut out = Chunk::default();
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_file() => m,
            Ok(_) => {
                out.gaps.push(gap("not_regular_file", 0));
                return out;
            }
            Err(_) => {
                out.gaps.push(gap("unreadable_log", 0));
                return out;
            }
        };
        let mut f = match File::open(path) {
            Ok(f) => f,
            Err(_) => {
                out.gaps.push(gap("unreadable_log", 0));
                return out;
            }
        };
        let fmeta = f.metadata().unwrap_or(meta);
        let (dev, ino, size) = (fmeta.dev(), fmeta.ino(), fmeta.len());
        out.file_id = format!("{dev}:{ino}");
        let head_len = size.min(HEAD_BYTES);
        let fresh = |offset: u64| Cursor {
            dev,
            ino,
            offset,
            size,
            head: String::new(),
            head_len: 0,
            line: 0,
            skipping: false,
        };
        let mut c = match self.cursors.get(path) {
            None if size > BACKFILL_MAX => {
                out.gaps.push(gap("backfill_skipped", size));
                // Mid-line at the end: discard up to the next newline.
                let mut c = fresh(size);
                let mut last = [0u8; 1];
                let read = f
                    .seek(SeekFrom::Start(size - 1))
                    .and_then(|_| f.read_exact(&mut last));
                c.skipping = read.is_err() || last[0] != b'\n';
                c
            }
            None => fresh(0),
            Some(old) if (old.dev, old.ino) != (dev, ino) => {
                out.gaps
                    .push(gap("rotated", old.size.saturating_sub(old.offset)));
                fresh(0)
            }
            Some(old) if size < old.offset => {
                out.gaps.push(gap("truncated", old.offset - size));
                fresh(0)
            }
            Some(old) => {
                let same_head =
                    old.head_len == 0 || head_of(&mut f, old.head_len).is_ok_and(|h| h == old.head);
                if !same_head {
                    out.gaps.push(gap("rewritten", old.offset));
                    fresh(0)
                } else if old.size == size && size - old.offset < READ_MAX {
                    // Nothing new: the last read reached the end.
                    out.next = Some(old.clone());
                    return out;
                } else {
                    old.clone()
                }
            }
        };
        c.size = size;
        if c.head_len != head_len {
            match head_of(&mut f, head_len) {
                Ok(h) => (c.head, c.head_len) = (h, head_len),
                Err(_) => {
                    out.gaps.push(gap("unreadable_log", 0));
                    return out;
                }
            }
        }
        let want = (size - c.offset.min(size)).min(READ_MAX);
        let mut buf = vec![0u8; usize::try_from(want).unwrap_or(0)];
        let read = f
            .seek(SeekFrom::Start(c.offset))
            .and_then(|_| f.read_exact(&mut buf));
        if read.is_err() {
            out.gaps.push(gap("unreadable_log", 0));
            return out;
        }
        let mut at = 0usize;
        if c.skipping {
            match buf.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    at = i + 1;
                    c.skipping = false;
                }
                None => {
                    c.offset += buf.len() as u64;
                    out.next = Some(c);
                    return out;
                }
            }
        }
        while let Some(i) = buf[at..].iter().position(|&b| b == b'\n') {
            let line = &buf[at..at + i];
            let offset = c.offset + at as u64;
            c.line += 1;
            if line.len() > LINE_MAX {
                out.gaps.push(gap("oversize_line", line.len() as u64));
            } else if !line.iter().all(u8::is_ascii_whitespace) {
                out.lines.push(Line {
                    offset,
                    line: c.line,
                    bytes: line.to_vec(),
                });
            }
            at += i + 1;
        }
        let tail = buf.len() - at;
        if tail > LINE_MAX {
            // An unterminated line already over the cap: skip it to its newline.
            out.gaps.push(gap("oversize_line", tail as u64));
            c.skipping = true;
            at = buf.len();
        }
        c.offset += at as u64;
        out.next = Some(c);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::testutil::TempDir;
    use std::io::Write;

    fn append(p: &Path, bytes: &[u8]) {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .unwrap();
        f.write_all(bytes).unwrap();
    }

    /// Reads and commits; returns the line texts and gap reasons.
    fn step(t: &mut Tailer, p: &Path) -> (Vec<String>, Vec<&'static str>) {
        let c = t.read(p);
        if let Some(n) = c.next {
            t.commit(p, n);
        }
        let lines = c
            .lines
            .iter()
            .map(|l| String::from_utf8_lossy(&l.bytes).into_owned())
            .collect();
        (lines, c.gaps.iter().map(|g| g.reason).collect())
    }

    #[test]
    fn partial_line_waits_for_its_newline() {
        let d = TempDir::new("tail-partial");
        let p = d.path().join("s.jsonl");
        append(&p, b"{\"a\":1}\n{\"b\":");
        let mut t = Tailer::default();
        assert_eq!(step(&mut t, &p), (vec!["{\"a\":1}".to_string()], vec![]));
        assert_eq!(step(&mut t, &p), (vec![], vec![]));
        append(&p, b"2}\n");
        assert_eq!(step(&mut t, &p), (vec!["{\"b\":2}".to_string()], vec![]));
        assert_eq!(t.cursors[&p].line, 2);
    }

    #[test]
    fn rotation_and_truncation_restart_with_a_gap() {
        let d = TempDir::new("tail-rotate");
        let p = d.path().join("s.jsonl");
        append(&p, b"one\ntwo\n");
        let mut t = Tailer::default();
        assert_eq!(step(&mut t, &p).0.len(), 2);
        // Truncate and write a shorter file in place.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&p)
            .unwrap()
            .set_len(0)
            .unwrap();
        append(&p, b"x\n");
        assert_eq!(step(&mut t, &p), (vec!["x".to_string()], vec!["truncated"]));
        // Rotate: a new file at the same path.
        std::fs::rename(&p, d.path().join("old.jsonl")).unwrap();
        append(&p, b"new\n");
        assert_eq!(step(&mut t, &p), (vec!["new".to_string()], vec!["rotated"]));
        // Same size and inode but rewritten head.
        append(&p, b"more\n");
        step(&mut t, &p);
        let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.write_all(b"NEW\nmore\nzz\n").unwrap();
        drop(f);
        let (lines, gaps) = step(&mut t, &p);
        assert_eq!(gaps, vec!["rewritten"]);
        assert_eq!(lines, vec!["NEW", "more", "zz"]);
    }

    #[test]
    fn oversize_line_is_skipped_as_a_gap() {
        let d = TempDir::new("tail-oversize");
        let p = d.path().join("s.jsonl");
        let big = vec![b'x'; LINE_MAX + 10];
        append(&p, &big);
        let mut t = Tailer::default();
        assert_eq!(step(&mut t, &p), (vec![], vec!["oversize_line"]));
        append(&p, b"xxx\nok\n");
        assert_eq!(step(&mut t, &p), (vec!["ok".to_string()], vec![]));
        let mut big = vec![b'y'; LINE_MAX + 1];
        big.extend_from_slice(b"\nfine\n");
        append(&p, &big);
        assert_eq!(
            step(&mut t, &p),
            (vec!["fine".to_string()], vec!["oversize_line"])
        );
    }

    #[test]
    fn cursors_persist_and_large_new_files_start_at_end() {
        let d = TempDir::new("tail-persist");
        let p = d.path().join("s.jsonl");
        append(&p, b"a\nb\n");
        let saved = d.path().join("cursors.json");
        let mut t = Tailer::default();
        step(&mut t, &p);
        t.save(&saved).unwrap();
        append(&p, b"c\n");
        let mut t = Tailer::load(&saved);
        assert_eq!(step(&mut t, &p).0, vec!["c"]);
        let big = d.path().join("big.jsonl");
        let mut body = vec![b'z'; usize::try_from(BACKFILL_MAX).unwrap() + 5];
        body.push(b'\n');
        append(&big, &body);
        assert_eq!(step(&mut t, &big), (vec![], vec!["backfill_skipped"]));
        append(&big, b"after\n");
        assert_eq!(step(&mut t, &big).0, vec!["after"]);
    }

    #[test]
    fn deleted_file_with_unread_bytes_is_a_gap() {
        let d = TempDir::new("tail-deleted");
        let p = d.path().join("s.jsonl");
        append(&p, b"a\n");
        let mut t = Tailer::default();
        step(&mut t, &p);
        assert!(t.forget_missing(std::slice::from_ref(&p)).is_empty());
        let mut c = t.cursors[&p].clone();
        c.size += 10;
        t.commit(&p, c);
        let gaps = t.forget_missing(&[]);
        assert_eq!(
            gaps.iter().map(|g| (g.reason, g.bytes)).collect::<Vec<_>>(),
            vec![("deleted_unread", 10)]
        );
        assert!(t.cursors.is_empty());
    }
}
