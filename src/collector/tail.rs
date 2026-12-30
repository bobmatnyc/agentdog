//! Follows the clients' log files as they grow.
//!
//! Why: a machine holds thousands of old logs. They must cost next to nothing, and a
//! file that is cut, replaced, half written or full of huge lines must not stop the count.
//! What: a sweep walks the folders a bounded number of entries per tick and keeps one
//! number per file, how far it was read. What the first sweep finds is taken as read up
//! to its size then; a file that appears later is read from its start. A file that grew
//! is read, at most `BUDGET` bytes per tick over all files; the rest waits for the next
//! tick and shows in [`Tail::behind`]. A file is known by device and inode, so moving it
//! changes nothing. It is forgotten after two complete sweeps without it: a sweep in which
//! a folder could not be listed proves nothing. Only a path of a file that grew is kept,
//! in memory only.
//! Test: `src/collector/tests/inference.rs`.
// See #97

use std::collections::HashMap;
use std::fs::{File, ReadDir};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::health::Reason;
use crate::models::live::{Client, Session};

/// Folder entries looked at per tick, and during the first sweep.
const SWEEP: usize = 1000;
const FIRST_SWEEP: usize = 5000;
/// Most files and waiting folders remembered.
const FILES: usize = 50_000;
const FOLDERS: usize = 20_000;
/// Files looked at in every tick.
const HOT: usize = 256;
/// Folder levels below a root.
const DEPTH: usize = 4;
/// Longest line read, and the size of the read buffer.
pub const LINE: usize = 1024 * 1024;
/// Bytes read per tick over all files.
pub const BUDGET: usize = 4 * LINE;

type Id = (u64, u64);

#[derive(Debug, Clone, Copy)]
struct Known {
    offset: u64,
    /// The rest of a line that is too long is passed over.
    skipping: bool,
    sweep: u32,
    /// Complete sweeps in a row that did not find it. One can miss a file that moves.
    missed: u8,
}

struct Hot {
    id: Id,
    client: Client,
    path: PathBuf,
    size: u64,
    /// Size at which only the start of an unfinished line was left.
    waited: u64,
    /// Tick in which it last grew.
    grew: u64,
    session: Session,
}

struct Walk {
    waiting: Vec<(Client, PathBuf, usize)>,
    open: Option<(Client, ReadDir, usize)>,
    /// No folder of this sweep failed or was left out.
    whole: bool,
}

pub struct Tail {
    roots: Vec<(Client, PathBuf)>,
    known: HashMap<Id, Known>,
    hot: Vec<Hot>,
    walk: Walk,
    sweep: u32,
    tick: u64,
    /// The file that is read first in the next tick.
    turn: usize,
    buf: Vec<u8>,
    /// Lines passed over because they are too long, and files past a limit.
    pub skipped_lines: u64,
    pub skipped_files: u64,
    /// Folders that could not be listed and logs that could not be read, each time.
    pub read_errors: u64,
}

impl Tail {
    pub fn new(roots: Vec<(Client, PathBuf)>) -> Tail {
        Tail {
            roots,
            known: HashMap::new(),
            hot: Vec::new(),
            walk: Walk {
                waiting: Vec::new(),
                open: None,
                whole: true,
            },
            sweep: 0,
            tick: 0,
            turn: 0,
            buf: Vec::new(),
            skipped_lines: 0,
            skipped_files: 0,
            read_errors: 0,
        }
    }

    /// True once the first sweep is complete.
    pub fn searched(&self) -> bool {
        self.sweep > 1
    }

    /// Whether one of a client's folders can be listed.
    pub fn state(&self, client: Client) -> Result<(), Reason> {
        let mut state = Err(Reason::Unsupported);
        for (_, root) in self.roots.iter().filter(|(c, _)| *c == client) {
            match std::fs::read_dir(root) {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => state = Err(crate::collect::reason_from_io(&e)),
            }
        }
        state
    }

    /// Bytes of followed files that are not read yet.
    pub fn behind(&self) -> u64 {
        let left = |h: &Hot| {
            let offset = self.known.get(&h.id).map_or(h.size, |k| k.offset);
            h.size.saturating_sub(offset)
        };
        self.hot.iter().map(left).sum()
    }

    /// One step of the walk, then the new lines of the files that grew. `f` gets each
    /// complete line, and `None` when a file had nothing new in this tick.
    pub fn poll(&mut self, mut f: impl FnMut(Client, &mut Session, Option<&[u8]>)) {
        self.tick += 1;
        self.step();
        self.look();
        let mut budget = BUDGET;
        let n = self.hot.len();
        for i in 0..n {
            let at = (self.turn + i) % n;
            if budget == 0 {
                // The files that got nothing come first next time.
                self.turn = at;
                return;
            }
            let Some(mut k) = self.known.get(&self.hot[at].id).copied() else {
                continue;
            };
            let h = &mut self.hot[at];
            if h.size == k.offset {
                f(h.client, &mut h.session, None);
                continue;
            }
            if h.size == h.waited {
                continue;
            }
            // A failed read is tried again in the next tick.
            let read = lines(
                h,
                &mut k,
                &mut budget,
                &mut self.buf,
                &mut self.skipped_lines,
                &mut f,
            );
            if let Err(e) = read {
                self.read_errors += u64::from(e.kind() != ErrorKind::NotFound);
            }
            self.known.insert(h.id, k);
        }
    }

    /// Sizes of the files that grew lately.
    fn look(&mut self) {
        let (known, tick) = (&mut self.known, self.tick);
        self.hot.retain_mut(|h| {
            // A file that is gone, or a link in its place, is dropped.
            let m = match std::fs::symlink_metadata(&h.path) {
                Ok(m) => m,
                Err(e) => return e.kind() != ErrorKind::NotFound,
            };
            if !m.is_file() || (m.dev(), m.ino()) != h.id {
                return false;
            }
            if m.len() != h.size {
                h.grew = tick;
            }
            h.size = m.len();
            if let Some(k) = known.get_mut(&h.id)
                && h.size < k.offset
            {
                (k.offset, k.skipping) = (0, false);
                h.session = Session::default();
                h.waited = 0;
            }
            true
        });
    }

    fn step(&mut self) {
        let first = !self.searched();
        if self.walk.open.is_none() && self.walk.waiting.is_empty() {
            self.sweep = self.sweep.wrapping_add(1).max(1);
            self.walk.whole = true;
            let roots = self.roots.iter().rev();
            self.walk.waiting = roots.map(|(c, p)| (*c, p.clone(), 0)).collect();
        }
        let mut left = if first { FIRST_SWEEP } else { SWEEP };
        while left > 0 {
            left -= 1;
            let Some((client, list, depth)) = &mut self.walk.open else {
                let Some((client, path, depth)) = self.walk.waiting.pop() else {
                    self.finish();
                    return;
                };
                match std::fs::read_dir(path) {
                    Ok(list) => self.walk.open = Some((client, list, depth)),
                    Err(e) => self.failed(&e),
                }
                continue;
            };
            let (client, depth) = (*client, *depth);
            let Some(entry) = list.next() else {
                self.walk.open = None;
                continue;
            };
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    self.walk.open = None;
                    self.failed(&e);
                    continue;
                }
            };
            let kind = match entry.file_type() {
                Ok(kind) => kind,
                Err(e) => {
                    self.failed(&e);
                    continue;
                }
            };
            if kind.is_dir() {
                if self.walk.waiting.len() >= FOLDERS {
                    self.walk.whole = false;
                } else if depth < DEPTH {
                    self.walk.waiting.push((client, entry.path(), depth + 1));
                }
            } else if kind.is_file() && entry.file_name().as_encoded_bytes().ends_with(b".jsonl") {
                match entry.metadata() {
                    Ok(m) => self.found(client, (m.dev(), m.ino()), m.len(), || entry.path()),
                    Err(e) => self.failed(&e),
                }
            }
        }
    }

    /// Notes that this sweep may lack files. What is gone since it was named lacks nothing.
    fn failed(&mut self, e: &std::io::Error) {
        if e.kind() != ErrorKind::NotFound {
            self.walk.whole = false;
            self.read_errors += 1;
        }
    }

    fn finish(&mut self) {
        let sweep = self.sweep;
        if self.walk.whole {
            self.known.retain(|_, k| {
                k.missed += u8::from(k.sweep != sweep);
                k.missed < 2
            });
            // Its session goes with it: a file read again from its start needs a new one.
            let known = &self.known;
            self.hot.retain(|h| known.contains_key(&h.id));
        }
        if sweep == 1 {
            // `searched` holds from here on, also when the next sweep begins later.
            self.sweep = 2;
            for k in self.known.values_mut() {
                k.sweep = 2;
            }
        }
    }

    fn found(&mut self, client: Client, id: Id, size: u64, path: impl FnOnce() -> PathBuf) {
        let sweep = self.sweep;
        if !self.known.contains_key(&id) {
            if self.known.len() >= FILES {
                self.skipped_files += 1;
                return;
            }
            let offset = if self.searched() { 0 } else { size };
            let known = Known {
                offset,
                // The size can fall inside a line that is being written.
                skipping: offset > 0 && !self.searched(),
                sweep,
                missed: 0,
            };
            self.known.insert(id, known);
        }
        let Some(k) = self.known.get_mut(&id) else {
            return;
        };
        (k.sweep, k.missed) = (sweep, 0);
        if size == k.offset || self.hot.iter().any(|h| h.id == id) {
            return;
        }
        if size < k.offset {
            (k.offset, k.skipping) = (0, false);
        }
        let hot = Hot {
            id,
            client,
            path: path(),
            size,
            waited: 0,
            grew: self.tick,
            session: Session::default(),
        };
        if self.hot.len() < HOT {
            self.hot.push(hot);
            return;
        }
        // The one that is quiet for the longest time makes room; its offset stays known.
        let tick = self.tick;
        if let Some(old) = self.hot.iter_mut().min_by_key(|h| h.grew)
            && old.grew < tick
        {
            *old = hot;
        }
    }
}

/// Reads the new complete lines of one file, within `budget`.
fn lines(
    h: &mut Hot,
    k: &mut Known,
    budget: &mut usize,
    buf: &mut Vec<u8>,
    skipped: &mut u64,
    f: &mut impl FnMut(Client, &mut Session, Option<&[u8]>),
) -> std::io::Result<()> {
    let mut file = open(&h.path, h.id)?;
    if k.skipping && k.offset > 0 {
        // The byte before tells whether a line starts here after all.
        let mut before = [0u8; 1];
        file.seek(SeekFrom::Start(k.offset - 1))?;
        file.read_exact(&mut before)?;
        k.skipping = before[0] != b'\n';
    }
    while *budget > 0 && k.offset < h.size {
        let want = (h.size - k.offset).min(LINE as u64);
        file.seek(SeekFrom::Start(k.offset))?;
        buf.clear();
        (&mut file).take(want).read_to_end(buf)?;
        *budget = budget.saturating_sub(buf.len().max(1));
        let Some(last) = buf.iter().rposition(|&b| b == b'\n') else {
            if k.skipping || buf.len() == LINE {
                *skipped += u64::from(!k.skipping);
                k.skipping = true;
                k.offset += buf.len() as u64;
                continue;
            }
            // A half-written last line waits for its end.
            h.waited = h.size;
            return Ok(());
        };
        for line in buf[..last].split(|&b| b == b'\n') {
            if std::mem::take(&mut k.skipping) {
                continue;
            }
            if !line.is_empty() {
                f(h.client, &mut h.session, Some(line));
            }
        }
        k.offset += last as u64 + 1;
    }
    Ok(())
}

/// Opens a log that is still the regular file `id`. It never waits, as on a pipe.
fn open(path: &Path, id: Id) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if m.is_file() && (m.dev(), m.ino()) == id {
        Ok(file)
    } else {
        Err(ErrorKind::NotFound.into())
    }
}
