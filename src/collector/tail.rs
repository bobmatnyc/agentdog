//! Follows the clients' log files as they grow.
//!
//! Why: a machine holds thousands of old logs. They must cost next to nothing, and a
//! file that is cut, replaced, half written or full of huge lines must not stop the count.
//! What: a folder is listed when its modification time shows that it changed, which finds
//! a new log, and once in each sweep over all folders, which finds an old one that is
//! written again. Both are bounded per tick. A log is remembered with one number, how far
//! it was read, once it changed; one that did not change since the day before the start
//! needs no entry. What the first sweep finds is taken as read up to its size then;
//! another one is read from its start, and the times of its records tell what is new. A
//! file that grew is read, at most `BUDGET` bytes per tick over all files; the rest waits
//! for the next tick and shows in [`Tail::behind`]. A file is known by device and inode,
//! so moving it changes nothing. It is forgotten after two sweeps without it; a folder
//! that could not be listed proves nothing about the files that were in it. While use can
//! be missed, [`Tail::complete`] says why.
//! Test: `src/collector/tests/inference.rs`.
// See #97

use std::collections::HashMap;
use std::fs::{DirEntry, File, Metadata, ReadDir};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::folders::{DAY, Folders, Gap, Id, id_of};
use crate::health::Reason;
use crate::models::live::{Client, Session};

/// Bounds of the work and the memory.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most logs and folders remembered.
    pub files: usize,
    pub folders: usize,
    /// Most looks per tick at folders that did not change for a day.
    pub looks: usize,
    /// Entries listed per tick in new and changed folders, and by the sweep.
    pub entries: usize,
    pub sweep: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            files: 250_000,
            folders: 60_000,
            looks: 1000,
            entries: 20_000,
            sweep: 1000,
        }
    }
}

/// Ticks a sweep may take, so that writing to an old log shows within 60 s.
const SWEEP: u64 = 12;
/// Files looked at in every tick.
const HOT: usize = 256;
/// Folder levels below a root.
const DEPTH: usize = 4;
/// Longest line read, and the size of the read buffer.
pub const LINE: usize = 1024 * 1024;
/// Bytes read per tick over all files.
pub const BUDGET: usize = 4 * LINE;

#[derive(Debug, Clone, Copy)]
struct Known {
    offset: u64,
    folder: u32,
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

/// A folder that is being listed.
struct Open {
    folder: usize,
    list: ReadDir,
    gap: Option<Gap>,
}

pub struct Tail {
    roots: Vec<(Client, PathBuf)>,
    limits: Limits,
    /// Start of the collector in seconds since the epoch.
    start: i64,
    folders: Folders,
    known: HashMap<Id, Known>,
    hot: Vec<Hot>,
    /// What is being listed: a new or changed folder, and one of the sweep.
    open: [Option<Open>; 2],
    /// The folder the sweep lists next, the tick in which it began, and the ticks of the
    /// sweep before.
    next: usize,
    began: u64,
    took: u64,
    sweep: u32,
    tick: u64,
    /// The file that is read first in the next tick.
    turn: usize,
    buf: Vec<u8>,
    /// Use that this tick saw and could not count, and why.
    missed: Option<&'static str>,
    /// Lines passed over because they are too long, and files past a limit.
    pub skipped_lines: u64,
    pub skipped_files: u64,
    /// Logs that could not be read, each time.
    read_errors: u64,
    /// Calls for the state of a file, and for the list of a folder.
    stats: u64,
    lists: u64,
}

impl Tail {
    pub fn new(roots: Vec<(Client, PathBuf)>, start: i64, limits: Limits) -> Tail {
        Tail {
            folders: Folders::new(roots.clone()),
            roots,
            limits,
            start,
            known: HashMap::new(),
            hot: Vec::new(),
            open: [None, None],
            next: 0,
            began: 0,
            took: 0,
            sweep: 1,
            tick: 0,
            turn: 0,
            buf: Vec::new(),
            missed: None,
            skipped_lines: 0,
            skipped_files: 0,
            read_errors: 0,
            stats: 0,
            lists: 0,
        }
    }

    /// True once the first sweep is complete.
    pub fn searched(&self) -> bool {
        self.sweep > 1
    }

    /// Failed reads of a folder or a log.
    pub fn read_errors(&self) -> u64 {
        self.read_errors + self.folders.errors
    }

    /// Calls for the state of a file or folder, and for the list of a folder.
    pub fn calls(&self) -> [u64; 2] {
        [self.stats + self.folders.stats, self.lists]
    }

    /// Whether every use shows in time, or why some can be missed.
    pub fn complete(&self) -> Result<(), &'static str> {
        if !self.searched() {
            return Err("searching");
        }
        if self.folders.gap(Gap::Limit) {
            return Err("limit");
        }
        if self.folders.gap(Gap::Unreadable) {
            return Err("unreadable");
        }
        if let Some(why) = self.missed {
            return Err(why);
        }
        let slow = self.took.max(self.tick - self.began) > SWEEP;
        if slow || self.folders.slow || !self.folders.queue.is_empty() || self.open[0].is_some() {
            return Err("behind");
        }
        Ok(())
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
        self.missed = None;
        // `state` asks for each root once per tick.
        self.lists += self.roots.len() as u64;
        self.step();
        self.look();
        let mut budget = BUDGET;
        let n = self.hot.len();
        for i in 0..n {
            let at = (self.turn + i) % n;
            if budget == 0 {
                // The files that got nothing come first next time.
                self.turn = at;
                break;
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
            if let Err(e) = read
                && e.kind() != ErrorKind::NotFound
            {
                self.read_errors += 1;
                self.missed = Some("unreadable");
            }
            self.known.insert(h.id, k);
        }
        if budget == 0 && self.behind() > 0 {
            self.missed = Some("behind");
        }
    }

    /// Sizes of the files that grew lately.
    fn look(&mut self) {
        let (known, tick) = (&mut self.known, self.tick);
        self.stats += self.hot.len() as u64;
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

    /// Looks for folders that changed, lists them, and goes on with the sweep.
    fn step(&mut self) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |d| d.as_secs() as i64);
        self.folders.look(now, self.sweep, self.limits.looks);
        let mut left = self.limits.entries;
        while left > 0 {
            left -= 1;
            if self.open[0].is_none() {
                let Some(i) = self.folders.next_changed() else {
                    break;
                };
                self.begin(0, i);
            } else {
                self.entry(0);
            }
        }
        if !self.searched() {
            // The first sweep is over when no folder is left that was found and not listed.
            if self.open[0].is_none() && self.folders.queue.is_empty() {
                self.finish();
            }
            return;
        }
        for _ in 0..self.limits.sweep {
            if self.open[1].is_some() {
                self.entry(1);
            } else if let Some(f) = self.folders.all.get(self.next) {
                self.next += 1;
                if f.gone.is_none() {
                    self.begin(1, self.next - 1);
                }
            } else {
                self.finish();
                return;
            }
        }
    }

    fn begin(&mut self, slot: usize, folder: usize) {
        self.lists += 1;
        match std::fs::read_dir(&self.folders.all[folder].path) {
            Ok(list) => {
                self.open[slot] = Some(Open {
                    folder,
                    list,
                    gap: None,
                });
            }
            Err(e) => self.folders.failed(folder, &e, self.sweep),
        }
    }

    /// Takes one entry from the folder that is open in `slot`, or closes it at its end.
    fn entry(&mut self, slot: usize) {
        let Some(mut open) = self.open[slot].take() else {
            return;
        };
        let entry = match open.list.next() {
            Some(Ok(entry)) => entry,
            Some(Err(e)) => return self.folders.failed(open.folder, &e, self.sweep),
            None => {
                let f = &mut self.folders.all[open.folder];
                f.gap = open.gap;
                if open.gap != Some(Gap::Unreadable) {
                    f.listed = self.sweep;
                }
                return;
            }
        };
        match self.take(open.folder, &entry) {
            Ok(true) => {}
            Ok(false) => open.gap = open.gap.or(Some(Gap::Limit)),
            // What is gone since it was named lacks nothing.
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                self.read_errors += 1;
                open.gap = Some(Gap::Unreadable);
            }
        }
        self.open[slot] = Some(open);
    }

    /// Takes in one entry of a folder; false when there is no room to remember it.
    fn take(&mut self, folder: usize, entry: &DirEntry) -> std::io::Result<bool> {
        let kind = entry.file_type()?;
        let f = &self.folders.all[folder];
        let (client, depth) = (f.client, f.depth + 1);
        if kind.is_dir() {
            if depth > DEPTH {
                return Ok(true);
            }
            self.stats += 1;
            let m = entry.metadata()?;
            let most = self.limits.folders;
            return Ok(self.folders.found(&m, entry.path(), folder, most));
        }
        if !kind.is_file() || !entry.file_name().as_encoded_bytes().ends_with(b".jsonl") {
            return Ok(true);
        }
        self.stats += 1;
        let m = entry.metadata()?;
        Ok(self.found(folder, client, &m, || entry.path()))
    }

    /// Ends a sweep: forgets the logs that are gone, and begins the next one.
    fn finish(&mut self) {
        let (sweep, folders) = (self.sweep, &self.folders.all);
        self.known.retain(|_, k| {
            let f = &folders[k.folder as usize];
            let looked = f.gone.is_some() || (f.listed == sweep && f.gap != Some(Gap::Unreadable));
            k.missed += u8::from(k.sweep != sweep && looked);
            k.missed < 2
        });
        // Its session goes with it: a file read again from its start needs a new one.
        let known = &self.known;
        self.hot.retain(|h| known.contains_key(&h.id));
        self.folders.end_sweep(sweep);
        self.sweep = sweep.saturating_add(1);
        self.next = 0;
        self.took = self.tick - self.began;
        self.began = self.tick;
    }

    fn found(
        &mut self,
        folder: usize,
        client: Client,
        m: &Metadata,
        path: impl FnOnce() -> PathBuf,
    ) -> bool {
        let (id, size, sweep) = (id_of(m), m.len(), self.sweep);
        if !self.known.contains_key(&id) {
            // Not written since the start, so it holds nothing to count.
            let old = if self.searched() {
                self.start
            } else {
                self.start - DAY
            };
            if m.mtime() < old {
                return true;
            }
            if self.known.len() >= self.limits.files {
                self.skipped_files += 1;
                return false;
            }
            let offset = if self.searched() { 0 } else { size };
            let known = Known {
                offset,
                folder: folder as u32,
                // The size can fall inside a line that is being written.
                skipping: offset > 0,
                sweep,
                missed: 0,
            };
            self.known.insert(id, known);
        }
        let Some(k) = self.known.get_mut(&id) else {
            return true;
        };
        (k.folder, k.sweep, k.missed) = (folder as u32, sweep, 0);
        if size == k.offset || self.hot.iter().any(|h| h.id == id) {
            return true;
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
            return true;
        }
        // The one that is quiet for the longest time makes room; its offset stays known.
        let tick = self.tick;
        match self.hot.iter_mut().min_by_key(|h| h.grew) {
            Some(old) if old.grew < tick => *old = hot,
            // It is found again by the sweep.
            _ => self.missed = Some("behind"),
        }
        true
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
