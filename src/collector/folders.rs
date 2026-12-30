//! The folders the logs are in, and when each is looked at.
//!
//! Why: a new log changes the modification time of its folder, a longer log does not. So
//! one `lstat` per folder finds new logs, and only a slow sweep through all folders finds
//! an old log that is written again.
//! What: [`Folders`] keeps path, id and modification time of each folder. A folder that
//! changed in the last day is looked at every `ROUND` ticks. The others are too, as long
//! as at most `looks` of them fall on a tick; with more, they wait longer and
//! [`Folders::slow`] is true.
//! Test: `src/collector/tests/tree.rs`.
// See #97

use std::collections::{HashMap, VecDeque};
use std::fs::Metadata;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use crate::models::live::Client;

/// Device and inode.
pub type Id = (u64, u64);

/// Ticks between two looks at one folder: 15 s.
const ROUND: usize = 3;
/// Seconds after its last change in which a folder or log counts as in use.
pub const DAY: i64 = 86_400;
/// A folder that changed this many seconds ago can change again with the same time.
const SETTLED: i64 = 2;

/// Why use in a folder can be missed. The text is the state that `/metrics` gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gap {
    Unreadable,
    Limit,
}

pub struct Folder {
    pub path: PathBuf,
    pub client: Client,
    /// Levels below its root.
    pub depth: usize,
    id: Id,
    /// Modification time at the last look, or `None` when it must be listed.
    changed: Option<(i64, i64)>,
    recent: bool,
    queued: bool,
    /// What went wrong when it was listed last; it is listed again at each look.
    pub gap: Option<Gap>,
    /// The last sweep in which it was listed to its end.
    pub listed: u32,
    /// The sweep in which it was found missing.
    pub gone: Option<u32>,
}

impl Folder {
    /// Remembers when it changed, unless it can change again within the same time.
    fn note(&mut self, m: &Metadata, now: i64) {
        let time = (m.mtime(), m.mtime_nsec());
        self.recent = now - time.0 < DAY;
        self.changed = (now - time.0 >= SETTLED).then_some(time);
    }
}

#[derive(Default)]
pub struct Folders {
    pub all: Vec<Folder>,
    ids: HashMap<Id, u32>,
    free: Vec<u32>,
    /// Folders to list, because they are new or changed.
    pub queue: VecDeque<u32>,
    /// Where the next look begins: folders in use, the others.
    at: [usize; 2],
    pub slow: bool,
    /// Seconds since the epoch at this tick.
    now: i64,
    /// `lstat` calls and failed ones.
    pub stats: u64,
    pub errors: u64,
}

pub fn id_of(m: &Metadata) -> Id {
    (m.dev(), m.ino())
}

impl Folders {
    pub fn new(roots: Vec<(Client, PathBuf)>) -> Folders {
        let mut f = Folders::default();
        for (client, path) in roots {
            f.push(client, path, 0, (0, 0));
        }
        f
    }

    /// Folders that are there or may come back.
    fn len(&self) -> usize {
        self.all.len() - self.free.len()
    }

    /// Notes that a folder is to be listed.
    fn enqueue(&mut self, i: usize) {
        if !std::mem::replace(&mut self.all[i].queued, true) {
            self.queue.push_back(i as u32);
        }
    }

    /// The next folder to list because it is new or changed.
    pub fn next_changed(&mut self) -> Option<usize> {
        let i = self.queue.pop_front()? as usize;
        self.all[i].queued = false;
        Some(i)
    }

    fn push(&mut self, client: Client, path: PathBuf, depth: usize, id: Id) -> usize {
        let folder = Folder {
            path,
            client,
            depth,
            id,
            changed: None,
            recent: true,
            queued: false,
            gap: None,
            listed: 0,
            gone: None,
        };
        let i = match self.free.pop() {
            Some(i) => {
                self.all[i as usize] = folder;
                i as usize
            }
            None => {
                self.all.push(folder);
                self.all.len() - 1
            }
        };
        if depth > 0 {
            self.ids.insert(id, i as u32);
        }
        self.enqueue(i);
        i
    }

    /// Takes in a folder that was seen in a listing; false when there is no room for it.
    pub fn found(&mut self, m: &Metadata, path: PathBuf, above: usize, most: usize) -> bool {
        let id = id_of(m);
        let (client, depth) = (self.all[above].client, self.all[above].depth + 1);
        if let Some(&i) = self.ids.get(&id) {
            let f = &mut self.all[i as usize];
            // It came back, or it was moved, and with it all that is below it.
            if f.gone.take().is_some() || f.path != path {
                (f.path, f.client, f.depth) = (path, client, depth);
                self.enqueue(i as usize);
            }
            return true;
        }
        if self.len() >= most {
            return false;
        }
        let i = self.push(client, path, depth, id);
        // It is listed from now on, so what changes later gives it another time.
        self.all[i].note(m, self.now);
        true
    }

    /// Looks at the folders whose turn it is, and queues those that changed. `now` is the
    /// time in seconds since the epoch.
    pub fn look(&mut self, now: i64, sweep: u32, looks: usize) {
        self.slow = false;
        self.now = now;
        for (class, most) in [(0, 4 * looks), (1, looks)] {
            let mine = |f: &Folder| f.gone.is_none() && usize::from(!f.recent) == class;
            let n = self.all.iter().filter(|f| mine(f)).count();
            self.slow |= n > ROUND * most;
            let mut left = n.div_ceil(ROUND).min(most);
            for _ in 0..self.all.len() {
                if left == 0 {
                    break;
                }
                let i = self.at[class] % self.all.len();
                self.at[class] = i + 1;
                if mine(&self.all[i]) {
                    left -= 1;
                    self.visit(i, sweep);
                }
            }
        }
    }

    fn visit(&mut self, i: usize, sweep: u32) {
        let f = &mut self.all[i];
        self.stats += 1;
        let root = f.depth == 0;
        // A client's folder can be a link; below it, links are not followed.
        let m = if root {
            std::fs::metadata(&f.path)
        } else {
            std::fs::symlink_metadata(&f.path)
        };
        let m = match m {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                (f.changed, f.gap) = (None, None);
                if !root {
                    f.gone = Some(sweep);
                }
                return;
            }
            Err(_) => {
                self.errors += 1;
                f.gap = Some(Gap::Unreadable);
                return;
            }
        };
        if !root && (!m.is_dir() || id_of(&m) != f.id) {
            // Something else has its place; the folder above changed and shows it.
            (f.gone, f.gap) = (Some(sweep), None);
            return;
        }
        let same = f.changed == Some((m.mtime(), m.mtime_nsec()));
        f.note(&m, self.now);
        if f.gap.is_some() || !same {
            self.enqueue(i);
        }
    }

    /// Notes that a folder could not be opened or listed.
    pub fn failed(&mut self, i: usize, e: &std::io::Error, sweep: u32) {
        let f = &mut self.all[i];
        if e.kind() != ErrorKind::NotFound {
            self.errors += 1;
            f.gap = Some(Gap::Unreadable);
        } else if f.depth == 0 {
            // An absent client has no logs.
            (f.gap, f.listed) = (None, sweep);
        } else {
            (f.gap, f.gone) = (None, Some(sweep));
        }
    }

    /// Frees the folders that are gone for so long that no log refers to them.
    pub fn end_sweep(&mut self, sweep: u32) {
        for (i, f) in self.all.iter_mut().enumerate() {
            if f.gone.is_some_and(|g| sweep.saturating_sub(g) >= 3) && f.id != (0, 0) && !f.queued {
                if self.ids.get(&f.id) == Some(&(i as u32)) {
                    self.ids.remove(&f.id);
                }
                (f.id, f.path) = ((0, 0), PathBuf::new());
                self.free.push(i as u32);
            }
        }
    }

    pub fn gap(&self, gap: Gap) -> bool {
        self.all.iter().any(|f| f.gap == Some(gap))
    }
}
