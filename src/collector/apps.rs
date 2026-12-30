//! CPU time per program name, from the processes this user may read.
//!
//! Why: a program is often many processes, and a process number must not leave here.
//! What: the platform reader calls [`Apps::see`] for each process with its number, start
//! and used CPU time. The increase goes to the program's name. A process first seen gives
//! a baseline only. Tables are bounded; past a bound the time goes to `other`.
//! Test: `src/collector/tests/rates.rs`.
// See #97

use std::collections::HashMap;
use std::sync::Arc;

use super::label;

/// Most processes followed.
const PIDS: usize = 32_768;
/// Most names summed in one interval.
const NAMES: usize = 1024;
/// Most programs kept per interval.
pub const KEPT: usize = 32;

pub type Load = (Arc<str>, f64);

struct Entry {
    start: u64,
    used: u64,
    comm: Vec<u8>,
    name: Arc<str>,
    round: u64,
}

pub struct Apps {
    round: u64,
    pids: HashMap<i32, Entry>,
    sums: HashMap<Arc<str>, u64>,
    other: Arc<str>,
}

impl Default for Apps {
    fn default() -> Self {
        Apps {
            round: 0,
            pids: HashMap::new(),
            sums: HashMap::new(),
            other: Arc::from(label::OTHER),
        }
    }
}

impl Apps {
    pub fn begin(&mut self) {
        self.round += 1;
        self.sums.clear();
    }

    /// True when the short name of `pid` has to be read: it is new or it used CPU. An
    /// `exec` changes the name under the same number.
    // On Linux the name comes with the CPU time.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn wants_name(&self, pid: i32, start: u64, used: u64) -> bool {
        self.pids
            .get(&pid)
            .is_none_or(|e| e.start != start || e.used != used)
    }

    /// Records one process. `used` is CPU time in nanoseconds. `full` gives the whole name
    /// and is asked only when `comm` changed. `comm` empty means: not read this time.
    pub fn see(
        &mut self,
        pid: i32,
        start: u64,
        used: u64,
        comm: &[u8],
        full: impl FnOnce() -> Option<String>,
    ) {
        if let Some(e) = self.pids.get_mut(&pid)
            && e.start == start
        {
            e.round = self.round;
            if !comm.is_empty() && e.comm != comm {
                e.comm.clear();
                e.comm.extend_from_slice(comm);
                e.name = named(comm, full);
            }
            let more = used.saturating_sub(e.used);
            e.used = used;
            if more > 0 {
                let known = self.sums.len() < NAMES || self.sums.contains_key(&e.name);
                let name = if known { &e.name } else { &self.other };
                *self.sums.entry(Arc::clone(name)).or_default() += more;
            }
            return;
        }
        if self.pids.len() >= PIDS && !self.pids.contains_key(&pid) {
            return;
        }
        let entry = Entry {
            start,
            used,
            comm: comm.to_vec(),
            name: named(comm, full),
            round: self.round,
        };
        self.pids.insert(pid, entry);
    }

    /// Forgets processes that are gone and returns the largest programs as percent of one
    /// core, largest first, and the sum over all programs.
    pub fn end(&mut self, span: f64) -> (Vec<Load>, f64) {
        let round = self.round;
        self.pids.retain(|_, e| e.round == round);
        let percent = |ns: u64| ns as f64 / 1e7 / span;
        let sum = percent(self.sums.values().fold(0, |a, &b| a.saturating_add(b)));
        let mut top: Vec<Load> = self
            .sums
            .iter()
            .map(|(n, &ns)| (Arc::clone(n), percent(ns)))
            .collect();
        top.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top.truncate(KEPT);
        top.shrink_to_fit();
        (top, sum)
    }
}

fn named(comm: &[u8], full: impl FnOnce() -> Option<String>) -> Arc<str> {
    let text = full().unwrap_or_else(|| String::from_utf8_lossy(comm).into_owned());
    Arc::from(label::program(&text))
}
