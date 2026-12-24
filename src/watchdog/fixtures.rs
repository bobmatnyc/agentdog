//! The fixture proof's own children: a guard that kills and waits for every fixture it
//! holds when it is dropped, so no early return leaves one running.
//!
//! Why: the proof spawns real processes; an `Err` between spawn and the end of the run
//! must not leave them behind.
//! What: [`Fixtures`] holds the spawned children behind the [`Fixture`] trait;
//! [`record_starts`] reads each child's start time from a snapshot and fails when one is
//! missing. Dropping the guard kills and waits for every child (one already reaped is
//! skipped by its own `kill_and_wait`).
//! Test: `early_return_kills_and_waits_every_fixture`.
// Only the tests and the `watchdog-proof` feature use this module.
#![cfg_attr(not(any(test, feature = "watchdog-proof")), allow(dead_code))]

use super::Snapshot;

/// One spawned fixture.
pub trait Fixture {
    fn pid(&self) -> i32;
    /// Reaps the child if it has exited.
    fn reap(&mut self);
    /// Kills the child if it is still running, then waits for it.
    fn kill_and_wait(&mut self);
}

/// The guard. See the module doc.
pub struct Fixtures<F: Fixture> {
    pub children: Vec<F>,
}

impl<F: Fixture> Fixtures<F> {
    pub fn reap(&mut self) {
        for c in &mut self.children {
            c.reap();
        }
    }
}

impl<F: Fixture> Drop for Fixtures<F> {
    fn drop(&mut self) {
        for c in &mut self.children {
            c.kill_and_wait();
        }
    }
}

/// `(pid, start)` for every fixture, from `snap`; `Err` when one is not in it.
pub fn record_starts<F: Fixture>(
    f: &Fixtures<F>,
    snap: &Snapshot,
) -> Result<Vec<(i32, u64)>, String> {
    f.children
        .iter()
        .map(|c| {
            let pid = c.pid();
            snap.procs
                .iter()
                .find(|p| p.pid == pid)
                .and_then(|p| p.start)
                .map(|s| (pid, s))
                .ok_or_else(|| format!("fixture {pid} not found after spawn"))
        })
        .collect()
}

#[cfg(feature = "watchdog-proof")]
impl Fixture for std::process::Child {
    fn pid(&self) -> i32 {
        self.id() as i32
    }

    fn reap(&mut self) {
        let _ = self.try_wait();
    }

    fn kill_and_wait(&mut self) {
        // Our own child only; a child already reaped makes `kill` a no-op error.
        if matches!(self.try_wait(), Ok(None)) {
            let _ = self.kill();
        }
        let _ = self.wait();
    }
}
