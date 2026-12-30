//! The fixture proof's own children: a guard that stops and reaps every fixture it holds
//! when it is dropped, so no early return leaves one running.
//!
//! Why: the proof spawns real processes; an `Err` between spawn and the end of the run
//! must not leave them behind.
//! What: [`Fixtures`] holds the spawned children behind the [`Fixture`] trait;
//! [`record_starts`] reads each child's start time from a snapshot and fails when one is
//! missing. Dropping the guard runs [`stop`]: TERM, a shared wait, then KILL only for a
//! child that still runs.
//! Test: `early_return_stops_every_fixture`, `fixture_that_ends_on_term_gets_no_kill`,
//! `fixtures_that_ignore_term_are_killed_after_one_shared_limit`,
//! `ended_fixture_gets_no_signal`, `fixture_that_cannot_be_stopped_ends_the_wait`.

use std::io::Write;
use std::time::Duration;

use super::Snapshot;
use super::signal::Sig;
#[cfg(feature = "watchdog-proof")]
use super::signal::{RealSignaller, Signaller};

/// The wait after TERM, and again after KILL, shared by all fixtures.
pub const STOP_LIMIT: Duration = Duration::from_secs(2);
const STOP_POLL: Duration = Duration::from_millis(50);

/// One spawned fixture.
pub trait Fixture {
    fn pid(&self) -> i32;
    /// Whether the child still runs; reaps it if it has exited. Never blocks.
    fn running(&mut self) -> bool;
    /// Sends `sig`; call it only right after [`Fixture::running`] returned true.
    fn send(&mut self, sig: Sig);
}

/// The guard. See the module doc.
pub struct Fixtures<F: Fixture> {
    pub children: Vec<F>,
}

impl<F: Fixture> Fixtures<F> {
    #[cfg(feature = "watchdog-proof")]
    pub fn reap(&mut self) {
        for c in &mut self.children {
            let _ = c.running();
        }
    }
}

impl<F: Fixture> Drop for Fixtures<F> {
    fn drop(&mut self) {
        for pid in stop(&mut self.children, &mut std::thread::sleep) {
            // Not `eprintln!`: it panics when stderr cannot be written.
            let _ = writeln!(
                std::io::stderr(),
                "watchdog-proof: fixture still running after KILL: pid {pid}"
            );
        }
    }
}

/// Stops every fixture: TERM to all, one shared wait of [`STOP_LIMIT`], then KILL to those
/// still running and the same wait again, so a fixture that cannot be stopped ends it too.
/// Returns the pids still running after that.
pub fn stop<F: Fixture>(children: &mut [F], sleep: &mut dyn FnMut(Duration)) -> Vec<i32> {
    let mut left = Vec::new();
    for sig in [Sig::Term, Sig::Kill] {
        for c in children.iter_mut() {
            if c.running() {
                c.send(sig);
            }
        }
        let mut waited = Duration::ZERO;
        loop {
            // Asks every child each time, so each one that has exited is reaped.
            left.clear();
            for c in children.iter_mut() {
                if c.running() {
                    left.push(c.pid());
                }
            }
            if left.is_empty() {
                return left;
            }
            if waited >= STOP_LIMIT {
                break;
            }
            sleep(STOP_POLL);
            waited += STOP_POLL;
        }
    }
    left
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

    // `Ok(None)` means our own child, not reaped yet, so its pid cannot be reused before
    // the signal; a child already reaped, or an error, counts as not running: no signal.
    fn running(&mut self) -> bool {
        matches!(self.try_wait(), Ok(None))
    }

    fn send(&mut self, sig: Sig) {
        let _ = RealSignaller.send(self.pid(), sig);
    }
}
