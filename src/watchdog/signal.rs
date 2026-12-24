//! The termination sequence behind a trait (plan section 5). No production code calls it.
//!
//! Why: stopping a foreign process must be TERM first, then KILL only after a grace period
//! and a second recheck of the same pid and start time, so a reused pid is never hit. The
//! sequence has to be testable without a real signal, so the sender is a trait.
//! What: [`terminate`] rechecks, sends TERM to the pid only (never the group), polls the
//! recheck every second for 30 s, rechecks once more and only then sends KILL. A recheck
//! that finds the process gone ends the sequence without KILL; one that finds another
//! start time on the pid (`Reused`) or a process no longer eligible stops it too.
//! [`RealSignaller`] exists for a later enforcing build; in this build only tests reach
//! this module, through `Mode::Enforce`, which exists only under `cfg(test)`, and they
//! use a recording fake.
//! Test: `term_obeyed_sends_no_kill`, `term_ignored_kills_after_grace_and_recheck`,
//! `reused_pid_during_grace_is_never_killed`, `impossible_reading_never_signals`.
// Nothing outside tests calls into this module in this build (enforce is unreachable).
#![cfg_attr(not(any(test, feature = "watchdog-proof")), allow(dead_code))]

use std::time::Duration;

use serde_json::{Value, json};

/// Time between TERM and KILL.
pub const GRACE: Duration = Duration::from_secs(30);
/// Recheck period inside the grace time.
pub const POLL: Duration = Duration::from_secs(1);

/// The two signals the watchdog may ever send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sig {
    Term,
    Kill,
}

/// Sends a signal to one pid.
pub trait Signaller {
    fn send(&mut self, pid: i32, sig: Sig) -> Result<(), String>;
}

/// Sleeps between rechecks.
pub trait Clock {
    fn sleep(&mut self, d: Duration);
}

/// What a recheck found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recheck {
    /// No process holds the pid.
    Gone,
    /// The pid is held by a process with another start time.
    Reused,
    /// The same process, but no longer eligible; the rule or reason.
    Cleared(&'static str),
    /// The same process, still eligible.
    Still,
}

impl Recheck {
    fn as_str(self) -> &'static str {
        match self {
            Recheck::Gone => "gone",
            Recheck::Reused => "pid_reused",
            Recheck::Cleared(r) => r,
            Recheck::Still => "still_eligible",
        }
    }
}

/// The action log entry for one sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub pid: i32,
    pub start: u64,
    pub rechecks: Vec<(&'static str, Recheck)>,
    pub term_sent: bool,
    pub kill_sent: bool,
    pub outcome: &'static str,
    pub waited_secs: u64,
    pub error: Option<String>,
}

impl Action {
    pub fn to_json(&self) -> Value {
        let rechecks: Vec<Value> = self
            .rechecks
            .iter()
            .map(|(step, r)| json!({"step": step, "found": r.as_str()}))
            .collect();
        json!({
            "v": 1,
            "pid": self.pid,
            "start": self.start,
            "rechecks": rechecks,
            "term_sent": self.term_sent,
            "kill_sent": self.kill_sent,
            "outcome": self.outcome,
            "waited_secs": self.waited_secs,
            "error": self.error,
        })
    }
}

/// TERM, wait up to [`GRACE`], recheck, KILL. See the module doc.
///
/// Postcondition: `kill_sent` implies `term_sent`, a `Still` recheck right before KILL,
/// and `waited_secs` equal to the grace time.
pub fn terminate(
    pid: i32,
    start: u64,
    sig: &mut dyn Signaller,
    clock: &mut dyn Clock,
    recheck: &mut dyn FnMut() -> Recheck,
) -> Action {
    let mut a = Action {
        pid,
        start,
        rechecks: Vec::new(),
        term_sent: false,
        kill_sent: false,
        outcome: "aborted_before_term",
        waited_secs: 0,
        error: None,
    };
    if pid <= 1 {
        a.outcome = "refused_pid";
        return a;
    }
    let r = recheck();
    a.rechecks.push(("before_term", r));
    if r != Recheck::Still {
        return a;
    }
    if let Err(e) = sig.send(pid, Sig::Term) {
        a.outcome = "term_failed";
        a.error = Some(e);
        return a;
    }
    a.term_sent = true;
    while a.waited_secs < GRACE.as_secs() {
        clock.sleep(POLL);
        a.waited_secs += POLL.as_secs();
        match recheck() {
            Recheck::Gone => {
                a.rechecks.push(("grace", Recheck::Gone));
                a.outcome = "exited_after_term";
                return a;
            }
            Recheck::Reused => {
                a.rechecks.push(("grace", Recheck::Reused));
                a.outcome = "pid_reused";
                return a;
            }
            Recheck::Cleared(_) | Recheck::Still => {}
        }
    }
    let r = recheck();
    a.rechecks.push(("before_kill", r));
    match r {
        Recheck::Still => {}
        Recheck::Gone => {
            a.outcome = "exited_after_term";
            return a;
        }
        Recheck::Reused => {
            a.outcome = "pid_reused";
            return a;
        }
        Recheck::Cleared(_) => {
            a.outcome = "aborted_before_kill";
            return a;
        }
    }
    match sig.send(pid, Sig::Kill) {
        Ok(()) => {
            a.kill_sent = true;
            a.outcome = "killed";
        }
        Err(e) => {
            a.outcome = "kill_failed";
            a.error = Some(e);
        }
    }
    debug_assert!(!a.kill_sent || (a.term_sent && a.waited_secs == GRACE.as_secs()));
    a
}

/// The real sender, for a later enforcing build. Nothing in this build constructs it.
pub struct RealSignaller;

impl Signaller for RealSignaller {
    fn send(&mut self, pid: i32, sig: Sig) -> Result<(), String> {
        if pid <= 1 {
            return Err(format!("refused pid {pid}"));
        }
        let signo = match sig {
            Sig::Term => libc::SIGTERM,
            Sig::Kill => libc::SIGKILL,
        };
        // SAFETY: a plain syscall on one positive pid; never a group (pid > 1).
        let rc = unsafe { libc::kill(pid, signo) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().to_string())
        }
    }
}

/// Wall-clock sleep, for a later enforcing build.
pub struct RealClock;

impl Clock for RealClock {
    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}
