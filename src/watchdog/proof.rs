//! Fixture proof (feature `watchdog-proof`, never in a release build): real signals,
//! through the production decide and terminate code, to processes this run spawned.
//!
//! Why: the stage 4 proofs must show that the TERM, wait, recheck, KILL path works with
//! real signals, without any chance of reaching a process the run did not start.
//! What: [`run`] spawns two fixtures (this binary as `watchdog-proof-fixture`, one that
//! obeys TERM and one that ignores it, each touching 64 MiB), records each pid with the
//! start time read from the OS right after spawn, then runs [`Watchdog::tick`] on live
//! snapshots and [`Watchdog::act`] with [`ProofSignaller`]. The snapshot keeps only the
//! fixtures, and reports host pressure as critical: the one input the proof supplies.
//! `ProofSignaller` re-reads the pid's start time and parent just before each signal and
//! refuses anything that is not a recorded fixture, still a child of this process. The
//! limits are fixed in code (16 MiB soft, 32 MiB hard, 3 samples); no config key reaches
//! this mode, and `enforce` stays refused. Pass: the obeying fixture exits after TERM
//! with no KILL, the ignoring one is killed after the 30 s grace.
//! Test: none in `cargo test`; the proof script `wd-proof.sh` runs it on a booked host.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::json;

use super::config::Limits;
use super::fixtures::{Fixtures, record_starts};
use super::procs::SystemProcs;
use super::signal::{RealClock, RealSignaller, Sig, Signaller};
use super::{Config, Os, ProcSource, Snapshot, Watchdog};

/// The fixture subcommand: `--obey` or `--ignore`.
pub const FIXTURE_COMMAND: &str = "watchdog-proof-fixture";
const FIXTURE_BYTES: usize = 64 * 1024 * 1024;
/// A fixture exits on its own after this long, so none can outlive a failed run.
const FIXTURE_LIFE: Duration = Duration::from_secs(300);

/// The fixture body: touch 64 MiB, optionally ignore TERM, sleep, exit.
pub fn fixture(ignore_term: bool) -> i32 {
    let mut mem = vec![0u8; FIXTURE_BYTES];
    for i in (0..mem.len()).step_by(4096) {
        mem[i] = 1;
    }
    if ignore_term {
        // SAFETY: setting a signal disposition for this process only.
        unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) };
    }
    std::thread::sleep(FIXTURE_LIFE);
    i32::from(mem[0])
}

/// Refuses every pid that is not a recorded fixture with its recorded start time.
pub struct ProofSignaller {
    pub spawned: Vec<(i32, u64)>,
    pub log: Vec<(i32, Sig, Result<(), String>)>,
}

impl Signaller for ProofSignaller {
    fn send(&mut self, pid: i32, sig: Sig) -> Result<(), String> {
        let r = self.check(pid).and_then(|()| RealSignaller.send(pid, sig));
        self.log.push((pid, sig, r.clone()));
        r
    }
}

impl ProofSignaller {
    fn check(&self, pid: i32) -> Result<(), String> {
        let Some(&(_, start)) = self.spawned.iter().find(|(p, _)| *p == pid) else {
            return Err(format!("refused: pid {pid} was not spawned by this proof"));
        };
        let snap = SystemProcs.snapshot(0)?;
        let own = snap.own_pid;
        match snap.procs.iter().find(|p| p.pid == pid) {
            Some(p) if p.start == Some(start) && p.ppid == own => Ok(()),
            Some(_) => Err(format!(
                "refused: pid {pid} is no longer the spawned fixture"
            )),
            None => Err(format!("refused: pid {pid} is gone")),
        }
    }
}

/// The proof's fixed config: tiny limits, its own repo root, no notify route.
fn proof_config(root: PathBuf) -> Config {
    Config {
        limits: Some(Limits {
            soft: 16 * 1024 * 1024,
            hard: 32 * 1024 * 1024,
            growth_soft: 1 << 40,
            named_soft: Vec::new(),
        }),
        hard_samples: 3,
        hard_window: 0,
        linux_warn: Some(50.0),
        linux_critical: Some(90.0),
        repo_roots: vec![root],
        ..Config::default()
    }
}

/// A live snapshot holding only the fixtures, with pressure reported critical.
fn fixtures_only(spawned: &[(i32, u64)]) -> Result<Snapshot, String> {
    let mut s = SystemProcs.snapshot(0)?;
    s.procs
        .retain(|p| spawned.iter().any(|&(pid, _)| pid == p.pid));
    s.host.pressure_raw = Some(match s.os {
        #[cfg(any(test, target_os = "macos"))]
        Os::Macos => 4.0,
        #[cfg(any(test, target_os = "linux"))]
        Os::Linux => 100.0,
    });
    Ok(s)
}

fn spawn(root: &std::path::Path, mode: &str) -> Result<Child, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Command::new(exe)
        .args([FIXTURE_COMMAND, mode])
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())
}

/// Runs the proof in `root` (a scratch directory, canonicalized first); prints one JSON
/// line per action and returns whether both outcomes were as expected. Every return,
/// early `Err` included, drops the [`Fixtures`] guard, which kills and waits for every
/// fixture started so far.
pub fn run(root: PathBuf) -> Result<bool, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("scratch {}: {e}", root.display()))?;
    let mut fx: Fixtures<Child> = Fixtures {
        children: Vec::new(),
    };
    fx.children.push(spawn(&root, "--obey")?);
    fx.children.push(spawn(&root, "--ignore")?);
    std::thread::sleep(Duration::from_secs(2));
    let first = SystemProcs.snapshot(0)?;
    let spawned = record_starts(&fx, &first)?;
    let mut wd = Watchdog::new(proof_config(root));
    let mut out = None;
    for _ in 0..10 {
        let o = wd.tick(&fixtures_only(&spawned)?);
        if o.decisions.iter().filter(|d| d.would_act).count() == spawned.len() {
            out = Some(o);
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let out = out.ok_or("fixtures never graded hard and eligible")?;
    let mut sig = ProofSignaller {
        spawned: spawned.clone(),
        log: Vec::new(),
    };
    let mut fresh = || {
        // Reap any fixture that exited, so a gone pid reads as gone.
        fx.reap();
        fixtures_only(&spawned).unwrap_or_else(|_| Snapshot {
            procs: Vec::new(),
            ..first.clone()
        })
    };
    let actions = wd.act(&out, &mut sig, &mut RealClock, &mut fresh);
    for a in &actions {
        println!("{}", a.to_json());
    }
    for (pid, s, r) in &sig.log {
        println!(
            "{}",
            json!({"signal": format!("{s:?}"), "pid": pid, "ok": r.is_ok()})
        );
    }
    let by = |pid: i32| actions.iter().find(|a| a.pid == pid).map(|a| a.outcome);
    let pass = by(spawned[0].0) == Some("exited_after_term")
        && by(spawned[1].0) == Some("killed")
        && sig.log.iter().all(|(_, _, r)| r.is_ok());
    Ok(pass)
}
