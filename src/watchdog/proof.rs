//! Fixture proof (feature `watchdog-proof`, never in a release build): real signals,
//! through the production decide and terminate code, to processes this run spawned.
//!
//! Why: the stage 4 proofs must show that the TERM, wait, recheck, KILL path works with
//! real signals, without any chance of reaching a process the run did not start.
//! What: [`run`] first runs the cases in which no signal may be sent ([`withheld`]), then
//! the two in which one must ([`signalled`]).
//!
//! [`withheld`] (#91): a fixture under a parent named `watchexec` is hard at critical
//! pressure and held by `watcher_tree`; a live fixture is acted on with a wrong start
//! time, which simulates a reused pid with real readings; the signaller is asked for a pid
//! that is not on its list. Pass: no signal, and each fixture still has its pid and
//! start time.
//!
//! [`signalled`] spawns two fixtures (this binary as `watchdog-proof-fixture`, one that
//! obeys TERM and one that ignores it, each touching 64 MiB), records each pid with the
//! start time read from the OS right after spawn, then runs [`Watchdog::tick`] on live
//! snapshots and [`Watchdog::act`] with [`ProofSignaller`]. The snapshot keeps only the
//! fixtures, and reports host pressure as critical: the one input the proof supplies.
//! `ProofSignaller` re-reads the pid's start time and parent just before each signal and
//! refuses anything that is not a recorded fixture, still a child of this process. The
//! limits are fixed in code (16 MiB soft, 32 MiB hard, 3 samples); no config key reaches
//! this mode, and `enforce` stays refused. Pass: the obeying fixture exits after TERM
//! with no KILL, the ignoring one is killed after the 30 s grace, and their exit statuses
//! say signal 15 and signal 9.
//! Test: none in `cargo test`; the proof script `wd-proof.sh` runs it on a booked host.

use std::io::Read;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::json;

use super::config::Limits;
use super::fixtures::{Fixtures, record_starts};
use super::procs::SystemProcs;
use super::signal::{RealClock, RealSignaller, Sig, Signaller};
use super::{Config, Decision, Grade, Os, Outcome, ProcSource, Snapshot, Watchdog};

/// The fixture subcommand; its one argument is a word of [`MODES`].
pub const FIXTURE_COMMAND: &str = "watchdog-proof-fixture";
/// `--obey` and `--ignore` TERM; `--held` ends when its stdin closes; `--parent` starts a
/// `--held` one and touches no memory.
pub const MODES: [&str; 4] = ["--obey", "--ignore", "--held", "--parent"];
const FIXTURE_BYTES: usize = 64 * 1024 * 1024;
/// A fixture exits on its own after this long, so none can outlive a failed run.
const FIXTURE_LIFE: Duration = Duration::from_secs(300);

/// The parent of the exempt fixture. Its end, by a signal too, closes the child's stdin,
/// so the child cannot outlive it.
fn parent() -> i32 {
    let held = std::env::current_exe().and_then(|exe| {
        Command::new(exe)
            .args([FIXTURE_COMMAND, "--held"])
            .stdin(Stdio::piped())
            .spawn()
    });
    let Ok(mut held) = held else {
        return 1;
    };
    std::thread::sleep(FIXTURE_LIFE);
    drop(held.stdin.take());
    i32::from(held.wait().is_err())
}

/// The fixture body: touch 64 MiB, then wait as `mode` says, and exit.
pub fn fixture(mode: &str) -> i32 {
    if mode == "--parent" {
        return parent();
    }
    let mut mem = vec![0u8; FIXTURE_BYTES];
    for i in (0..mem.len()).step_by(4096) {
        mem[i] = 1;
    }
    if mode == "--held" {
        let mut end = [0u8; 1];
        let _ = std::io::stdin().read(&mut end);
        return i32::from(mem[0]) - 1;
    }
    if mode == "--ignore" {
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

fn spawn(root: &Path, mode: &str) -> Result<Child, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(exe);
    if mode == "--parent" {
        // The name the protection rules read; the program is this binary.
        cmd.arg0("watchexec");
    }
    cmd.args([FIXTURE_COMMAND, mode])
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())
}

/// Ticks on live snapshots of `keep` until `ready`; `Err` after 10 looks.
fn graded(
    wd: &mut Watchdog,
    keep: &[(i32, u64)],
    ready: impl Fn(&Outcome) -> bool,
) -> Result<Outcome, String> {
    for _ in 0..10 {
        let o = wd.tick(&fixtures_only(keep)?);
        if ready(&o) {
            return Ok(o);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err("fixtures never graded as the case needs".to_string())
}

/// Prints one case's result and returns it.
fn case(name: &str, pass: bool) -> bool {
    println!("{}", json!({"case": name, "pass": pass}));
    pass
}

/// #91: the cases in which no signal may be sent. See the module doc.
fn withheld(root: &Path) -> Result<bool, String> {
    let mut fx: Fixtures<Child> = Fixtures {
        children: Vec::new(),
    };
    fx.children.push(spawn(root, "--obey")?);
    fx.children.push(spawn(root, "--parent")?);
    std::thread::sleep(Duration::from_secs(2));
    let first = SystemProcs.snapshot(0)?;
    let own = record_starts(&fx, &first)?;
    let (live, parent) = (own[0], own[1]);
    let exempt = first
        .procs
        .iter()
        .find(|p| p.ppid == parent.0)
        .and_then(|p| Some((p.pid, p.start?)))
        .ok_or("the exempt fixture did not start")?;
    let keep = [live, parent, exempt];
    let mut wd = Watchdog::new(proof_config(root.to_path_buf()));
    let find = |o: &Outcome, pid: i32| o.decisions.iter().find(|d| d.pid == pid).cloned();
    // The live fixture is the control: the same look makes it eligible.
    let out = graded(&mut wd, &keep, |o| {
        find(o, live.0).is_some_and(|d| d.would_act)
            && find(o, exempt.0).is_some_and(|d| d.grade == Grade::Hard)
    })?;
    let (Some(on_live), Some(on_exempt)) = (find(&out, live.0), find(&out, exempt.0)) else {
        return Err("a fixture has no decision".to_string());
    };
    let mut sig = ProofSignaller {
        spawned: keep.to_vec(),
        log: Vec::new(),
    };
    let act = |d: Decision, sig: &mut ProofSignaller| -> Vec<&'static str> {
        let one = Outcome {
            decisions: vec![d],
            ..Outcome::default()
        };
        let mut fresh = || {
            fixtures_only(&keep).unwrap_or_else(|_| Snapshot {
                procs: Vec::new(),
                ..first.clone()
            })
        };
        let actions = wd.act(&one, sig, &mut RealClock, &mut fresh);
        for a in &actions {
            println!("{}", a.to_json());
        }
        actions.iter().map(|a| a.outcome).collect()
    };
    let rule = on_exempt.protected == Some("watcher_tree") && !on_exempt.would_act;
    let none = act(on_exempt.clone(), &mut sig).is_empty();
    // The same decision with `would_act` set by hand: the recheck holds it too.
    let forced = Decision {
        would_act: true,
        ..on_exempt
    };
    let held = act(forced, &mut sig) == ["aborted_before_term"];
    let mut pass = case("exempt_process", rule && none && held && sig.log.is_empty());
    let reused = Decision {
        start: live.1 + 1,
        ..on_live
    };
    let stopped = act(reused, &mut sig) == ["aborted_before_term"];
    pass &= case("wrong_start_time", stopped && sig.log.is_empty());
    // The signaller on its own: a pid it was not given, then a wrong start time for one.
    sig.spawned.retain(|s| *s != live);
    let refused = |r: Result<(), String>, why: &str| r.is_err_and(|e| e.contains(why));
    let foreign = refused(sig.send(live.0, Sig::Term), "was not spawned");
    sig.spawned.push((live.0, live.1 + 1));
    let wrong = refused(sig.send(live.0, Sig::Term), "no longer");
    pass &= case("foreign_pid", foreign && wrong);
    let after = SystemProcs.snapshot(0)?;
    let alive = |(pid, start): (i32, u64)| {
        let mut same = after.procs.iter().filter(|p| p.pid == pid);
        same.any(|p| p.start == Some(start))
    };
    pass &= case("still_alive", alive(live) && alive(exempt));
    Ok(pass)
}

/// The signal that ended `child`, or `None` when it has not ended by one within 5 s.
fn exit_signal(child: &mut Child) -> Option<i32> {
    for _ in 0..50 {
        if let Ok(Some(status)) = child.try_wait() {
            return status.signal();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

/// Runs the proof in `root` (a scratch directory, canonicalized first); prints one JSON
/// line per action and case and returns whether each was as expected. Every return,
/// early `Err` included, drops the [`Fixtures`] guard, which kills and waits for every
/// fixture started so far.
pub fn run(root: PathBuf) -> Result<bool, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("scratch {}: {e}", root.display()))?;
    let withheld = withheld(&root)?;
    Ok(signalled(root)? && withheld)
}

/// The TERM and KILL cases. See the module doc.
fn signalled(root: PathBuf) -> Result<bool, String> {
    let mut fx: Fixtures<Child> = Fixtures {
        children: Vec::new(),
    };
    fx.children.push(spawn(&root, "--obey")?);
    fx.children.push(spawn(&root, "--ignore")?);
    std::thread::sleep(Duration::from_secs(2));
    let first = SystemProcs.snapshot(0)?;
    let spawned = record_starts(&fx, &first)?;
    let mut wd = Watchdog::new(proof_config(root));
    let out = graded(&mut wd, &spawned, |o| {
        o.decisions.iter().filter(|d| d.would_act).count() == spawned.len()
    })?;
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
    // #91: a failed snapshot reads as "gone", so the exit status has to agree.
    let ended: Vec<Option<i32>> = fx.children.iter_mut().map(exit_signal).collect();
    let signals = ended == [Some(libc::SIGTERM), Some(libc::SIGKILL)];
    Ok(case("exit_signals", signals) && pass)
}
