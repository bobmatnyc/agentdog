//! Watchdog tests. No test sends a signal to any process: the only `Signaller` here is
//! the recording fake. Every snapshot is a fixture, except in
//! `records_hold_no_argv_or_cwd`, `git_markers_reach_no_record` and `tests/look.rs`,
//! which read processes they start.

mod look;
mod marks;
mod records;
mod status;
mod worker;

use std::cell::{Cell, RefCell};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::time::Duration;

use serde_json::Value;

use super::alert::{ALERTS_FILE, Files, NoNotify, Notified, Notifier, TRACES_FILE, persist};
use super::config::{self, ENFORCE_REFUSED, Limits};
use super::procs::{
    SystemProcs, parse_linux_rollup, parse_linux_stat, parse_linux_status, parse_procargs,
};
use super::protect::{Table, Verdict};
use super::signal::{self, Clock, Recheck, Sig, Signaller};
use super::*;
use crate::state::testutil::TempDir;

const UID: u32 = 501;
const OWN: i32 = 900;
const REPO: &str = "/work/repo";
const USER_CG: &str = "/user.slice/user-501.slice/user@501.service/app.slice/a.scope";

fn gib(n: u64) -> u64 {
    n * GIB
}

/// A user process: argv is the exe, cwd outside any repo, footprint 1 GiB.
fn mk(pid: i32, ppid: i32, exe: &str) -> Proc {
    Proc {
        pid,
        ppid,
        uid: UID,
        start: Some(1_000 + pid as u64),
        comm: exe
            .rsplit('/')
            .next()
            .unwrap_or(exe)
            .chars()
            .take(16)
            .collect(),
        exe: Some(exe.to_string()),
        argv: Some(vec![exe.to_string()]),
        cwd: Some("/tmp/scratch".to_string()),
        cgroup: Some(USER_CG.to_string()),
        footprint: Some(gib(1)),
        peak: None,
        readable: true,
        parent_unread: false,
    }
}

fn argv(mut p: Proc, words: &[&str]) -> Proc {
    p.argv = Some(words.iter().map(|w| w.to_string()).collect());
    p
}

fn fp(mut p: Proc, bytes: u64) -> Proc {
    p.footprint = Some(bytes);
    p
}

/// launchd, agentdog, a tmux server and claude, codex and tm sessions under it, each
/// with a child shell; a python under claude's shell.
fn base_tree() -> Vec<Proc> {
    let mut launchd = mk(1, 0, "/sbin/launchd");
    launchd.uid = 0;
    vec![
        launchd,
        mk(OWN, 1, "/opt/agentdog/bin/agentdog"),
        mk(30, 1, "/opt/homebrew/bin/tmux"),
        mk(20, 30, "/Users/u/.local/bin/claude"),
        argv(
            mk(21, 30, "/opt/homebrew/bin/node"),
            &[
                "node",
                "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex",
            ],
        ),
        mk(22, 30, "/Users/u/.cargo/bin/tm"),
        mk(50, 20, "/opt/homebrew/bin/zsh"),
        mk(51, 21, "/opt/homebrew/bin/bash"),
        mk(52, 50, "/opt/homebrew/bin/python3"),
    ]
}

fn snap(os: Os, at: u64, procs: Vec<Proc>, pressure: f64) -> Snapshot {
    Snapshot {
        os,
        at,
        host: Host {
            ram: Some(gib(128)),
            swap: Some(0),
            pressure_raw: Some(pressure),
        },
        procs,
        own_pid: OWN,
        own_uid: UID,
    }
}

/// The base tree with pid 52 at `bytes`, macOS, at `at`.
fn with_52(at: u64, bytes: u64, pressure: f64) -> Snapshot {
    let procs = base_tree()
        .into_iter()
        .map(|p| if p.pid == 52 { fp(p, bytes) } else { p })
        .collect();
    snap(Os::Macos, at, procs, pressure)
}

fn limits() -> Limits {
    Limits {
        soft: gib(8),
        hard: gib(24),
        growth_soft: gib(4),
        named_soft: vec![("trusty-search".to_string(), gib(22))],
    }
}

fn cfg() -> Config {
    Config {
        limits: Some(limits()),
        repo_roots: vec![REPO.into()],
        ..Config::default()
    }
}

fn enforcing() -> Config {
    Config {
        mode: Mode::Enforce,
        ..cfg()
    }
}

/// Records every signal; never calls kill.
#[derive(Clone, Default)]
struct Recorder(Rc<RefCell<Vec<(i32, Sig)>>>);

impl Signaller for Recorder {
    fn send(&mut self, pid: i32, sig: Sig) -> Result<(), String> {
        self.0.borrow_mut().push((pid, sig));
        Ok(())
    }
}

impl Recorder {
    fn sent(&self) -> Vec<(i32, Sig)> {
        self.0.borrow().clone()
    }
}

#[derive(Default)]
struct FakeClock(Duration);

impl Clock for FakeClock {
    fn sleep(&mut self, d: Duration) {
        self.0 += d;
    }
}

/// Runs the test-only enforce path over `out` with a fresh snapshot from `fresh`.
fn enforce_with(
    wd: &Watchdog,
    out: &Outcome,
    rec: &Recorder,
    fresh: &mut dyn FnMut() -> Snapshot,
) -> (Vec<signal::Action>, FakeClock) {
    let mut clock = FakeClock::default();
    let mut sig = rec.clone();
    let actions = wd.enforce(out, &mut sig, &mut clock, fresh);
    (actions, clock)
}

/// Three hard samples of pid 52 at 30 GiB over 2 min at critical pressure.
fn hard_outcome(wd: &mut Watchdog) -> Outcome {
    wd.tick(&with_52(0, gib(30), 4.0));
    wd.tick(&with_52(60, gib(30), 4.0));
    wd.tick(&with_52(120, gib(30), 4.0))
}

fn reasons(out: &Outcome) -> Vec<String> {
    out.traces
        .iter()
        .filter(|t| t["reason"] == "impossible_reading")
        .map(|t| t["detail"].as_str().unwrap_or_default().to_string())
        .collect()
}

// --- config -------------------------------------------------------------------------

#[test]
fn config_refuses_enforce() {
    let err = config::parse("[watchdog]\nmode = \"enforce\"\n").unwrap_err();
    assert!(err.contains(ENFORCE_REFUSED), "{err}");
    assert!(err.contains("line 2"), "{err}");
    assert_eq!(config::parse("").unwrap().mode, Mode::Observe);
    assert_eq!(config::parse("mode = \"off\"").unwrap().mode, Mode::Off);
    // `agentdog run` stops with exit 2 before it opens the store or reads a process.
    let t = TempDir::new("wd-enforce");
    let file = t.path().join("watchdog.conf");
    std::fs::write(&file, "mode = \"enforce\"\n").unwrap();
    assert!(config::load(&file).unwrap_err().contains(ENFORCE_REFUSED));
    let opts = crate::sampler::Options {
        once: true,
        state_dir: Some(t.path().join("state")),
        watchdog_config: Some(file),
        ..Default::default()
    };
    let env = |_: &str| -> Option<std::ffi::OsString> { None };
    let (code, msg) = crate::sampler::run(&opts, &env).unwrap_err();
    assert_eq!(code, 2);
    assert!(msg.contains(ENFORCE_REFUSED), "{msg}");
    assert!(!t.path().join("state").exists());
}

#[test]
fn config_reads_every_key() {
    let text = r#"
[watchdog]
mode = "observe"
soft_footprint_gib = 6.5
hard_footprint_gib = 20
growth_soft_gib = 3
named_soft_gib = ["trusty-search=22", "big-app=10"]
sample_secs = 30
hard_samples = 4
hard_window_secs = 90
warn_hold_secs = 200
cooldown_secs = 600
growth_window_secs = 120
max_growth_gib_per_sec = 2
linux_pressure_warn = 10
linux_pressure_critical = 40.5
notify_script = "/opt/notify/bin/notify-command"
notify_session = "pm-agentdog"
repo_roots = ["/work/a", "/work/b"]
"#;
    let c = config::parse(text).unwrap();
    let l = c.limits.unwrap();
    assert_eq!(l.soft, gib(13) / 2);
    assert_eq!((l.hard, l.growth_soft), (gib(20), gib(3)));
    assert_eq!(l.named_soft("big-app"), Some(gib(10)));
    assert_eq!(l.prefilter(), gib(3));
    assert_eq!((c.sample, c.hard_samples, c.hard_window), (30, 4, 90));
    assert_eq!((c.warn_hold, c.cooldown, c.growth_window), (200, 600, 120));
    assert_eq!(c.max_growth_rate, Some(gib(2)));
    assert_eq!((c.linux_warn, c.linux_critical), (Some(10.0), Some(40.5)));
    assert_eq!(c.notify_session.as_deref(), Some("pm-agentdog"));
    assert_eq!(c.repo_roots.len(), 2);
    // The workstation preset, then one key over it.
    let p = config::parse("preset = \"mac-studio-128g\"\nhard_footprint_gib = 30").unwrap();
    let pl = p.limits.unwrap();
    assert_eq!(
        (pl.soft, pl.hard, pl.growth_soft),
        (gib(8), gib(30), gib(4))
    );
    assert_eq!(pl.named_soft("trusty-search"), Some(gib(22)));
    // A host with no measurement has no limits, and a missing file is
    // the default config.
    assert_eq!(config::parse("mode = \"observe\"").unwrap().limits, None);
    let t = TempDir::new("wd-missing");
    assert_eq!(
        config::load(&t.path().join("absent.conf")).unwrap(),
        Config::default()
    );
}

#[test]
fn config_rejects_bad_input() {
    for bad in [
        "soft_footprint_gib = 8",
        "soft_footprint_gib = 8\nhard_footprint_gib = 8\ngrowth_soft_gib = 1",
        "preset = \"other-host\"",
        "mode = \"watch\"",
        "notify_session = \"pm\"",
        "notify_script = \"relative/notify-command\"\nnotify_session = \"pm\"",
        "linux_pressure_warn = 10",
        "linux_pressure_warn = 50\nlinux_pressure_critical = 40",
        "named_soft_gib = [\"trusty-search\"]",
        "named_soft_gib = [\"trusty-search=22\"]",
        "hard_footprint_gib = 0",
        "sample_secs = 1",
        "bogus = 1",
        "mode = \"off\"\nmode = \"off\"",
        "[explain]",
    ] {
        assert!(config::parse(bad).is_err(), "accepted: {bad}");
    }
}

#[test]
fn broad_repo_roots_are_refused() {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/Users/u".to_string());
    for bad in ["/", "/work", home.as_str()] {
        let text = format!("repo_roots = [\"{bad}\"]");
        let err = config::parse(&text).unwrap_err();
        assert!(err.contains("too broad"), "{bad}: {err}");
    }
    assert!(config::parse("repo_roots = [\"/work/repo\"]").is_ok());
    let mut wd = Watchdog::new(cfg());
    let enrolled = ["/", "/work", home.as_str(), "/work/other"];
    wd.set_repos(enrolled.iter().map(std::path::PathBuf::from).collect());
    let want: Vec<std::path::PathBuf> = vec!["/work/other".into(), REPO.into()];
    assert_eq!(wd.repos, want);
}

// --- protection ---------------------------------------------------------------------

/// Every macOS rule, by pid.
fn macos_table() -> Snapshot {
    let mut other = mk(10, 1, "/usr/local/bin/x");
    other.uid = 0;
    let mut no_exe = mk(12, 20, "/x");
    no_exe.exe = None;
    let mut chrome = mk(
        80,
        1,
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    );
    chrome.cwd = Some("/".to_string());
    let mut in_repo = mk(81, 1, "/opt/homebrew/bin/python3");
    in_repo.cwd = Some(format!("{REPO}/sub"));
    let mut procs = base_tree();
    procs.extend([
        other,
        mk(11, 20, "/usr/bin/git"),
        no_exe,
        mk(40, 1, "/Users/u/.cargo/bin/trusty-search"),
        mk(41, 1, "/opt/homebrew/bin/postgres"),
        argv(
            mk(60, 50, "/Users/u/.cargo/bin/cargo"),
            &["cargo", "watch", "-x", "test"],
        ),
        mk(61, 60, "/opt/homebrew/bin/dash"),
        mk(62, 61, "/work/repo/target/debug/deps/agentdog-0a1b"),
        mk(63, 50, "/opt/homebrew/bin/watchexec"),
        argv(
            mk(64, 50, "/opt/homebrew/bin/node"),
            &["node", "/work/repo/node_modules/.bin/tsc", "--watch"],
        ),
        argv(mk(70, 50, "/Users/u/.cargo/bin/cargo"), &["cargo", "build"]),
        mk(71, 70, "/Users/u/.rustup/toolchains/x/bin/rustc"),
        mk(72, 71, "/opt/homebrew/bin/python3"),
        chrome,
        in_repo,
    ]);
    snap(Os::Macos, 0, procs, 1.0)
}

/// Every Linux system rule, by pid.
fn linux_table() -> Snapshot {
    let mut kthread = mk(200, 2, "/x");
    kthread.argv = Some(Vec::new());
    let mut no_cg = mk(201, 20, "/usr/bin/python3");
    no_cg.cgroup = None;
    let mut sys_cg = mk(202, 20, "/usr/bin/python3");
    sys_cg.cgroup = Some("/system.slice/cron.service".to_string());
    let mut procs = base_tree();
    procs.extend([kthread, no_cg, sys_cg, mk(203, 50, "/usr/bin/python3")]);
    // Linux user uids start at 1000.
    for p in procs.iter_mut().filter(|p| p.uid == UID) {
        p.uid = 1001;
    }
    let mut s = snap(Os::Linux, 0, procs, 1.0);
    s.own_uid = 1001;
    s
}

fn verdict(s: &Snapshot, pid: i32) -> Verdict {
    let p = s.procs.iter().find(|p| p.pid == pid).unwrap();
    Table::new(s).verdict(p, &[REPO.into()])
}

#[test]
fn protection_rules_table() {
    let mac = macos_table();
    let linux = linux_table();
    let cases: [(&Snapshot, i32, Option<&str>); 26] = [
        (&mac, 1, Some("pid_1")),
        (&mac, 10, Some("other_user")),
        (&mac, OWN, Some("agentdog")),
        // A runaway /usr/bin/git is alert only: /usr/bin is on the system list.
        (&mac, 11, Some("system_path")),
        (&mac, 12, Some("exe_unknown")),
        (&mac, 20, Some("agent")),
        (&mac, 21, Some("agent")),
        (&mac, 22, Some("agent")),
        (&mac, 30, Some("tmux")),
        (&mac, 40, Some("trusty_service")),
        (&mac, 41, Some("database")),
        (&mac, 50, Some("agent_shell")),
        (&mac, 51, Some("agent_shell")),
        (&mac, 60, Some("watcher_tree")),
        (&mac, 62, Some("watcher_tree")),
        (&mac, 70, Some("build_tree")),
        (&mac, 72, Some("build_tree")),
        (&mac, 80, Some("owner_unknown")),
        (&mac, 52, None),
        (&mac, 81, None),
        (&linux, 200, Some("kernel_thread")),
        (&linux, 201, Some("cgroup_unknown")),
        (&linux, 202, Some("system_cgroup")),
        (&linux, 50, Some("agent_shell")),
        (&linux, 203, None),
        (&linux, 1, Some("pid_1")),
    ];
    for (s, pid, want) in cases {
        assert_eq!(verdict(s, pid).reason, want, "pid {pid} on {:?}", s.os);
    }
    // A Linux system uid only applies when agentdog itself runs as one.
    let mut low = linux_table();
    low.own_uid = 500;
    for p in &mut low.procs {
        p.uid = 500;
    }
    assert_eq!(verdict(&low, 203).reason, Some("system_uid"));
}

#[test]
fn watcher_trees_are_protected() {
    let mac = macos_table();
    // cargo watch, its shell, the test binary it runs, watchexec and tsc --watch.
    for pid in [60, 61, 62, 63, 64] {
        assert_eq!(verdict(&mac, pid).reason, Some("watcher_tree"), "pid {pid}");
    }
}

#[test]
fn agent_child_shells_are_protected() {
    let mac = macos_table();
    for (pid, agent) in [(50, "claude"), (51, "node")] {
        let v = verdict(&mac, pid);
        assert_eq!(v.reason, Some("agent_shell"), "pid {pid}");
        assert_eq!(v.session.as_ref().map(|s| s.0.as_str()), Some(agent));
    }
    // The shell's own child is not a shell of an agent.
    assert_eq!(verdict(&mac, 52).reason, None);
}

#[test]
fn owned_descendant_is_eligible() {
    let mac = macos_table();
    let v = verdict(&mac, 52);
    assert_eq!(v.session, Some(("claude".to_string(), 20)));
    assert_eq!(
        v.chain,
        vec![(50, "zsh".to_string()), (20, "claude".to_string())]
    );
    let r = verdict(&mac, 81);
    // No session: the repository match alone makes it eligible.
    assert_eq!((r.reason, r.session), (None, None));
}

// --- sanity -------------------------------------------------------------------------

#[test]
fn impossible_footprint_is_traced_only() {
    let mut wd = Watchdog::new(enforcing());
    let rec = Recorder::default();
    // An example impossible shape (546 GB on a 128 GiB host), five times, at critical pressure.
    for i in 0..5 {
        let out = wd.tick(&with_52(i * 60, 546_000_000_000, 4.0));
        assert!(
            out.alerts.iter().all(|a| a.pid.is_none()),
            "{:?}",
            out.alerts
        );
        assert!(out.decisions.is_empty());
        let mut fresh = || with_52(i * 60, 546_000_000_000, 4.0);
        let (actions, _) = enforce_with(&wd, &out, &rec, &mut fresh);
        assert!(actions.is_empty());
        if i == 0 {
            assert_eq!(reasons(&out), vec!["over_ram_plus_swap"]);
        }
    }
    assert!(rec.sent().is_empty());
}

#[test]
fn impossible_jump_is_traced_only() {
    // Cooldown 0: every rejection is traced, so a repeated one is visible here.
    let mut wd = Watchdog::new(Config {
        max_growth_rate: Some(gib(1)),
        cooldown: 0,
        ..cfg()
    });
    wd.tick(&with_52(0, gib(2), 1.0));
    let out = wd.tick(&with_52(10, gib(100), 1.0));
    assert_eq!(reasons(&out), vec!["impossible_jump"]);
    assert!(out.alerts.is_empty() && out.decisions.is_empty());
    // The rejected value never becomes a new baseline: against the kept 2 GiB sample the
    // next 100 GiB reading is still impossible (on 1b20fd8 it graded soft).
    let out = wd.tick(&with_52(20, gib(100), 1.0));
    assert_eq!(reasons(&out), vec!["impossible_jump"]);
    assert!(out.alerts.is_empty() && out.decisions.is_empty());
}

#[test]
fn rejected_reading_breaks_a_hard_run() {
    let mut wd = Watchdog::new(enforcing());
    wd.tick(&with_52(0, gib(30), 4.0));
    wd.tick(&with_52(60, gib(30), 4.0));
    let mut bad = with_52(90, gib(30), 4.0);
    bad.procs[8].start = None;
    assert_eq!(reasons(&wd.tick(&bad)), vec!["start_missing"]);
    // Two more samples are not enough after the break; the third over 2 min is.
    for at in [120, 180] {
        let out = wd.tick(&with_52(at, gib(30), 4.0));
        assert!(
            out.decisions.iter().all(|d| d.grade == Grade::Soft),
            "at {at}"
        );
    }
    let out = wd.tick(&with_52(240, gib(30), 4.0));
    assert_eq!(out.decisions[0].grade, Grade::Hard);
}

#[test]
fn missing_fields_are_traced_only() {
    let mut wd = Watchdog::new(cfg());
    let mut procs = base_tree();
    procs[8].footprint = None;
    procs[7].start = None;
    procs[7].footprint = Some(gib(30));
    // Another user's process the OS refused to read is no reading at all.
    procs[6].footprint = None;
    procs[6].readable = false;
    let out = wd.tick(&snap(Os::Macos, 0, procs, 1.0));
    let mut got = reasons(&out);
    got.sort();
    assert_eq!(got, vec!["footprint_missing", "start_missing"]);
    assert!(out.alerts.is_empty() && out.decisions.is_empty());
    let mut host = with_52(60, gib(30), 4.0);
    host.host.ram = None;
    let out = wd.tick(&host);
    assert_eq!(reasons(&out), vec!["host_ram_missing"]);
    assert!(out.alerts.is_empty() && out.decisions.is_empty());
}

#[test]
fn reused_pid_starts_a_new_series() {
    let mut wd = Watchdog::new(enforcing());
    let rec = Recorder::default();
    let reused = |at: u64| {
        let mut s = with_52(at, gib(30), 4.0);
        for p in &mut s.procs {
            if p.pid == 52 {
                p.start = Some(77_777);
            }
        }
        s
    };
    wd.tick(&with_52(0, gib(30), 4.0));
    wd.tick(&with_52(60, gib(30), 4.0));
    let out = wd.tick(&reused(120));
    assert_eq!(reasons(&out), vec!["pid_reused"]);
    assert!(out.decisions.is_empty());
    for at in [180, 240] {
        let out = wd.tick(&reused(at));
        assert!(out.decisions.iter().all(|d| d.grade == Grade::Soft));
        let mut fresh = || reused(at);
        assert!(enforce_with(&wd, &out, &rec, &mut fresh).0.is_empty());
    }
    // Hard only after three samples over 2 min of the new process.
    let out = wd.tick(&reused(300));
    assert_eq!(out.decisions[0].grade, Grade::Hard);
    assert_eq!(out.decisions[0].start, 77_777);
    assert!(rec.sent().is_empty());
}

// --- grading and alerts -------------------------------------------------------------

#[test]
fn alert_line_states_pressure_normal() {
    let mut wd = Watchdog::new(cfg());
    let out = wd.tick(&with_52(0, gib(9), 1.0));
    assert_eq!(out.alerts.len(), 1);
    let a = &out.alerts[0];
    assert_eq!((a.grade, a.pressure.normal()), (Grade::Soft, Some(true)));
    assert!(a.line().contains("host pressure normal"), "{}", a.line());
    assert_eq!(out.traces[0]["pressure_normal"], true);
    assert_eq!(out.traces[0]["eligible"], true);
    assert_eq!(out.traces[0]["would_act"], false);
    // Not normal, and unknown (a Linux host with no measured thresholds).
    let mut warn = Watchdog::new(cfg());
    let out = warn.tick(&with_52(0, gib(9), 2.0));
    assert!(
        out.alerts
            .iter()
            .all(|a| a.line().contains("host pressure NOT normal (warn)"))
    );
    let mut linux = Watchdog::new(cfg());
    let mut s = with_52(0, gib(9), 25.0);
    s.os = Os::Linux;
    let out = linux.tick(&s);
    assert_eq!(out.alerts.len(), 1);
    assert!(out.alerts[0].line().contains("host pressure unknown"));
    assert_eq!(out.traces[0]["pressure_normal"], Value::Null);
}

#[test]
fn hard_hit_at_normal_pressure_is_alert_only() {
    let mut wd = Watchdog::new(enforcing());
    let rec = Recorder::default();
    wd.tick(&with_52(0, gib(30), 1.0));
    wd.tick(&with_52(60, gib(30), 1.0));
    let out = wd.tick(&with_52(120, gib(30), 1.0));
    let hard: Vec<&Alert> = out
        .alerts
        .iter()
        .filter(|a| a.grade == Grade::Hard)
        .collect();
    assert_eq!(hard.len(), 1);
    assert!(!hard[0].would_act);
    assert!(hard[0].line().contains("host pressure normal"));
    let mut fresh = || with_52(180, gib(30), 1.0);
    assert!(enforce_with(&wd, &out, &rec, &mut fresh).0.is_empty());
    assert!(rec.sent().is_empty());
}

#[test]
fn protected_hard_hit_is_alert_only() {
    let mut wd = Watchdog::new(enforcing());
    let mac = macos_table();
    let at = |t: u64| {
        let mut s = mac.clone();
        s.at = t;
        s.host.pressure_raw = Some(4.0);
        for p in &mut s.procs {
            if [11, 62, 80].contains(&p.pid) {
                p.footprint = Some(gib(30));
            }
        }
        s
    };
    wd.tick(&at(0));
    wd.tick(&at(60));
    let out = wd.tick(&at(120));
    let mut got: Vec<(i32, Option<&str>, bool)> = out
        .decisions
        .iter()
        .map(|d| (d.pid, d.protected, d.would_act))
        .collect();
    got.sort();
    let want = vec![
        (11, Some("system_path"), false),
        (62, Some("watcher_tree"), false),
        (80, Some("owner_unknown"), false),
    ];
    assert_eq!(got, want);
    let line = out
        .alerts
        .iter()
        .find(|a| a.pid == Some(11))
        .unwrap()
        .line();
    assert!(
        line.contains("alert only (protected: system_path)"),
        "{line}"
    );
}

#[test]
fn named_soft_process_is_never_hard() {
    let mut wd = Watchdog::new(enforcing());
    let search = |at: u64, bytes: u64| {
        let mut procs = base_tree();
        procs.push(fp(mk(40, 1, "/Users/u/.cargo/bin/trusty-search"), bytes));
        snap(Os::Macos, at, procs, 4.0)
    };
    assert!(
        wd.tick(&search(0, gib(18)))
            .alerts
            .iter()
            .all(|a| a.pid.is_none())
    );
    for at in [60, 120, 180, 240] {
        let out = wd.tick(&search(at, gib(30)));
        assert!(
            out.decisions
                .iter()
                .all(|d| d.grade == Grade::Soft && !d.would_act)
        );
    }
}

#[test]
fn cooldown_limits_repeat_alerts() {
    let mut wd = Watchdog::new(cfg());
    let n = |out: Outcome| out.alerts.len();
    assert_eq!(n(wd.tick(&with_52(0, gib(9), 1.0))), 1);
    assert_eq!(n(wd.tick(&with_52(60, gib(9), 1.0))), 0);
    assert_eq!(n(wd.tick(&with_52(1_900, gib(9), 1.0))), 1);
}

#[test]
fn host_pressure_alerts_soft_and_hard() {
    let mut wd = Watchdog::new(cfg());
    let out = wd.tick(&with_52(0, gib(1), 2.0));
    let host: Vec<&Alert> = out.alerts.iter().filter(|a| a.pid.is_none()).collect();
    assert_eq!(host.len(), 1);
    assert_eq!(host[0].grade, Grade::Soft);
    // Warn held for 5 min is hard.
    let out = wd.tick(&with_52(300, gib(1), 2.0));
    assert_eq!(out.alerts.len(), 1);
    assert_eq!(out.alerts[0].grade, Grade::Hard);
    assert!(
        out.alerts[0]
            .line()
            .contains("host pressure NOT normal (warn)")
    );
}

#[test]
fn cooled_entries_are_pruned() {
    let mut wd = Watchdog::new(cfg());
    wd.tick(&with_52(0, gib(9), 2.0));
    assert!(!wd.cooled.is_empty());
    wd.tick(&with_52(5_000, gib(1), 1.0));
    assert!(wd.cooled.is_empty(), "{:?}", wd.cooled);
}

#[test]
fn sustained_warn_would_act_and_act_agree() {
    let mut wd = Watchdog::new(enforcing());
    let mut last = None;
    for at in [0, 60, 120, 180, 240, 300] {
        let out = wd.tick(&with_52(at, gib(30), 2.0));
        let acts = out.decisions.iter().any(|d| d.would_act);
        // Hard footprint from 120 s; warn counts as hard only once held 300 s.
        assert_eq!(acts, at == 300, "at {at}");
        last = Some(out);
    }
    let out = last.unwrap();
    let rec = Recorder::default();
    let mut fresh = || with_52(330, gib(30), 2.0);
    let (actions, _) = enforce_with(&wd, &out, &rec, &mut fresh);
    assert_eq!(actions[0].rechecks[0], ("before_term", Recheck::Still));
    assert_eq!(rec.sent(), vec![(52, Sig::Term), (52, Sig::Kill)]);
}

// --- termination through the trait --------------------------------------------------

#[test]
fn term_obeyed_sends_no_kill() {
    let mut wd = Watchdog::new(enforcing());
    let out = hard_outcome(&mut wd);
    assert!(out.decisions.iter().any(|d| d.pid == 52 && d.would_act));
    let rec = Recorder::default();
    let seen = rec.clone();
    let mut fresh = || {
        let s = with_52(180, gib(30), 4.0);
        let termed = seen.sent().contains(&(52, Sig::Term));
        let procs = s
            .procs
            .into_iter()
            .filter(|p| !(termed && p.pid == 52))
            .collect();
        Snapshot { procs, ..s }
    };
    let (actions, clock) = enforce_with(&wd, &out, &rec, &mut fresh);
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].outcome, "exited_after_term");
    assert!(!actions[0].kill_sent);
    assert_eq!(rec.sent(), vec![(52, Sig::Term)]);
    assert_eq!(clock.0, Duration::from_secs(1));
}

#[test]
fn term_ignored_kills_after_grace_and_recheck() {
    let mut wd = Watchdog::new(enforcing());
    let out = hard_outcome(&mut wd);
    let rec = Recorder::default();
    let mut fresh = || with_52(180, gib(30), 4.0);
    let (actions, clock) = enforce_with(&wd, &out, &rec, &mut fresh);
    assert_eq!(rec.sent(), vec![(52, Sig::Term), (52, Sig::Kill)]);
    let a = &actions[0];
    assert_eq!((a.outcome, a.waited_secs), ("killed", 30));
    assert_eq!(clock.0, signal::GRACE);
    assert_eq!(a.rechecks.last(), Some(&("before_kill", Recheck::Still)));
    assert_eq!(a.to_json()["kill_sent"], true);
}

#[test]
fn reused_pid_during_grace_is_never_killed() {
    let mut wd = Watchdog::new(enforcing());
    let out = hard_outcome(&mut wd);
    let rec = Recorder::default();
    let seen = rec.clone();
    let mut fresh = || {
        let mut s = with_52(180, gib(30), 4.0);
        if seen.sent().contains(&(52, Sig::Term)) {
            for p in &mut s.procs {
                if p.pid == 52 {
                    p.start = Some(99_999);
                }
            }
        }
        s
    };
    let (actions, _) = enforce_with(&wd, &out, &rec, &mut fresh);
    assert_eq!(actions[0].outcome, "pid_reused");
    assert_eq!(rec.sent(), vec![(52, Sig::Term)]);
    // A process cleared at the last recheck (pressure fell) is not killed either.
    let rec = Recorder::default();
    let mut sig = rec.clone();
    let mut n = 0;
    let mut recheck = || {
        n += 1;
        if n > 31 {
            Recheck::Cleared("pressure_not_hard")
        } else {
            Recheck::Still
        }
    };
    let a = signal::terminate(52, 1_052, &mut sig, &mut FakeClock::default(), &mut recheck);
    assert_eq!(a.outcome, "aborted_before_kill");
    assert_eq!(rec.sent(), vec![(52, Sig::Term)]);
}

#[test]
fn observe_mode_never_reaches_the_signaller() {
    let mut wd = Watchdog::new(cfg());
    let out = hard_outcome(&mut wd);
    assert!(out.decisions.iter().any(|d| d.would_act));
    let rec = Recorder::default();
    let mut fresh = || with_52(180, gib(30), 4.0);
    assert!(enforce_with(&wd, &out, &rec, &mut fresh).0.is_empty());
    assert!(rec.sent().is_empty());
    assert!(out.traces.iter().all(|t| t["mode"] != "enforce"));
}

// --- files and notify ---------------------------------------------------------------

#[derive(Default)]
struct FakeNotify(Vec<(String, String)>);

impl Notifier for FakeNotify {
    fn notify(&mut self, kind: &str, line: &str) -> Notified {
        self.0.push((kind.to_string(), line.to_string()));
        Notified::Queued(Some("r1".to_string()))
    }
}

fn lines(path: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn persist_routes_soft_fyi_and_hard_blocker() {
    let t = TempDir::new("wd-persist");
    let files = Files::new(t.path().join("watchdog"));
    let mut wd = Watchdog::new(cfg());
    let mut n = FakeNotify::default();
    let first = wd.tick(&with_52(0, gib(30), 1.0));
    persist(&first, &files, &mut n);
    wd.tick(&with_52(60, gib(30), 1.0));
    let third = wd.tick(&with_52(120, gib(30), 1.0));
    persist(&third, &files, &mut n);
    let kinds: Vec<&str> = n.0.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(kinds, vec!["fyi", "blocker"]);
    let alerts = lines(&files.dir.join(ALERTS_FILE));
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[1]["kind"], "blocker");
    assert_eq!(alerts[1]["notified"]["receipt"], "r1");
    assert_eq!(alerts[1]["pressure_normal"], true);
    let traces = files.dir.join(TRACES_FILE);
    assert_eq!(lines(&traces).len(), 2);
    let mode = std::fs::metadata(&traces).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let incidents = std::fs::read_dir(files.dir.join("incidents"))
        .unwrap()
        .count();
    assert_eq!(incidents, 2);
    // No route configured: the record stays in the file.
    let mut none = Watchdog::new(cfg());
    let out = none.tick(&with_52(0, gib(9), 1.0));
    let rec = persist(&out, &files, &mut NoNotify);
    assert_eq!(rec[0]["notified"]["status"], "not_configured");
}

#[test]
fn incident_parses_as_incident_v1() {
    let mut wd = Watchdog::new(cfg());
    let mut s = with_52(0, gib(9), 1.0);
    let secret = ["gh", "p_", "a1b2c3d4e5f6a7b8c9d0e1f2"].concat();
    s.procs[8].argv = Some(vec!["python3".into(), format!("--token={secret}")]);
    let out = wd.tick(&s);
    let a = &out.alerts[0];
    let text = a.incident().to_string();
    assert!(!text.contains(&secret));
    let inc = crate::explain::parse_incident(&text).unwrap();
    assert_eq!(inc.kind, "watchdog.soft");
    assert_eq!(inc.id, a.id());
}

/// #89: an incident written before argv, cwd and repo were dropped still reads.
#[test]
fn incident_with_old_trace_fields_still_parses() {
    let trace = serde_json::json!({
        "v": 1, "kind": "soft", "scope": "process", "pid": 52, "name": "python3",
        "argv": "python3 job.py", "cwd": "/work/repo/sub", "repo": "/work/repo",
    });
    let old = serde_json::json!({
        "v": 1, "id": "wd-soft-52-1052-0", "kind": "watchdog.soft",
        "observed_at": "2026-12-01T00:00:00Z",
        "evidence": [{
            "id": "trace", "source": "agentdog watchdog", "excerpt": trace.to_string(),
        }],
    });
    let inc = crate::explain::parse_incident(&old.to_string()).unwrap();
    assert_eq!(inc.id, "wd-soft-52-1052-0");
    assert!(inc.evidence[0].excerpt.contains("python3"));
}

/// Every file name and content under `dir`, as one text.
fn all_text(dir: &std::path::Path) -> String {
    let mut out = String::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        out.push_str(&format!("{}\n", path.display()));
        if path.is_dir() {
            out.push_str(&all_text(&path));
        } else {
            out.push_str(&String::from_utf8_lossy(&std::fs::read(&path).unwrap()));
        }
    }
    out
}

/// #89: a real process with a marker argument, in a marker folder that is also a
/// configured repository, alerts soft and hard in both modes; no record holds a marker.
/// The enforce path runs against the recording fake, so nothing is signalled.
#[test]
fn records_hold_no_argv_or_cwd() {
    const ARG: &str = "marker-argument-89";
    const FOLDER: &str = "marker-folder-89";
    let t = TempDir::new("wd-records");
    let work = t.path().join("work").join(FOLDER);
    std::fs::create_dir_all(&work).unwrap();
    let work = work.canonicalize().unwrap();
    // It waits on stdin, so closing the pipe (a panic does too) ends it without a signal.
    let mut child = Command::new("/bin/sh")
        .args(["-c", "echo ready; read x", "sh", ARG])
        .current_dir(&work)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready, "ready\n");
    let pid = child.id() as i32;

    // The real reading of the child and this process; the rest of the host is dropped.
    let mut s = SystemProcs.snapshot(0).unwrap();
    let own = s.own_pid;
    s.procs.retain(|p| p.pid == pid || p.pid == own);
    s.host = Host {
        ram: Some(gib(128)),
        swap: Some(0),
        pressure_raw: Some(match s.os {
            Os::Macos => 4.0,
            Os::Linux => 100.0,
        }),
    };
    s.own_uid = 1001;
    for p in &mut s.procs {
        p.uid = 1001;
        if p.pid == own {
            // An ancestor only: not graded.
            p.argv = None;
            p.footprint = None;
            p.readable = false;
        } else {
            // The markers are in memory, so their absence from the records means something.
            assert!(p.argv.as_ref().unwrap().iter().any(|a| a == ARG));
            assert_eq!(p.cwd.as_deref(), work.to_str());
            // No system rule holds it, so the enforce path is reached on any host.
            p.exe = Some("/opt/fixture/worker".to_string());
            p.cgroup = Some(USER_CG.to_string());
        }
    }
    assert_eq!(s.procs.len(), 2);

    for (mode, grade, hard) in [
        (Mode::Observe, "soft", u64::MAX),
        (Mode::Observe, "hard", 1),
        (Mode::Enforce, "soft", u64::MAX),
        (Mode::Enforce, "hard", 1),
    ] {
        let case = format!("{} {grade}", mode.as_str());
        let state = t.path().join(format!("state-{}-{grade}", mode.as_str()));
        let files = Files::new(state.join(super::service::DIR));
        let mut wd = Watchdog::new(Config {
            mode,
            limits: Some(Limits {
                soft: 1,
                hard,
                growth_soft: u64::MAX,
                named_soft: Vec::new(),
            }),
            hard_samples: 1,
            hard_window: 0,
            linux_warn: Some(50.0),
            linux_critical: Some(90.0),
            repo_roots: vec![work.clone()],
            ..Config::default()
        });
        let out = wd.tick(&s);
        let mut n = FakeNotify::default();
        persist(&out, &files, &mut n);
        let rec = Recorder::default();
        let (actions, _) = enforce_with(&wd, &out, &rec, &mut || s.clone());
        let acts = mode == Mode::Enforce && grade == "hard";
        assert_eq!(actions.len(), usize::from(acts), "{case}");

        // Everything stored, sent or returned as an action log entry.
        let mut text = all_text(&state);
        for (_, line) in &n.0 {
            text.push_str(line);
        }
        for a in &actions {
            text.push_str(&a.to_json().to_string());
        }
        let leaked: Vec<&str> = [ARG, FOLDER]
            .into_iter()
            .filter(|m| text.contains(m))
            .collect();
        assert!(leaked.is_empty(), "{case}: {leaked:?} in {text}");

        // What incident review and the alert still have.
        let traces = lines(&files.dir.join(TRACES_FILE));
        let tr = traces.iter().find(|t| t["pid"] == pid).unwrap();
        assert_eq!(tr["kind"], grade);
        assert_eq!(tr["name"], "worker");
        assert_eq!(tr["chain"][0]["pid"], own);
        assert!(tr["chain"][0]["name"].is_string());
        for key in ["start", "footprint", "growth", "limit"] {
            assert!(tr[key].is_u64(), "{case}: {key}");
        }
        assert_eq!(tr["pressure"], "critical");
        assert_eq!(tr.get("protected"), Some(&Value::Null));
        let alerts = lines(&files.dir.join(ALERTS_FILE));
        let al = alerts.iter().find(|a| a["pid"] == pid).unwrap();
        assert_eq!(al["name"], "worker");
        assert!(files.dir.join(al["incident"].as_str().unwrap()).exists());
        let who = format!("pid {pid} (worker)");
        assert!(n.0.iter().any(|(_, l)| l.contains(&who)), "{case}");
    }
    drop(child.stdin.take());
    child.wait().unwrap();
}

#[test]
fn trace_file_rotates_at_its_limit() {
    let t = TempDir::new("wd-rotate");
    let files = Files {
        dir: t.path().join("watchdog"),
        max_bytes: 200,
    };
    let v = serde_json::json!({"pad": "x".repeat(40)});
    for _ in 0..12 {
        files.append(TRACES_FILE, &v).unwrap();
    }
    let cur = std::fs::metadata(files.dir.join(TRACES_FILE))
        .unwrap()
        .len();
    assert!(cur <= 200, "{cur}");
    assert!(files.dir.join(format!("{TRACES_FILE}.1")).exists());
}

#[test]
fn service_is_off_without_limits_or_in_mode_off() {
    let t = TempDir::new("wd-service");
    let pass = Duration::from_secs(2);
    assert!(Service::start(Config::default(), t.path(), pass).is_none());
    let off = Config {
        mode: Mode::Off,
        ..cfg()
    };
    // #92: with no watchdog, an old status file stays as it is and goes stale.
    let status = t.path().join(crate::state::WATCHDOG_STATUS_FILE);
    std::fs::write(&status, "old").unwrap();
    assert!(Service::start(off, t.path(), pass).is_none());
    assert_eq!(std::fs::read(&status).unwrap(), b"old");
    assert!(!t.path().join(super::service::DIR).exists());
}

/// What the fixtures were sent, each with the time slept until then.
#[derive(Default)]
struct StopLog {
    slept: Cell<Duration>,
    sent: RefCell<Vec<(i32, Sig, Duration)>>,
}

/// A fixture that records its signals; it never was a process.
struct FakeFixture {
    pid: i32,
    running: bool,
    /// The signals that end it.
    ends_on: &'static [Sig],
    log: Rc<StopLog>,
}

impl FakeFixture {
    fn new(pid: i32, ends_on: &'static [Sig], log: &Rc<StopLog>) -> Self {
        Self {
            pid,
            running: true,
            ends_on,
            log: log.clone(),
        }
    }
}

impl super::fixtures::Fixture for FakeFixture {
    fn pid(&self) -> i32 {
        self.pid
    }

    fn running(&mut self) -> bool {
        self.running
    }

    fn send(&mut self, sig: Sig) {
        let at = self.log.slept.get();
        self.log.sent.borrow_mut().push((self.pid, sig, at));
        self.running &= !self.ends_on.contains(&sig);
    }
}

/// Runs `stop` with a sleep that only counts; returns the pids still running.
fn stop_fixtures(children: &mut [FakeFixture], log: &StopLog) -> Vec<i32> {
    super::fixtures::stop(children, &mut |d| log.slept.set(log.slept.get() + d))
}

#[test]
fn fixture_that_ends_on_term_gets_no_kill() {
    let log = Rc::new(StopLog::default());
    let mut fx = [FakeFixture::new(7001, &[Sig::Term, Sig::Kill], &log)];
    assert!(stop_fixtures(&mut fx, &log).is_empty());
    assert_eq!(*log.sent.borrow(), [(7001, Sig::Term, Duration::ZERO)]);
    assert_eq!(log.slept.get(), Duration::ZERO);
}

#[test]
fn fixtures_that_ignore_term_are_killed_after_one_shared_limit() {
    let log = Rc::new(StopLog::default());
    let mut fx = [
        FakeFixture::new(7001, &[Sig::Kill], &log),
        FakeFixture::new(7002, &[Sig::Term, Sig::Kill], &log),
        FakeFixture::new(7003, &[Sig::Kill], &log),
    ];
    assert!(stop_fixtures(&mut fx, &log).is_empty());
    let limit = Duration::from_secs(2);
    assert_eq!(
        *log.sent.borrow(),
        [
            (7001, Sig::Term, Duration::ZERO),
            (7002, Sig::Term, Duration::ZERO),
            (7003, Sig::Term, Duration::ZERO),
            (7001, Sig::Kill, limit),
            (7003, Sig::Kill, limit),
        ]
    );
    assert_eq!(log.slept.get(), limit);
}

#[test]
fn ended_fixture_gets_no_signal() {
    let log = Rc::new(StopLog::default());
    let mut fx = [FakeFixture::new(7001, &[], &log)];
    fx[0].running = false;
    assert!(stop_fixtures(&mut fx, &log).is_empty());
    assert!(log.sent.borrow().is_empty());
    assert_eq!(log.slept.get(), Duration::ZERO);
}

/// A failed signal and a process that does not end look the same to `stop`.
#[test]
fn fixture_that_cannot_be_stopped_ends_the_wait() {
    let log = Rc::new(StopLog::default());
    let mut fx = [FakeFixture::new(7001, &[], &log)];
    assert_eq!(stop_fixtures(&mut fx, &log), [7001]);
    assert_eq!(log.sent.borrow().len(), 2);
    assert_eq!(log.slept.get(), super::fixtures::STOP_LIMIT * 2);
}

#[test]
fn early_return_stops_every_fixture() {
    let log = Rc::new(StopLog::default());
    let attempt = || -> Result<Vec<(i32, u64)>, String> {
        let fx = super::fixtures::Fixtures {
            children: vec![
                FakeFixture::new(7001, &[Sig::Term], &log),
                FakeFixture::new(7002, &[Sig::Term], &log),
            ],
        };
        // Neither fixture is in the snapshot: the early `Err` drops the guard.
        super::fixtures::record_starts(&fx, &with_52(0, gib(1), 1.0))
    };
    let err = attempt().unwrap_err();
    assert!(err.contains("7001"), "{err}");
    assert_eq!(
        *log.sent.borrow(),
        [
            (7001, Sig::Term, Duration::ZERO),
            (7002, Sig::Term, Duration::ZERO),
        ]
    );
}

// --- parsers ------------------------------------------------------------------------

#[test]
fn parse_procargs_reads_argv() {
    let mut buf = 3i32.to_ne_bytes().to_vec();
    buf.extend_from_slice(b"/usr/bin/x\0\0\0\0a\0b c\0d\0HOME=/h\0");
    assert_eq!(
        parse_procargs(&buf),
        Some(vec!["a".to_string(), "b c".to_string(), "d".to_string()])
    );
    assert_eq!(parse_procargs(&buf[..16]), None);
    assert_eq!(parse_procargs(b"\x01"), None);
}

#[test]
fn parse_linux_stat_reads_ppid_and_start() {
    let rest: Vec<String> = (4..=52).map(|n| n.to_string()).collect();
    let text = format!("123 (a) (b) S {}", rest.join(" "));
    assert_eq!(parse_linux_stat(&text), Some(("a) (b".to_string(), 4, 22)));
    assert_eq!(parse_linux_stat("123 (a) S 1"), None);
}

#[test]
fn parse_linux_status_and_rollup() {
    let status = "Name:\tx\nUid:\t1001\t1001\t1001\t1001\nVmRSS:\t  2048 kB\nVmSwap:\t1024 kB\n";
    assert_eq!(
        parse_linux_status(status),
        (Some(1001), Some(3 * 1024 * 1024))
    );
    assert_eq!(parse_linux_status("Uid:\t0\t0\t0\t0\n"), (Some(0), None));
    let rollup = "Rss: 9 kB\nPss: 4 kB\nSwap: 8 kB\nSwapPss: 2 kB\n";
    assert_eq!(parse_linux_rollup(rollup), Some(6 * 1024));
    assert_eq!(parse_linux_rollup("Pss: -4 kB\nSwap: 0 kB\n"), None);
}
