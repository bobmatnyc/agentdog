//! #91: the cheap look at the real process table, and its cost.

use std::time::Instant;

use super::super::procs::fill_ancestors;
use super::*;

/// A child of this test that waits on stdin; closing the pipe ends it.
fn child() -> std::process::Child {
    let mut c = Command::new("/bin/sh")
        .args(["-c", "echo ready; read x"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(c.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    c
}

#[test]
fn a_look_skips_the_details_of_small_processes() {
    let mut c = child();
    let pid = c.id() as i32;
    let find = |prefilter: u64| {
        let s = SystemProcs.snapshot(prefilter).unwrap();
        s.procs.into_iter().find(|p| p.pid == pid).unwrap()
    };
    // No process is this large, so none has details; the grade's inputs are there.
    let small = find(1 << 60);
    assert_eq!((&small.exe, &small.argv, &small.cwd), (&None, &None, &None));
    assert_eq!(small.cgroup, None);
    assert!(small.footprint.is_some() && small.start.is_some());
    assert_eq!(small.ppid, std::process::id() as i32);
    assert!(!small.comm.is_empty());
    assert_eq!(small.peak.is_some(), cfg!(target_os = "macos"));
    // The same process is read in full when it reaches the prefilter.
    let large = find(1);
    assert!(large.exe.is_some() && large.argv.is_some() && large.cwd.is_some());
    assert!(!large.parent_unread);
    drop(c.stdin.take());
    c.wait().unwrap();
}

/// A small `cargo watch` above a large child: without its arguments no rule holds the
/// child.
#[test]
fn ancestors_of_a_large_process_have_details() {
    let watch = mk(60, 50, "/Users/u/.cargo/bin/cargo");
    let watch = argv(watch, &["cargo", "watch", "-x", "test"]);
    let full: Vec<Proc> = base_tree()
        .into_iter()
        .chain([watch, fp(mk(61, 60, "/work/repo/target/debug/t"), gib(30))])
        .collect();
    let mut cheap = full.clone();
    for p in cheap.iter_mut().filter(|p| p.pid != 61) {
        (p.exe, p.argv, p.cwd, p.cgroup) = (None, None, None, None);
        p.comm = "x".to_string();
    }
    let mut read = Vec::new();
    let details = |p: &mut Proc| {
        read.push(p.pid);
        *p = full.iter().find(|f| f.pid == p.pid).unwrap().clone();
    };
    fill_ancestors(&mut cheap, gib(8), details, |_| false);
    // Each ancestor once, and nothing beside them.
    assert_eq!(read, vec![60, 50, 20, 30, 1]);
    let v = verdict(&snap(Os::Macos, 0, cheap, 4.0), 61);
    assert_eq!(v.reason, Some("watcher_tree"));
    assert_eq!(v.session, Some(("claude".to_string(), 20)));
}

#[test]
fn a_cycle_ends_the_ancestor_walk() {
    let mut procs = vec![fp(mk(5, 6, "/x"), gib(30)), mk(6, 7, "/x"), mk(7, 6, "/x")];
    let mut read = Vec::new();
    fill_ancestors(&mut procs, gib(8), |p| read.push(p.pid), |_| false);
    assert_eq!(read, vec![6, 7]);
}

/// Pid 52 at 30 GiB, in the repository and critical, after a look: `read` reads an
/// ancestor, and a parent missing from `procs` was `lost` or is another user's.
/// Returns the rule that holds 52 and whether it would be acted on.
fn held(
    mut procs: Vec<Proc>,
    read: impl FnMut(&mut Proc),
    lost: bool,
) -> (Option<&'static str>, bool) {
    for p in procs.iter_mut().filter(|p| p.pid == 52) {
        p.footprint = Some(gib(30));
        p.cwd = Some(format!("{REPO}/sub"));
    }
    fill_ancestors(&mut procs, gib(8), read, |_| lost);
    let mut wd = Watchdog::new(Config {
        hard_samples: 1,
        hard_window: 0,
        ..cfg()
    });
    let out = wd.tick(&snap(Os::Macos, 0, procs, 4.0));
    let d = out.decisions.iter().find(|d| d.pid == 52).unwrap();
    assert_eq!(d.grade, Grade::Hard);
    // The record gives the same reason.
    let a = out.alerts.iter().find(|a| a.pid == Some(52)).unwrap();
    assert_eq!((a.protected, a.would_act), (d.protected, d.would_act));
    (d.protected, d.would_act)
}

/// The base tree without `pid`.
fn without(pid: i32) -> Vec<Proc> {
    base_tree().into_iter().filter(|p| p.pid != pid).collect()
}

/// N1: a watcher or a build could be behind what was not read.
#[test]
fn an_unreadable_ancestor_holds_the_process() {
    let want = (Some("ancestor_unknown"), false);
    // The parent, the agent and the one above it; `Some` is a Linux zombie.
    for (pid, words) in [(50, None), (20, None), (30, None), (50, Some(Vec::new()))] {
        let read = |p: &mut Proc| {
            if p.pid == pid {
                p.argv = words.clone();
            }
        };
        assert_eq!(held(base_tree(), read, false), want, "pid {pid}");
    }
    // An ancestor that is large itself was read before, and that read failed.
    let mut large = base_tree();
    for p in large.iter_mut().filter(|p| p.pid == 50) {
        (p.footprint, p.argv) = (Some(gib(9)), None);
    }
    assert_eq!(held(large, |_| {}, false), want);
    // It exited before its first read, so the look has no entry for it.
    for pid in [50, 30] {
        assert_eq!(held(without(pid), |_| {}, true), want, "pid {pid}");
    }
}

#[test]
fn a_readable_chain_is_not_held() {
    let want: (Option<&str>, bool) = (None, true);
    assert_eq!(held(base_tree(), |_| {}, true), want);
    // On macOS pid 1 and other users' processes are never in the table.
    assert_eq!(held(without(1), |_| {}, true), want);
    assert_eq!(held(without(30), |_| {}, false), want);
    // A path alone says nothing the short name and the arguments do not.
    assert_eq!(held(base_tree(), |p| p.exe = None, false), want);
}

#[cfg(target_os = "macos")]
#[test]
fn only_an_exited_parent_is_lost() {
    use super::super::procs::lost;
    // SAFETY: getuid has no failure mode. Root can read pid 1.
    assert_eq!(lost(1), unsafe { libc::getuid() } == 0);
    let mut c = child();
    let pid = c.id() as i32;
    drop(c.stdin.take());
    c.wait().unwrap();
    assert!(lost(pid));
}

/// CPU time of this thread in milliseconds.
fn cpu_ms() -> f64 {
    // SAFETY: a zeroed timespec is valid, and the call only writes to it.
    let t = unsafe {
        let mut t: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut t);
        t
    };
    t.tv_sec as f64 * 1e3 + t.tv_nsec as f64 / 1e6
}

/// Prints the cost of a look; run it by name in a release build with `--ignored`.
#[test]
#[ignore = "a measurement, not a check"]
fn the_cost_of_a_look() {
    for (kind, prefilter) in [("full", 0), ("cheap", gib(4))] {
        let (cpu, wall) = (cpu_ms(), Instant::now());
        let mut n = 0;
        for _ in 0..20 {
            n = SystemProcs.snapshot(prefilter).unwrap().procs.len();
        }
        let (cpu, wall) = (cpu_ms() - cpu, wall.elapsed().as_secs_f64() * 1e3);
        println!(
            "{kind} look: {n} processes, {:.1} ms CPU, {:.1} ms wall, {:.3}% of a core at 5 s",
            cpu / 20.0,
            wall / 20.0,
            cpu / 20.0 / 50.0
        );
    }
}
