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
    fill_ancestors(&mut cheap, gib(8), |p| {
        read.push(p.pid);
        *p = full.iter().find(|f| f.pid == p.pid).unwrap().clone();
    });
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
    fill_ancestors(&mut procs, gib(8), |p| read.push(p.pid));
    assert_eq!(read, vec![6, 7]);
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
