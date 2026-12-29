//! #91: the first `would_act` record, the `over_hard` mark and the kernel peak.

use super::*;

/// The process alerts of one tick: (would_act, only the mark made it).
fn hits(out: &Outcome) -> Vec<(bool, bool)> {
    let own = out.alerts.iter().filter(|a| a.pid.is_some());
    own.map(|a| (a.would_act, a.mark_only)).collect()
}

/// Limits for looks every 40 s: hard is 3 looks over 120 s.
fn slow() -> Config {
    Config {
        hard_samples: 3,
        hard_window: 120,
        ..cfg()
    }
}

/// The settings of the hosts: looks every 5 s, hard is 2 looks over 5 s.
fn fast() -> Config {
    Config {
        sample: 5,
        hard_samples: 2,
        hard_window: 5,
        ..cfg()
    }
}

/// Pid 52 with footprint `bytes` and kernel peak `peak`.
fn peaked(at: u64, bytes: u64, peak: u64, pressure: f64) -> Snapshot {
    let mut s = with_52(at, bytes, pressure);
    for p in s.procs.iter_mut().filter(|p| p.pid == 52) {
        p.peak = Some(peak);
    }
    s
}

/// Hard at normal pressure, then critical inside the cooldown: one more record.
#[test]
fn pressure_turning_hard_inside_the_cooldown_is_recorded_once() {
    let mut wd = Watchdog::new(slow());
    for at in [0, 40, 80] {
        wd.tick(&with_52(at, gib(25), 1.0));
    }
    assert_eq!(
        hits(&wd.tick(&with_52(120, gib(25), 1.0))),
        [(false, false)]
    );
    let out = wd.tick(&with_52(160, gib(25), 4.0));
    assert_eq!(hits(&out), [(true, false)]);
    let a = out.alerts.iter().find(|a| a.pid == Some(52)).unwrap();
    assert_eq!(a.grade.notify_kind(), "blocker");
    assert!(a.line().contains("enforce would act"), "{}", a.line());
    // Pressure falls and rises again: nothing more.
    for (at, p) in [(200, 1.0), (240, 4.0), (280, 4.0)] {
        assert!(
            hits(&wd.tick(&with_52(at, gib(25), p))).is_empty(),
            "at {at}"
        );
    }
    // The extra record started the cooldown again.
    assert!(hits(&wd.tick(&with_52(160 + 1_790, gib(25), 4.0))).is_empty());
    let out = wd.tick(&with_52(160 + 1_800, gib(25), 4.0));
    assert_eq!(hits(&out), [(true, false)]);
}

#[test]
fn an_ordinary_would_act_record_sets_the_mark() {
    let mut wd = Watchdog::new(slow());
    for at in [0, 40, 80] {
        wd.tick(&with_52(at, gib(25), 4.0));
    }
    assert_eq!(hits(&wd.tick(&with_52(120, gib(25), 4.0))), [(true, false)]);
    assert!(hits(&wd.tick(&with_52(160, gib(25), 4.0))).is_empty());
}

/// The trigger is `would_act`, not the pressure: a process whose owner becomes known.
#[test]
fn a_process_that_becomes_eligible_is_recorded() {
    let mut wd = Watchdog::new(slow());
    let at = |t: u64| {
        let mut other = fp(mk(81, 1, "/opt/homebrew/bin/python3"), gib(25));
        other.cwd = Some("/work/later/sub".to_string());
        let mut procs = base_tree();
        procs.push(other);
        snap(Os::Macos, t, procs, 4.0)
    };
    for t in [0, 40, 80] {
        wd.tick(&at(t));
    }
    assert_eq!(hits(&wd.tick(&at(120))), [(false, false)]);
    wd.set_repos(vec!["/work/later".into()]);
    assert_eq!(hits(&wd.tick(&at(160))), [(true, false)]);
}

#[test]
fn a_reused_pid_has_its_own_marks() {
    let mut wd = Watchdog::new(fast());
    let new = |t: u64| {
        let mut s = with_52(t, gib(25), 4.0);
        for p in s.procs.iter_mut().filter(|p| p.pid == 52) {
            p.start = Some(77_777);
        }
        s
    };
    wd.tick(&with_52(0, gib(25), 4.0));
    assert_eq!(hits(&wd.tick(&with_52(5, gib(25), 4.0))), [(true, false)]);
    wd.tick(&new(10));
    // Its first look over hard, then its own hard record.
    assert_eq!(hits(&wd.tick(&new(15))), [(false, false)]);
    let out = wd.tick(&new(20));
    assert_eq!(hits(&out), [(true, false)]);
    assert_eq!(out.decisions[0].start, 77_777);
}

/// A protected process, and an eligible one at normal or unknown pressure.
#[test]
fn would_act_needs_eligibility_and_hard_pressure() {
    let mut wd = Watchdog::new(fast());
    for (at, pressure) in [(0, 1.0), (5, 1.0), (10, 4.0), (15, 4.0)] {
        let mut s = macos_table();
        s.at = at;
        s.host.pressure_raw = Some(pressure);
        for p in s.procs.iter_mut().filter(|p| p.pid == 62) {
            p.footprint = Some(gib(30));
        }
        let out = wd.tick(&s);
        assert!(hits(&out).iter().all(|h| !h.0), "at {at}");
        // The hard record at 5 s is the last: no extra one when pressure turns.
        assert_eq!(hits(&out).is_empty(), at > 5, "at {at}");
    }
    for raw in [Some(1.0), None] {
        let mut wd = Watchdog::new(fast());
        for at in [0, 5, 10] {
            let mut s = with_52(at, gib(30), 1.0);
            s.host.pressure_raw = raw;
            let out = wd.tick(&s);
            assert!(out.decisions.iter().all(|d| !d.would_act), "{raw:?}");
            assert_eq!(out.pressure_known, raw.is_some());
        }
    }
}

/// F2: two looks 5 s apart are hard; one look is not.
#[test]
fn two_looks_five_seconds_apart_are_hard() {
    let mut wd = Watchdog::new(fast());
    let one = wd.tick(&with_52(0, gib(30), 4.0));
    assert!(one.decisions.iter().all(|d| !d.would_act));
    let two = wd.tick(&with_52(5, gib(30), 4.0));
    assert!(two.decisions.iter().any(|d| d.pid == 52 && d.would_act));
}

/// First seen under hard, then over it while the soft record cools.
#[test]
fn over_hard_inside_the_soft_cooldown_is_recorded_once() {
    let mut wd = Watchdog::new(fast());
    let first = wd.tick(&with_52(0, gib(9), 1.0));
    assert_eq!(hits(&first), [(false, false)]);
    assert!(first.traces[0].get("over_hard").is_none());
    assert!(!first.alerts[0].line().contains("over_hard"));
    let out = wd.tick(&with_52(5, gib(46), 4.0));
    assert_eq!(hits(&out), [(false, true)]);
    let a = out.alerts.iter().find(|a| a.pid == Some(52)).unwrap();
    assert_eq!(a.grade.notify_kind(), "fyi");
    assert!(a.id().starts_with("wd-over-52-"), "{}", a.id());
    assert!(a.line().contains("over_hard mark: pid 52"), "{}", a.line());
    // The words that wd-notify4.sh matches.
    let mark = "; over_hard: at or over the 24.0 GiB hard limit in 1 look; ";
    assert!(a.line().contains(mark), "{}", a.line());
    let t = &a.trace;
    assert_eq!(t["over_hard"], true);
    assert_eq!(
        (&t["over_samples"], &t["seen"]),
        (&1.into(), &"look".into())
    );
    assert_eq!(t["limit"], gib(24));
    // It falls, then passes hard once more: no second one.
    assert!(hits(&wd.tick(&with_52(10, gib(9), 1.0))).is_empty());
    assert!(hits(&wd.tick(&with_52(15, gib(46), 1.0))).is_empty());
}

#[test]
fn a_first_look_over_hard_marks_the_soft_record() {
    let mut wd = Watchdog::new(fast());
    let out = wd.tick(&with_52(0, gib(30), 1.0));
    assert_eq!(hits(&out), [(false, false)]);
    let a = &out.alerts[0];
    assert_eq!(
        (a.grade, &a.trace["over_hard"]),
        (Grade::Soft, &true.into())
    );
    assert_eq!(a.grade.notify_kind(), "fyi");
    assert!(a.line().contains("soft hit") && a.line().contains("over_hard:"));
}

/// F3: a program with its own soft limit is marked too, and never graded hard.
#[test]
fn a_named_soft_process_is_marked_over_hard() {
    let mut c = fast();
    // Its soft limit is above hard, as with a small host's hard limit.
    c.limits.as_mut().unwrap().named_soft = vec![("trusty-search".to_string(), gib(40))];
    let mut wd = Watchdog::new(c);
    let at = |t: u64| {
        let mut procs = base_tree();
        procs.push(fp(mk(40, 1, "/Users/u/.cargo/bin/trusty-search"), gib(30)));
        snap(Os::Macos, t, procs, 1.0)
    };
    // Growth from the first look is 0, so no grade is due at all.
    let out = wd.tick(&at(0));
    assert_eq!(hits(&out), [(false, true)]);
    assert!(out.decisions.is_empty());
    assert_eq!(out.traces[0]["named_soft"], true);
    for t in [5, 10] {
        assert!(hits(&wd.tick(&at(t))).is_empty(), "at {t}");
    }
}

#[test]
fn a_peak_over_hard_is_recorded_without_a_grade() {
    let mut wd = Watchdog::new(fast());
    // Already there at the first look: it can be older than the watchdog.
    let out = wd.tick(&peaked(0, gib(1), gib(25), 4.0));
    assert_eq!(hits(&out), [(false, true)]);
    assert!(out.decisions.is_empty());
    let t = &out.traces[0];
    assert_eq!(t["seen"], "peak_before_first_sight");
    assert_eq!(
        (&t["peak"], &t["over_samples"]),
        (&gib(25).into(), &0.into())
    );
    let line = out.alerts[0].line();
    assert!(
        line.contains("highest use 25.0 GiB at or over the 24.0 GiB"),
        "{line}"
    );
    // The same peak says nothing new, also after the cooldown.
    for at in [5, 10, 2_000] {
        let out = wd.tick(&peaked(at, gib(1), gib(25), 4.0));
        assert!(hits(&out).is_empty(), "at {at}");
    }
    // A higher one does, once the last record is a cooldown old.
    let out = wd.tick(&peaked(2_005, gib(1), gib(26), 4.0));
    assert_eq!(hits(&out), [(false, true)]);
    assert_eq!(out.traces[0]["seen"], "peak");
    assert!(hits(&wd.tick(&peaked(2_010, gib(1), gib(27), 4.0))).is_empty());
}

#[test]
fn a_peak_no_host_can_produce_is_ignored() {
    let mut wd = Watchdog::new(fast());
    assert!(hits(&wd.tick(&peaked(0, gib(1), gib(500), 4.0))).is_empty());
    // Under hard: no mark.
    assert!(hits(&wd.tick(&peaked(5, gib(1), gib(23), 4.0))).is_empty());
}
