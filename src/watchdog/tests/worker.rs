//! #91: records and alerts off the sampling loop.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Instant;

use super::super::worker::Worker;
use super::*;

/// Says when a call starts, then holds it until the test lets it go.
struct Gate {
    started: Sender<()>,
    go: Receiver<()>,
}

impl Notifier for Gate {
    fn notify(&mut self, _: &str, _: &str) -> Notified {
        let _ = self.started.send(());
        // The sender is dropped when the test ends, also by a panic.
        let _ = self.go.recv();
        Notified::Queued(None)
    }
}

fn gate() -> (Gate, Receiver<()>, Sender<()>) {
    let (started, seen) = channel();
    let (open, go) = channel();
    (Gate { started, go }, seen, open)
}

/// An outcome with `n` process alerts.
fn alerts(n: usize) -> Outcome {
    let mut wd = Watchdog::new(cfg());
    let one = wd.tick(&with_52(0, gib(9), 1.0)).alerts.remove(0);
    Outcome {
        alerts: vec![one; n],
        ..Outcome::default()
    }
}

const LONG: Duration = Duration::from_secs(10);

/// The look log and the next look go on while a notify command hangs.
#[test]
fn a_slow_notify_does_not_hold_a_look() {
    struct One(u64);
    impl ProcSource for One {
        fn snapshot(&mut self, _: u64) -> Result<Snapshot, String> {
            self.0 += 5;
            Ok(with_52(1_000 + self.0, gib(9), 1.0))
        }
    }
    let t = TempDir::new("wd-slow");
    let (g, seen, open) = gate();
    let pass = Duration::from_secs(2);
    let mut svc = Service::with(cfg(), t.path(), pass, Box::new(One(0)), Box::new(g));
    let begin = Instant::now();
    svc.tick();
    seen.recv_timeout(LONG).unwrap();
    // The notify call is running now, and stays so for this look.
    svc.tick();
    assert!(begin.elapsed() < LONG, "{:?}", begin.elapsed());
    let dir = t.path().join(super::super::service::DIR);
    let log = dir.join(super::super::coverage::COVERAGE_FILE);
    assert_eq!(lines(&log).len(), 2);
    assert!(!dir.join(ALERTS_FILE).exists());
    drop(open);
    svc.stop_within(LONG);
    assert_eq!(lines(&dir.join(ALERTS_FILE)).len(), 1);
    assert!(lines(&log).iter().all(|l| l.get("lost").is_none()));
}

#[test]
fn a_full_queue_counts_its_alerts_as_lost() {
    let t = TempDir::new("wd-full");
    let files = Files::new(t.path().join("watchdog"));
    let (g, seen, open) = gate();
    let mut w = Worker::start(files.clone(), Box::new(g), 1);
    w.queue(alerts(1));
    seen.recv_timeout(LONG).unwrap();
    // One in hand, one in the queue; the third finds it full.
    w.queue(alerts(1));
    let begin = Instant::now();
    w.queue(alerts(3));
    assert!(begin.elapsed() < LONG);
    assert_eq!(w.take_lost(), 3);
    assert_eq!(w.take_lost(), 0);
    drop(open);
    assert_eq!(w.stop(LONG), 0);
    assert_eq!(lines(&files.dir.join(ALERTS_FILE)).len(), 2);
}

/// A stop writes what is queued, or counts it when the time is up.
#[test]
fn a_stop_writes_or_counts_what_is_queued() {
    let t = TempDir::new("wd-stop");
    let files = Files::new(t.path().join("a"));
    let mut w = Worker::start(files.clone(), Box::new(NoNotify), 4);
    w.queue(alerts(2));
    w.queue(alerts(1));
    assert_eq!(w.stop(LONG), 0);
    assert_eq!(lines(&files.dir.join(ALERTS_FILE)).len(), 3);

    let (g, seen, _open) = gate();
    let mut w = Worker::start(Files::new(t.path().join("b")), Box::new(g), 4);
    w.queue(alerts(1));
    seen.recv_timeout(LONG).unwrap();
    w.queue(alerts(2));
    assert_eq!(w.stop(Duration::from_millis(50)), 3);
}

/// A thread that died counts what it had in hand and everything after it.
#[test]
fn a_dead_thread_counts_alerts_as_lost() {
    struct Dies;
    impl Notifier for Dies {
        fn notify(&mut self, _: &str, _: &str) -> Notified {
            panic!("the test's own panic");
        }
    }
    let t = TempDir::new("wd-dead");
    let mut w = Worker::start(Files::new(t.path().join("w")), Box::new(Dies), 4);
    w.queue(alerts(1));
    let until = Instant::now() + LONG;
    // The queue closes when the thread is gone.
    let mut more = 0;
    while w.take_lost() == 0 {
        assert!(Instant::now() < until, "the thread is still there");
        std::thread::sleep(Duration::from_millis(5));
        w.queue(alerts(1));
        more += 1;
    }
    assert!(more > 0);
    assert!(w.stop(LONG) >= 1);
}

#[test]
fn persist_lists_only_records_on_disk() {
    let t = TempDir::new("wd-unwritten");
    let files = Files::new(t.path().join("w"));
    std::fs::create_dir_all(files.dir.join(ALERTS_FILE)).unwrap();
    let mut n = FakeNotify::default();
    assert!(persist(&alerts(1), &files, &mut n).is_empty());
    // Sent all the same: the record is lost, not the alert.
    assert_eq!(n.0.len(), 1);
}
