//! #92: the status file and its check. #91: the look log. Both through [`Service`].

use std::sync::{Arc, Mutex};

use super::super::coverage::COVERAGE_FILE;
use super::super::log::{Run, say_to};
use super::super::service::DIR;
use super::super::status::{Status, check, stale_after};
use super::*;
use crate::state::WATCHDOG_STATUS_FILE;

/// A source that returns what the test put in it.
#[derive(Clone)]
struct Fake(Arc<Mutex<Result<Snapshot, String>>>);

impl ProcSource for Fake {
    fn snapshot(&mut self, _: u64) -> Result<Snapshot, String> {
        self.0.lock().unwrap().clone()
    }
}

impl Fake {
    fn set(&self, s: Result<Snapshot, String>) {
        *self.0.lock().unwrap() = s;
    }
}

/// A service on `dir` whose first look is `s`.
fn service(dir: &std::path::Path, s: Snapshot) -> (Service, Fake) {
    let src = Fake(Arc::new(Mutex::new(Ok(s))));
    let c = Config { sample: 5, ..cfg() };
    let pass = Duration::from_secs(2);
    let svc = Service::with(c, dir, pass, Box::new(src.clone()), Box::new(NoNotify));
    (svc, src)
}

fn status_bytes(dir: &std::path::Path) -> Vec<u8> {
    std::fs::read(dir.join(WATCHDOG_STATUS_FILE)).unwrap_or_default()
}

fn looks(dir: &std::path::Path) -> Vec<Value> {
    let path = dir.join(DIR).join(COVERAGE_FILE);
    if path.exists() {
        lines(&path)
    } else {
        Vec::new()
    }
}

const LONG: Duration = Duration::from_secs(10);

#[test]
fn a_graded_look_writes_the_status_and_one_line() {
    let t = TempDir::new("wd-status");
    // Marker name, argument and folder: none may reach either file.
    let mut s = with_52(1_000, gib(30), 1.0);
    s.procs[8].exe = Some("/opt/marker-name/marker-exe".to_string());
    s.procs[8].argv = Some(vec!["marker-argv".to_string()]);
    s.procs[8].cwd = Some(format!("{REPO}/marker-cwd"));
    let (mut svc, src) = service(t.path(), s);
    svc.tick();
    src.set(Ok(with_52(1_005, gib(1), 1.0)));
    svc.tick();
    let text = String::from_utf8(status_bytes(t.path())).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        ["interval_secs", "last_sample", "samples", "v", "version"]
    );
    assert_eq!(
        (&v["last_sample"], &v["samples"]),
        (&1_005.into(), &2.into())
    );
    assert_eq!(v["interval_secs"], 5);
    assert_eq!(v["version"], crate::version_text());
    let got = looks(t.path());
    assert_eq!(
        got[0],
        serde_json::json!({"t": 1_000, "i": 5, "start": true})
    );
    assert_eq!(got[1], serde_json::json!({"t": 1_005, "i": 5}));
    svc.stop_within(LONG);
    // Private, and no temporary file is left.
    let path = t.path().join(WATCHDOG_STATUS_FILE);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(
        !t.path()
            .join(format!("{WATCHDOG_STATUS_FILE}.tmp"))
            .exists()
    );
}

/// The interval is the longer of `sample_secs` and the loop's own period.
#[test]
fn the_interval_covers_a_slow_loop() {
    let t = TempDir::new("wd-interval");
    let src = Fake(Arc::new(Mutex::new(Ok(with_52(1_000, gib(1), 1.0)))));
    let pass = Duration::from_secs(90);
    let mut svc = Service::with(cfg(), t.path(), pass, Box::new(src), Box::new(NoNotify));
    svc.tick();
    assert_eq!(looks(t.path())[0]["i"], 90);
}

/// A failed snapshot, and one with no RAM or swap total, change neither file.
#[test]
fn a_look_that_graded_nothing_leaves_both_files() {
    let t = TempDir::new("wd-ungraded");
    let (mut svc, src) = service(t.path(), with_52(1_000, gib(1), 1.0));
    svc.tick();
    let before = status_bytes(t.path());
    assert!(!before.is_empty());
    let mut no_ram = with_52(1_010, gib(1), 1.0);
    no_ram.host.ram = None;
    let mut no_swap = with_52(1_015, gib(1), 1.0);
    no_swap.host.swap = None;
    for bad in [Err("stalled".to_string()), Ok(no_ram), Ok(no_swap)] {
        src.set(bad);
        svc.tick();
        assert_eq!(status_bytes(t.path()), before);
        assert_eq!(looks(t.path()).len(), 1);
    }
    // The stalled source shows in the check: healthy at the limit, stale past it.
    assert!(check(t.path(), 1_000 + 75).is_ok());
    let why = check(t.path(), 1_000 + 76).unwrap_err();
    assert!(
        why.starts_with("stale: last sample 76 s ago, limit 75 s"),
        "{why}"
    );
    src.set(Ok(with_52(1_100, gib(1), 1.0)));
    svc.tick();
    assert!(check(t.path(), 1_100).is_ok());
}

/// A file where the record folder should be: the status is still written, the alert
/// counts as lost, and both say so once the folder can be made.
#[test]
fn blocked_records_do_not_stop_the_status() {
    let t = TempDir::new("wd-blocked");
    let dir = t.path().join(DIR);
    std::fs::write(&dir, "in the way").unwrap();
    let (mut svc, src) = service(t.path(), with_52(1_000, gib(9), 1.0));
    svc.tick();
    assert!(check(t.path(), 1_000).is_ok());
    std::fs::remove_file(&dir).unwrap();
    src.set(Ok(with_52(1_005, gib(1), 1.0)));
    svc.tick();
    svc.stop_within(LONG);
    let got = looks(t.path());
    // The lost line of 1000 s is a gap; `start` waited for the first line on disk.
    assert_eq!(
        (&got[0]["t"], &got[0]["start"]),
        (&1_005.into(), &true.into())
    );
}

#[test]
fn an_alert_record_that_cannot_be_written_is_counted() {
    let t = TempDir::new("wd-lost");
    std::fs::create_dir_all(t.path().join(DIR).join(ALERTS_FILE)).unwrap();
    let (mut svc, _src) = service(t.path(), with_52(1_000, gib(9), 1.0));
    svc.tick();
    svc.stop_within(LONG);
    let lost: u64 = looks(t.path())
        .iter()
        .filter_map(|l| l["lost"].as_u64())
        .sum();
    assert_eq!(lost, 1);
    // Every line has the look's own time: a line for `lost` claims no other look.
    assert!(looks(t.path()).iter().all(|l| l["t"] == 1_000));
}

#[test]
fn a_look_log_that_cannot_be_written_stops_nothing() {
    let t = TempDir::new("wd-nolog");
    std::fs::create_dir_all(t.path().join(DIR).join(COVERAGE_FILE)).unwrap();
    let (mut svc, src) = service(t.path(), with_52(1_000, gib(9), 1.0));
    svc.tick();
    src.set(Ok(with_52(1_005, gib(30), 1.0)));
    svc.tick();
    svc.stop_within(LONG);
    assert_eq!(lines(&t.path().join(DIR).join(ALERTS_FILE)).len(), 2);
    assert!(check(t.path(), 1_005).is_ok());
}

#[test]
fn a_status_that_cannot_be_written_stops_nothing() {
    let t = TempDir::new("wd-nostatus");
    let (mut svc, src) = service(t.path(), with_52(1_000, gib(1), 1.0));
    svc.tick();
    let before = status_bytes(t.path());
    std::fs::create_dir(t.path().join(format!("{WATCHDOG_STATUS_FILE}.tmp"))).unwrap();
    src.set(Ok(with_52(1_005, gib(1), 1.0)));
    svc.tick();
    assert_eq!(status_bytes(t.path()), before);
    assert_eq!(looks(t.path()).len(), 2);
}

#[test]
fn the_look_log_marks_a_restart_and_unknown_pressure() {
    let t = TempDir::new("wd-restart");
    for at in [1_000, 1_020] {
        let mut s = with_52(at, gib(1), 1.0);
        s.host.pressure_raw = None;
        let (mut svc, _src) = service(t.path(), s);
        svc.tick();
        svc.stop_within(LONG);
    }
    let got = looks(t.path());
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|l| l["start"] == true && l["p0"] == true));
}

/// Two files of the longest regular line hold more than 14 days at one look in 5 s, and
/// the file that rotation keeps holds them alone.
#[test]
fn the_look_log_holds_fourteen_days() {
    let line = serde_json::json!({"t": 9_999_999_999_u64, "i": 5, "p0": true});
    let bytes = line.to_string().len() as u64 + 1;
    let looks = 14 * 86_400 / 5;
    assert!(
        bytes * looks <= super::super::alert::FILE_MAX_BYTES,
        "{bytes}"
    );
}

#[test]
fn the_check_is_healthy_only_for_a_valid_recent_file() {
    let t = TempDir::new("wd-check");
    let file = t.path().join(WATCHDOG_STATUS_FILE);
    let why = |now: u64| check(t.path(), now).unwrap_err();
    assert!(why(0).starts_with("missing"));
    let s = Status {
        last_sample: 1_000,
        samples: 7,
        interval_secs: 40,
    };
    s.write(t.path()).unwrap();
    assert_eq!(stale_after(40), 180);
    assert!(check(t.path(), 1_000).is_ok() && check(t.path(), 1_180).is_ok());
    assert!(why(1_181).starts_with("stale"));
    assert!(why(999).contains("future"));
    let good = std::fs::read_to_string(&file).unwrap();
    let swap = |from: &str, to: &str| {
        assert!(good.contains(from), "{good}");
        good.replace(from, to)
    };
    for bad in [
        good[..good.len() / 2].to_string(),
        String::new(),
        "[]".to_string(),
        swap("\"v\":1", "\"v\":2"),
        swap("\"samples\":7", "\"samples\":0"),
        swap("\"last_sample\":1000", "\"last_sample\":-1"),
        swap("\"interval_secs\":40", "\"interval_secs\":0"),
        // Believed, this one would never go stale.
        swap("\"interval_secs\":40", "\"interval_secs\":99999999999"),
        swap("\"version\"", "\"other\""),
    ] {
        std::fs::write(&file, &bad).unwrap();
        assert!(why(1_000).starts_with("invalid"), "{bad}");
    }
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    assert!(why(1_000).starts_with("unreadable"));
    std::fs::remove_dir(&file).unwrap();
    // Root reads a file of any mode, so this case needs another user.
    // SAFETY: getuid has no failure mode.
    if unsafe { libc::getuid() } != 0 {
        std::fs::write(&file, &good).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o0)).unwrap();
        assert!(why(1_000).starts_with("unreadable"));
    }
}

/// A reader beside many writes never sees half a file.
#[test]
fn a_reader_never_sees_a_partial_status() {
    let t = TempDir::new("wd-atomic");
    let write = |n: u64| {
        let s = Status {
            last_sample: 1_000,
            samples: n,
            interval_secs: 5,
        };
        s.write(t.path()).unwrap();
    };
    write(1);
    std::thread::scope(|sc| {
        let w = sc.spawn(|| (2..500).for_each(write));
        while !w.is_finished() {
            check(t.path(), 1_000).unwrap();
        }
    });
    assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1);
}

/// A writer that fails, as stderr does on a full disk.
struct Broken;

impl std::io::Write for Broken {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::StorageFull.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::ErrorKind::StorageFull.into())
    }
}

#[test]
fn a_failing_log_does_not_panic() {
    say_to(&mut Broken, "status not written");
    let mut out = Vec::new();
    say_to(&mut out, "one line");
    assert_eq!(out, b"one line\n");
}

#[test]
fn a_lasting_failure_is_logged_once() {
    let mut run = Run::default();
    let bad = || Err("no space".to_string());
    assert!(run.note("x", bad()).unwrap().contains("no space"));
    assert!(run.note("x", bad()).is_none());
    assert!(run.note("x", Ok(())).is_none());
    assert!(run.note("x", bad()).is_some());
}
