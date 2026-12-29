//! Alerts, traces and their files: bounded JSON lines, an incident v1 per alert, and the
//! pointer line for the notify command.
//!
//! Why: every host keeps its own records as files (a host with a notify route can pull
//! the others' records over ssh), and only some hosts have a notify route. So writing
//! files is unconditional, and the notify command runs only where
//! `notify_script` and `notify_session` are configured.
//! What: [`persist`] appends each trace to `traces.jsonl`, writes each alert's incident
//! (`incidents/<id>.json`, readable by `agentdog explain --incident`), sends the pointer
//! line through the [`Notifier`] (`fyi` for soft, `blocker` for hard) and appends the
//! alert, with what the notifier said, to `alerts.jsonl`. `agentdog run` calls it on the
//! [`super::worker`] thread. Each JSON lines file is 0600 and rotates to `<name>.1` past
//! its byte limit. Every pointer line states the host pressure and whether it was normal.
//! Test: `alert_line_states_pressure_normal`, `persist_routes_soft_fyi_and_hard_blocker`,
//! `incident_parses_as_incident_v1`, `trace_file_rotates_at_its_limit`,
//! `src/watchdog/tests/records.rs`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{Value, json};

use super::marks::Over;
use super::{GIB, Grade, Outcome, Pressure, log, stamp};
use crate::state;

pub const TRACES_FILE: &str = "traces.jsonl";
pub const ALERTS_FILE: &str = "alerts.jsonl";
pub const INCIDENTS_DIR: &str = "incidents";
/// Each JSON lines file rotates past this many bytes.
pub const FILE_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Most incident files kept; past it a new alert has no incident file.
const INCIDENTS_MAX: usize = 512;
const EXCERPT_MAX: usize = 4000;
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(20);

/// One alert, built by the engine.
#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    pub grade: Grade,
    pub at: u64,
    pub pressure: Pressure,
    /// `None` for a host alert.
    pub pid: Option<i32>,
    pub start: Option<u64>,
    /// Already redacted.
    pub name: String,
    pub footprint: Option<u64>,
    pub limit: Option<u64>,
    pub protected: Option<&'static str>,
    pub would_act: bool,
    /// #91: how the process was seen over the hard limit, if it was.
    pub over: Option<Over>,
    /// #91: only the `over_hard` mark made this record.
    pub mark_only: bool,
    /// #91: the keys the record shares with the trace.
    pub evidence: Vec<(&'static str, Value)>,
    pub trace: Value,
}

fn gib_text(b: u64) -> String {
    format!("{:.1} GiB", b as f64 / GIB as f64)
}

impl Alert {
    /// The incident id: 1-64 of `[A-Za-z0-9._:-]`.
    pub fn id(&self) -> String {
        // #91: its own word, so a relay that wakes someone for `soft` does not for this.
        let g = if self.mark_only {
            "over"
        } else {
            self.grade.as_str()
        };
        let at = self.at;
        match (self.pid, self.start) {
            (Some(pid), Some(start)) => format!("wd-{g}-{pid}-{}-{at}", start % 1_000_000_000),
            _ => format!("wd-{g}-host-{at}"),
        }
    }

    /// The one pointer line sent through the notify command; the trace stays on the host.
    pub fn line(&self) -> String {
        let pressure = match self.pressure.normal() {
            Some(true) => "host pressure normal".to_string(),
            Some(false) => format!("host pressure NOT normal ({})", self.pressure.as_str()),
            None => "host pressure unknown".to_string(),
        };
        let what = match (self.pid, self.footprint, self.limit) {
            // #91: a peak has no time; the footprint can be far below the limit now.
            (Some(pid), Some(fp), Some(_)) if self.mark_only => {
                format!("pid {pid} ({}) footprint {}", self.name, gib_text(fp))
            }
            (Some(pid), Some(fp), Some(limit)) => format!(
                "pid {pid} ({}) footprint {} at or over {} or growing",
                self.name,
                gib_text(fp),
                gib_text(limit)
            ),
            _ => "host memory pressure".to_string(),
        };
        let action = match (self.protected, self.would_act) {
            (Some(rule), _) => format!("alert only (protected: {rule})"),
            (None, true) => "alert only (enforce would act; this build observes)".to_string(),
            (None, false) => "alert only".to_string(),
        };
        let head = if self.mark_only {
            "over_hard mark".to_string()
        } else {
            format!("{} hit", self.grade.as_str())
        };
        // #91: the notify script reads the word `over_hard` here.
        let mark = self.over.map_or(String::new(), |o| {
            let hard = gib_text(o.hard);
            match (o.samples, o.peak) {
                (0, Some(k)) => format!(
                    "over_hard: highest use {} at or over the {hard} hard limit; ",
                    gib_text(k)
                ),
                (n, _) => {
                    let s = if n == 1 { "" } else { "s" };
                    format!("over_hard: at or over the {hard} hard limit in {n} look{s}; ")
                }
            }
        });
        format!(
            "agentdog watchdog {head}: {what}; {mark}{pressure}; {action}; incident {}",
            self.id()
        )
    }

    /// The incident v1 document for `agentdog explain --incident`.
    pub fn incident(&self) -> Value {
        let mut excerpt = self.trace.to_string();
        if excerpt.len() > EXCERPT_MAX {
            let mut cut = EXCERPT_MAX;
            while !excerpt.is_char_boundary(cut) {
                cut -= 1;
            }
            excerpt.truncate(cut);
        }
        json!({
            "v": 1,
            "id": self.id(),
            "kind": format!("watchdog.{}", self.grade.as_str()),
            "observed_at": stamp(self.at),
            "evidence": [{"id": "trace", "source": "agentdog watchdog", "excerpt": excerpt}],
        })
    }
}

/// What a notifier did with an alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notified {
    NotConfigured,
    /// Queued locally; the receipt id, when printed. Queued is not acknowledged.
    Queued(Option<String>),
    NotQueued(String),
}

impl Notified {
    fn to_json(&self) -> Value {
        match self {
            Notified::NotConfigured => json!({"status": "not_configured"}),
            Notified::Queued(id) => json!({"status": "queued", "receipt": id}),
            Notified::NotQueued(why) => json!({"status": "not_queued", "detail": why}),
        }
    }
}

/// Sends a pointer line: `kind` is `fyi` or `blocker`.
pub trait Notifier {
    fn notify(&mut self, kind: &str, line: &str) -> Notified;
}

/// No route on this host: records stay in files for a pull over ssh.
pub struct NoNotify;

impl Notifier for NoNotify {
    fn notify(&mut self, _: &str, _: &str) -> Notified {
        Notified::NotConfigured
    }
}

/// A configured notify command: `<command> --kind K --session S "line"`.
pub struct PmNotify {
    pub script: PathBuf,
    pub session: String,
}

impl Notifier for PmNotify {
    fn notify(&mut self, kind: &str, line: &str) -> Notified {
        let mut cmd = Command::new(&self.script);
        cmd.args(["--kind", kind, "--session", &self.session, line]);
        match crate::explain::run_bounded(cmd, b"", NOTIFY_TIMEOUT, 8192) {
            // Exit 0: appended and read back, not yet acknowledged.
            Ok(f) if f.code == Some(0) => {
                let out = String::from_utf8_lossy(&f.stdout);
                let id = out
                    .split_whitespace()
                    .nth(1)
                    .map(|w| w.trim_end_matches(':').to_string());
                Notified::Queued(id)
            }
            Ok(f) => Notified::NotQueued(format!("exit {:?}", f.code)),
            Err(e) => Notified::NotQueued(format!("{e:?}")),
        }
    }
}

/// The watchdog's directory and its bounded files.
#[derive(Debug, Clone)]
pub struct Files {
    pub dir: PathBuf,
    pub max_bytes: u64,
}

impl Files {
    pub fn new(dir: PathBuf) -> Files {
        Files {
            dir,
            max_bytes: FILE_MAX_BYTES,
        }
    }

    /// Appends one JSON line to `name`, rotating it to `<name>.1` first when the line
    /// would take it past `max_bytes`.
    pub fn append(&self, name: &str, v: &Value) -> std::io::Result<()> {
        state::ensure_private_dir(&self.dir)?;
        let path = self.dir.join(name);
        let mut line = v.to_string();
        line.push('\n');
        let len = std::fs::metadata(&path).map_or(0, |m| m.len());
        if len > 0 && len + line.len() as u64 > self.max_bytes {
            std::fs::rename(&path, self.dir.join(format!("{name}.1")))?;
        }
        let mut f = state::open_private_append(&path)?;
        f.write_all(line.as_bytes())?;
        f.flush()
    }

    /// Writes the alert's incident file; `Ok(None)` when the incident cap is reached.
    pub fn incident(&self, a: &Alert) -> std::io::Result<Option<PathBuf>> {
        let dir = self.dir.join(INCIDENTS_DIR);
        state::ensure_private_dir(&dir)?;
        if std::fs::read_dir(&dir)?.count() >= INCIDENTS_MAX {
            return Ok(None);
        }
        let path = dir.join(format!("{}.json", a.id()));
        state::write_atomic(&path, a.incident().to_string().as_bytes())?;
        Ok(Some(path))
    }
}

fn warn(what: &str, e: &std::io::Error) {
    // #92: a log line that cannot be written must not end the process.
    log::say(&format!("agentdog watchdog: {what}: {e}"));
}

/// Writes the outcome's traces and alerts and sends each alert's pointer line; returns
/// the alert records written, so a shorter list means lost records. A file error is
/// reported on stderr and does not stop the rest; it is not retried, for a retry would
/// send the pointer line again.
pub fn persist(out: &Outcome, files: &Files, notifier: &mut dyn Notifier) -> Vec<Value> {
    for t in &out.traces {
        if let Err(e) = files.append(TRACES_FILE, t) {
            warn("trace not written", &e);
        }
    }
    let mut records = Vec::new();
    for a in &out.alerts {
        let incident = match files.incident(a) {
            Ok(p) => p.map(|p| relative(&files.dir, &p)),
            Err(e) => {
                warn("incident not written", &e);
                None
            }
        };
        let notified = notifier.notify(a.grade.notify_kind(), &a.line());
        let mut record = json!({
            "v": 1,
            "at": stamp(a.at),
            "grade": a.grade.as_str(),
            "kind": a.grade.notify_kind(),
            "pid": a.pid,
            "start": a.start,
            "name": a.name,
            "footprint": a.footprint,
            "limit": a.limit,
            "pressure": a.pressure.as_str(),
            "pressure_normal": a.pressure.normal(),
            "protected": a.protected,
            "would_act": a.would_act,
            "line": a.line(),
            "incident": incident,
            "notified": notified.to_json(),
        });
        for (k, v) in &a.evidence {
            record[*k] = v.clone();
        }
        // #91: a record that is not on disk is not in the list; the caller counts it.
        match files.append(ALERTS_FILE, &record) {
            Ok(()) => records.push(record),
            Err(e) => warn("alert not written", &e),
        }
    }
    records
}

fn relative(dir: &Path, p: &Path) -> String {
    p.strip_prefix(dir)
        .unwrap_or(p)
        .to_string_lossy()
        .into_owned()
}
