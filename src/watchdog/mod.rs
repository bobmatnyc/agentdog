//! Runaway-process watchdog, observe mode: grade per-process memory footprint and host
//! pressure, trace each hit, and alert. It never signals a process in this build.
//!
//! Why: an agent session can start a process that grows until the host swaps. Before any
//! process is ever stopped, the limits and the protection rules have to be proven on an
//! observe record from each host.
//! What: [`Watchdog::tick`] takes one [`Snapshot`] (behind the [`ProcSource`] trait) and
//! runs, in order: the reading-sanity check (a rejected reading is traced as
//! `impossible_reading` and does nothing else), the grade (soft or hard against fixed GiB
//! limits from config), the protection rules (deny by default), and the alert. Every alert
//! states whether host pressure was normal. `would_act` in a trace says what an enforcing
//! build would have done; this build has no enforce mode (config refuses it), and the code
//! that would send a signal (`signal::terminate`) sits behind the `Signaller` trait with
//! no production caller. A look reads every process cheaply and the details only of the
//! large ones ([`procs`]), so it can run every 5 s. Docs: docs/agent/watchdog.md.
//! Test: `src/watchdog/tests.rs`.

pub mod alert;
pub mod config;
mod coverage;
#[cfg(any(test, feature = "watchdog-proof"))]
mod fixtures;
mod git_command;
mod hit;
pub mod log;
mod marks;
mod procs;
#[cfg(feature = "watchdog-proof")]
pub mod proof;
mod protect;
mod sanity;
pub mod service;
#[cfg(any(test, feature = "watchdog-proof"))]
pub mod signal;
pub mod status;
#[cfg(test)]
mod tests;
mod worker;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

pub use alert::Alert;
pub use config::{Config, Mode};
use hit::Hit;
use marks::Marks;
use sanity::Reject;
pub use service::Service;

/// One GiB in bytes.
pub const GIB: u64 = 1 << 30;

/// The OS whose rules apply to a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    #[cfg(any(test, target_os = "macos"))]
    Macos,
    #[cfg(any(test, target_os = "linux"))]
    Linux,
}

/// Host memory pressure, graded from the OS reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pressure {
    Unknown,
    Normal,
    Warn,
    Critical,
}

impl Pressure {
    pub fn as_str(self) -> &'static str {
        match self {
            Pressure::Unknown => "unknown",
            Pressure::Normal => "normal",
            Pressure::Warn => "warn",
            Pressure::Critical => "critical",
        }
    }

    /// `Some(true)` only for a reading of normal; `None` when it is unknown.
    pub fn normal(self) -> Option<bool> {
        match self {
            Pressure::Unknown => None,
            Pressure::Normal => Some(true),
            _ => Some(false),
        }
    }
}

/// A soft hit alerts as `fyi`; a hard hit alerts as `blocker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Grade {
    Soft,
    Hard,
}

impl Grade {
    pub fn as_str(self) -> &'static str {
        match self {
            Grade::Soft => "soft",
            Grade::Hard => "hard",
        }
    }

    /// The `--kind` passed to the notify command.
    pub fn notify_kind(self) -> &'static str {
        match self {
            Grade::Soft => "fyi",
            Grade::Hard => "blocker",
        }
    }
}

/// One process as the OS reported it. `None` means the field was missing or unparsable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proc {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    /// Opaque start time (macOS microseconds since the epoch, Linux ticks since boot).
    pub start: Option<u64>,
    pub comm: String,
    pub exe: Option<String>,
    pub argv: Option<Vec<String>>,
    pub cwd: Option<String>,
    /// Linux cgroup path (`0::` line); `None` when unreadable. Linux (and tests) only.
    #[cfg(any(test, target_os = "linux"))]
    pub cgroup: Option<String>,
    /// Footprint in bytes: macOS `phys_footprint`, Linux PSS plus swap.
    pub footprint: Option<u64>,
    /// #91: the highest footprint so far (macOS `ri_lifetime_max_phys_footprint`);
    /// `None` on Linux, which has no equal figure.
    pub peak: Option<u64>,
    /// False when the OS refused the footprint read (another user's process): that is
    /// no reading at all, not a missing field.
    pub readable: bool,
    /// #91: the parent exited during the look or could not be read, so a rule on it can
    /// be missing. Set only for a large process and its ancestors.
    pub parent_unread: bool,
}

/// Host totals and the raw pressure reading.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Host {
    pub ram: Option<u64>,
    pub swap: Option<u64>,
    /// macOS level 1, 2 or 4; Linux `/proc/pressure/memory` some avg10 percent.
    pub pressure_raw: Option<f64>,
}

/// One pass over the process table.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub os: Os,
    /// Unix seconds when the snapshot was taken.
    pub at: u64,
    pub host: Host,
    pub procs: Vec<Proc>,
    pub own_pid: i32,
    pub own_uid: u32,
}

/// Where snapshots come from: the OS in production, fixtures in tests.
pub trait ProcSource {
    /// One pass. A process under `prefilter` bytes, now and at its peak, can come
    /// without `exe`, `argv`, `cwd` and `cgroup`, unless it is an ancestor of a larger one.
    fn snapshot(&mut self, prefilter: u64) -> Result<Snapshot, String>;
}

/// What the watchdog concluded about one graded process. In this build only the
/// test-only enforce path and the tests read it; traces carry the same fields.
#[cfg_attr(not(any(test, feature = "watchdog-proof")), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub pid: i32,
    pub start: u64,
    pub grade: Grade,
    /// The protection rule that holds the process, or `None` when it is eligible.
    pub protected: Option<&'static str>,
    /// True only for a hard hit on an eligible process with host pressure at hard.
    pub would_act: bool,
}

/// The result of one tick.
#[derive(Debug, Default)]
pub struct Outcome {
    pub traces: Vec<Value>,
    pub alerts: Vec<Alert>,
    #[cfg_attr(not(any(test, feature = "watchdog-proof")), allow(dead_code))]
    pub decisions: Vec<Decision>,
    /// #92: the process table was graded; false when a host total was missing.
    pub graded: bool,
    /// #91: host pressure could be read and graded, so `would_act` could be judged.
    pub pressure_known: bool,
}

/// Per-process history, keyed by pid and reset when the start time changes.
#[derive(Debug)]
struct Series {
    start: u64,
    /// (unix seconds, footprint) inside the growth window, oldest first.
    samples: VecDeque<(u64, u64)>,
    hard_since: Option<u64>,
    hard_count: u32,
    seen: u64,
    /// #91: here, not in `cooled`, which forgets after the cooldown.
    marks: Marks,
}

/// The observe-mode engine. See the module doc.
pub struct Watchdog {
    cfg: Config,
    repos: Vec<PathBuf>,
    series: HashMap<i32, Series>,
    warn_since: Option<u64>,
    /// Cooldown key -> unix seconds of the last trace or alert.
    cooled: HashMap<String, u64>,
    tick_no: u64,
}

/// RFC 3339 for unix seconds.
fn stamp(at: u64) -> String {
    crate::time::rfc3339(UNIX_EPOCH + Duration::from_secs(at))
}

/// Unix seconds now.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Watchdog {
    pub fn new(cfg: Config) -> Watchdog {
        let repos = cfg.repo_roots.clone();
        Watchdog {
            cfg,
            repos,
            series: HashMap::new(),
            warn_since: None,
            cooled: HashMap::new(),
            tick_no: 0,
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Repositories whose processes have a known owner: config roots plus `extra`.
    pub fn set_repos(&mut self, extra: Vec<PathBuf>) {
        let mut all = self.cfg.repo_roots.clone();
        let home = std::env::var_os("HOME").map(PathBuf::from);
        all.extend(
            extra
                .into_iter()
                .filter(|r| config::repo_root_ok(r, home.as_deref())),
        );
        all.sort();
        all.dedup();
        self.repos = all;
    }

    /// Grades the raw pressure reading for this OS.
    fn pressure(&self, snap: &Snapshot) -> Pressure {
        let Some(raw) = snap
            .host
            .pressure_raw
            .filter(|r| r.is_finite() && *r >= 0.0)
        else {
            return Pressure::Unknown;
        };
        match snap.os {
            // kern.memorystatus_vm_pressure_level: 1 normal, 2 warn, 4 critical.
            #[cfg(any(test, target_os = "macos"))]
            Os::Macos => match raw {
                1.0 => Pressure::Normal,
                2.0 => Pressure::Warn,
                4.0 => Pressure::Critical,
                _ => Pressure::Unknown,
            },
            #[cfg(any(test, target_os = "linux"))]
            Os::Linux => match (self.cfg.linux_warn, self.cfg.linux_critical) {
                (Some(_), Some(c)) if raw >= c => Pressure::Critical,
                (Some(w), Some(_)) if raw >= w => Pressure::Warn,
                (Some(_), Some(_)) => Pressure::Normal,
                // A host has no default until measured.
                _ => Pressure::Unknown,
            },
        }
    }

    /// Host pressure at hard: critical, or warn held `warn_hold` since `warn_since`. The
    /// one predicate behind both a trace's `would_act` and the recheck in [`Watchdog::act`].
    fn pressure_is_hard(&self, pressure: Pressure, at: u64) -> bool {
        pressure == Pressure::Critical
            || (pressure == Pressure::Warn
                && self
                    .warn_since
                    .is_some_and(|t| at.saturating_sub(t) >= self.cfg.warn_hold))
    }

    /// True when `key` was traced or alerted within the cooldown; else records it now.
    fn cooling(&mut self, key: String, at: u64) -> bool {
        let cooldown = self.cfg.cooldown;
        match self.cooled.get(&key) {
            Some(&t) if at.saturating_sub(t) < cooldown => true,
            _ => {
                self.cooled.insert(key, at);
                false
            }
        }
    }

    /// Records a rejected reading: a trace with reason `impossible_reading`, nothing more.
    fn reject(&mut self, out: &mut Outcome, at: u64, p: Option<&Proc>, why: Reject, cap: u64) {
        let pid = p.map_or(0, |p| p.pid);
        let start = p.and_then(|p| p.start).unwrap_or(0);
        if self.cooling(format!("reject:{pid}:{start}:{}", why.as_str()), at) {
            return;
        }
        out.traces.push(json!({
            "v": 1,
            "at": stamp(at),
            "kind": "trace",
            "reason": "impossible_reading",
            "detail": why.as_str(),
            "pid": p.map(|p| p.pid),
            "start": p.and_then(|p| p.start),
            "name": p.map(|p| crate::redact::redact(&protect::display_name(p)).0),
            "footprint": p.and_then(|p| p.footprint),
            "cap": cap,
        }));
    }

    /// One pass; see the module doc. Writes nothing: the caller persists the outcome.
    pub fn tick(&mut self, snap: &Snapshot) -> Outcome {
        let mut out = Outcome::default();
        self.tick_no += 1;
        let Some(limits) = self.cfg.limits.clone() else {
            return out;
        };
        if self.cfg.mode == Mode::Off {
            return out;
        }
        let at = snap.at;
        let cooldown = self.cfg.cooldown;
        self.cooled.retain(|_, t| at.saturating_sub(*t) < cooldown);
        // The sanity check runs before any grade, alert or signal.
        let cap = match sanity::host_cap(&snap.host) {
            Ok(c) => c,
            Err(why) => {
                self.reject(&mut out, at, None, why, 0);
                return out;
            }
        };
        let pressure = self.pressure(snap);
        (out.graded, out.pressure_known) = (true, pressure != Pressure::Unknown);
        if pressure >= Pressure::Warn {
            self.warn_since.get_or_insert(at);
        } else {
            self.warn_since = None;
        }
        let pressure_hard = self.pressure_is_hard(pressure, at);
        let table = protect::Table::new(snap);
        for p in &snap.procs {
            if p.footprint.is_none() && !p.readable {
                continue;
            }
            let prev = self.series.get(&p.pid).and_then(|s| {
                let &(t, f) = s.samples.back()?;
                Some(sanity::Prev {
                    start: s.start,
                    at: t,
                    footprint: f,
                })
            });
            let (start, fp) = match sanity::check(p, at, cap, prev, self.cfg.max_growth_rate) {
                Ok(v) => v,
                Err(why) => {
                    let tick_no = self.tick_no;
                    if why == Reject::PidReused {
                        // A new process holds the pid: its series starts over.
                        self.series.remove(&p.pid);
                    } else if let Some(s) = self.series.get_mut(&p.pid) {
                        // Keep the series (so a bogus value never becomes a new baseline),
                        // add no sample, and break any run of hard samples.
                        s.seen = tick_no;
                        s.hard_since = None;
                        s.hard_count = 0;
                    }
                    self.reject(&mut out, at, Some(p), why, cap);
                    continue;
                }
            };
            let tick_no = self.tick_no;
            let s = self.series.entry(p.pid).or_insert_with(|| Series {
                start,
                samples: VecDeque::new(),
                hard_since: None,
                hard_count: 0,
                seen: tick_no,
                marks: Marks::default(),
            });
            s.seen = tick_no;
            s.samples.push_back((at, fp));
            while s
                .samples
                .front()
                .is_some_and(|&(t, _)| at.saturating_sub(t) > self.cfg.growth_window)
            {
                s.samples.pop_front();
            }
            let growth = s.samples.front().map_or(0, |&(_, f)| fp.saturating_sub(f));
            if fp >= limits.hard {
                s.hard_since.get_or_insert(at);
                s.hard_count += 1;
            } else {
                s.hard_since = None;
                s.hard_count = 0;
            }
            let over = s.marks.look(p.peak, cap, s.hard_count, limits.hard);
            let hard_held = s.hard_count >= self.cfg.hard_samples
                && s.hard_since
                    .is_some_and(|t| at.saturating_sub(t) >= self.cfg.hard_window);
            let name = protect::display_name(p);
            let named = limits.named_soft(&name);
            let soft_limit = named.unwrap_or(limits.soft);
            let grade = if named.is_none() && hard_held {
                Some(Grade::Hard)
            } else if fp >= soft_limit || growth >= limits.growth_soft {
                Some(Grade::Soft)
            } else {
                None
            };
            if grade.is_none() && over.is_none() {
                continue;
            }
            let verdict = table.verdict(p, &self.repos);
            let would_act = grade == Some(Grade::Hard) && pressure_hard && verdict.reason.is_none();
            let (acted, mark_due) = self.series.get(&p.pid).map_or((false, false), |s| {
                let due = |o| s.marks.due(o, at, cooldown);
                (s.marks.acted, over.as_ref().is_some_and(due))
            });
            // A record is due when the grade's cooldown is over, or for a mark this
            // process start has no record of yet.
            let mut due = false;
            if let Some(grade) = grade {
                out.decisions.push(Decision {
                    pid: p.pid,
                    start,
                    grade,
                    protected: verdict.reason,
                    would_act,
                });
                let key = format!("proc:{}:{start}:{}", p.pid, grade.as_str());
                due = !self.cooling(key.clone(), at);
                // #91: the first `would_act` is recorded even inside the cooldown, and
                // starts the cooldown again.
                if would_act && !due && !acted {
                    self.cooled.insert(key, at);
                    due = true;
                }
            }
            // #91: the first look over hard is recorded even when the grade has none due.
            let mark_only = !due && mark_due;
            if !due && !mark_only {
                continue;
            }
            if let Some(s) = self.series.get_mut(&p.pid) {
                s.marks.recorded(over.as_ref(), would_act, at);
            }
            let grade = grade.unwrap_or(Grade::Soft);
            let limit = if grade == Grade::Hard || mark_only {
                limits.hard
            } else {
                soft_limit
            };
            let alert = Hit {
                p,
                start,
                at,
                footprint: fp,
                growth,
                limit,
                grade,
                pressure,
                verdict: &verdict,
                would_act,
                over,
                mark_only,
                named_soft: named.is_some(),
                mode: self.cfg.mode,
            }
            .alert();
            out.traces.push(alert.trace.clone());
            out.alerts.push(alert);
        }
        let tick_no = self.tick_no;
        self.series.retain(|_, s| s.seen == tick_no);
        self.host_alert(&mut out, at, pressure, pressure_hard);
        out
    }

    /// The host-level alert: pressure at warn is soft; critical, or warn held, is hard.
    fn host_alert(&mut self, out: &mut Outcome, at: u64, pressure: Pressure, hard: bool) {
        let grade = if hard {
            Grade::Hard
        } else if pressure == Pressure::Warn {
            Grade::Soft
        } else {
            return;
        };
        if self.cooling(format!("host:{}", grade.as_str()), at) {
            return;
        }
        let trace = json!({
            "v": 1,
            "at": stamp(at),
            "kind": grade.as_str(),
            "scope": "host",
            "pressure": pressure.as_str(),
            "pressure_normal": pressure.normal(),
            "would_act": false,
            "mode": self.cfg.mode.as_str(),
        });
        out.alerts.push(Alert {
            grade,
            at,
            pressure,
            pid: None,
            start: None,
            name: "host".to_string(),
            footprint: None,
            limit: None,
            protected: None,
            would_act: false,
            over: None,
            mark_only: false,
            evidence: vec![("parent", Value::Null)],
            trace: trace.clone(),
        });
        out.traces.push(trace);
    }

    /// Test only: [`Watchdog::act`] when the mode is `Enforce` (a `cfg(test)` mode).
    #[cfg(test)]
    pub fn enforce(
        &self,
        out: &Outcome,
        sig: &mut dyn signal::Signaller,
        clock: &mut dyn signal::Clock,
        fresh: &mut dyn FnMut() -> Snapshot,
    ) -> Vec<signal::Action> {
        if self.cfg.mode != Mode::Enforce {
            return Vec::new();
        }
        self.act(out, sig, clock, fresh)
    }

    /// What an enforcing build would do with `out`, through the `Signaller` trait.
    ///
    /// What: for each `would_act` decision, runs [`signal::terminate`], whose rechecks
    /// take a fresh snapshot from `fresh` and require the same pid and start time, a
    /// sane reading still over hard, an eligible process and pressure still critical.
    /// Callers: the tests (recording fake) and the feature-gated fixture proof
    /// (`proof.rs`, own spawned processes only). `agentdog run` never calls it.
    #[cfg(any(test, feature = "watchdog-proof"))]
    pub(crate) fn act(
        &self,
        out: &Outcome,
        sig: &mut dyn signal::Signaller,
        clock: &mut dyn signal::Clock,
        fresh: &mut dyn FnMut() -> Snapshot,
    ) -> Vec<signal::Action> {
        let Some(limits) = self.cfg.limits.clone() else {
            return Vec::new();
        };
        let mut actions = Vec::new();
        for d in out.decisions.iter().filter(|d| d.would_act) {
            let mut recheck = || {
                let snap = fresh();
                let Some(p) = snap.procs.iter().find(|p| p.pid == d.pid) else {
                    return signal::Recheck::Gone;
                };
                if p.start != Some(d.start) {
                    return signal::Recheck::Reused;
                }
                let Ok(cap) = sanity::host_cap(&snap.host) else {
                    return signal::Recheck::Cleared("impossible_reading");
                };
                let Ok((_, fp)) = sanity::check(p, snap.at, cap, None, None) else {
                    return signal::Recheck::Cleared("impossible_reading");
                };
                if fp < limits.hard {
                    return signal::Recheck::Cleared("under_hard");
                }
                if !self.pressure_is_hard(self.pressure(&snap), snap.at) {
                    return signal::Recheck::Cleared("pressure_not_hard");
                }
                let table = protect::Table::new(&snap);
                match table.verdict(p, &self.repos).reason {
                    Some(r) => signal::Recheck::Cleared(r),
                    None => signal::Recheck::Still,
                }
            };
            actions.push(signal::terminate(d.pid, d.start, sig, clock, &mut recheck));
        }
        actions
    }
}
