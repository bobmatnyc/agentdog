//! One process hit as its trace and its alert (#91).
//!
//! Why: the trace and the alert record must name the same evidence. On a host whose
//! traces go nowhere, the alert record is the only place that keeps the parent.
//! What: [`Hit::alert`] builds both. The keys added for #91 are made once, in
//! [`Hit::evidence`]: `parent`, `chain`, `chain_end`, `git_command` for git, `named_soft`
//! for a program with its own soft limit, and for a process seen over the hard limit
//! `over_hard`, `over_samples`, `seen` and `peak`. The only thing it takes from the
//! arguments is a word of the fixed git list.
//! Test: `src/watchdog/tests/records.rs`.
// See #91

use serde_json::{Value, json};

use super::git_command::git_command;
use super::marks::Over;
use super::protect::{Verdict, display_name};
use super::{Alert, Grade, Mode, Pressure, Proc, stamp};

/// What the engine concluded about one process at one look.
pub struct Hit<'a> {
    pub p: &'a Proc,
    pub start: u64,
    pub at: u64,
    pub footprint: u64,
    pub growth: u64,
    pub limit: u64,
    pub grade: Grade,
    pub pressure: Pressure,
    pub verdict: &'a Verdict,
    pub would_act: bool,
    pub over: Option<Over>,
    /// The program has its own soft limit, so it is never graded hard.
    pub named_soft: bool,
    /// The record exists only for the `over_hard` mark: no grade had one due.
    pub mark_only: bool,
    pub mode: Mode,
}

impl Hit<'_> {
    /// The keys the trace and the alert record share.
    fn evidence(&self) -> Vec<(&'static str, Value)> {
        let mut out = vec![
            ("parent", self.verdict.parent_json()),
            ("chain", self.verdict.chain_json()),
            ("chain_end", json!(self.verdict.chain_end)),
        ];
        if let Some(word) = git_command(self.p) {
            out.push(("git_command", json!(word)));
        }
        if self.named_soft {
            out.push(("named_soft", json!(true)));
        }
        if let Some(o) = &self.over {
            out.push(("over_hard", json!(true)));
            out.push(("over_samples", json!(o.samples)));
            out.push(("seen", json!(o.seen)));
            if let Some(k) = o.peak {
                out.push(("peak", json!(k)));
            }
        }
        out
    }

    /// The alert with its trace; both are written to disk.
    pub fn alert(self) -> Alert {
        let name = crate::redact::redact(&display_name(self.p)).0;
        let evidence = self.evidence();
        // #89: no argv, cwd or matched repository path; a trace is written to disk.
        let mut trace = json!({
            "v": 1,
            "at": stamp(self.at),
            "kind": self.grade.as_str(),
            "scope": "process",
            "pid": self.p.pid,
            "start": self.start,
            "name": name,
            "session": self.verdict.session_json(),
            "footprint": self.footprint,
            "growth": self.growth,
            "limit": self.limit,
            "pressure": self.pressure.as_str(),
            "pressure_normal": self.pressure.normal(),
            "protected": self.verdict.reason,
            "eligible": self.verdict.reason.is_none(),
            "would_act": self.would_act,
            "mode": self.mode.as_str(),
        });
        for (k, v) in &evidence {
            trace[*k] = v.clone();
        }
        Alert {
            grade: self.grade,
            at: self.at,
            pressure: self.pressure,
            pid: Some(self.p.pid),
            start: Some(self.start),
            name,
            footprint: Some(self.footprint),
            limit: Some(self.limit),
            protected: self.verdict.reason,
            would_act: self.would_act,
            over: self.over,
            mark_only: self.mark_only,
            evidence,
            trace,
        }
    }
}
