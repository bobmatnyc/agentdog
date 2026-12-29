//! The look log: one short line per completed, graded look (#91).
//!
//! Why: the 14-day report has to say when the watchdog was not looking. A line per look
//! is positive evidence: a line that was not written reads as a gap, never as coverage.
//! What: [`Coverage::look`] appends to `coverage.jsonl` with [`Files::append`], so it
//! rotates once at 8 MiB. A line holds `t` (unix seconds), `i` (interval), and when they
//! apply `start` (first line of this service), `p0` (host pressure unknown, so
//! `would_act` could not be judged) and `lost` (alert records not written since the last
//! line). Nothing else is in it. A failed append keeps `start` and `lost` for the next
//! line. At 5 s the longest regular line fills one file in over 14 days, and `.1` holds
//! the file before it.
//! Test: `src/watchdog/tests/status.rs`.
// See #91

use serde_json::json;

use super::alert::Files;

pub const COVERAGE_FILE: &str = "coverage.jsonl";

/// The writer's state between lines.
#[derive(Debug)]
pub struct Coverage {
    interval: u64,
    /// No line of this service is on disk yet.
    first: bool,
    /// Lost alert records not yet in a line.
    lost: u64,
    /// The time of the last graded look, on disk or not.
    last: Option<u64>,
}

impl Coverage {
    pub fn new(interval: u64) -> Coverage {
        Coverage {
            interval,
            first: true,
            lost: 0,
            last: None,
        }
    }

    /// Records the graded look at `at`; `lost` alert records failed since the last call.
    pub fn look(
        &mut self,
        files: &Files,
        at: u64,
        pressure_known: bool,
        lost: u64,
    ) -> Result<(), String> {
        self.last = Some(at);
        self.lost += lost;
        self.line(files, at, pressure_known)
    }

    /// At stop: `lost` records with no later look to carry them. The line repeats the
    /// last look's time, so it claims no coverage of its own.
    pub fn close(&mut self, files: &Files, lost: u64) -> Result<(), String> {
        self.lost += lost;
        match self.last {
            Some(at) if self.lost > 0 => self.line(files, at, true),
            _ => Ok(()),
        }
    }

    fn line(&mut self, files: &Files, at: u64, pressure_known: bool) -> Result<(), String> {
        let mut v = json!({"t": at, "i": self.interval});
        if self.first {
            v["start"] = json!(true);
        }
        if !pressure_known {
            v["p0"] = json!(true);
        }
        if self.lost > 0 {
            v["lost"] = json!(self.lost);
        }
        files.append(COVERAGE_FILE, &v).map_err(|e| e.to_string())?;
        self.first = false;
        self.lost = 0;
        Ok(())
    }
}
