//! The two marks a process start carries: seen over the hard limit, and recorded as
//! `would_act` (#91).
//!
//! Why: the cooldown holds a repeat record back for 30 min. A process first recorded
//! under the hard limit, or at normal pressure, could then pass the limit, or meet every
//! condition for a stop, and leave no record of it.
//! What: [`Marks`] lives in the per-process series, so a reused pid and a process exit
//! drop it. [`Marks::look`] says whether a look found the process over hard, by its
//! footprint or by its kernel peak (macOS `ri_lifetime_max_phys_footprint`);
//! [`Marks::due`] says whether that needs a record now. A peak has no time and no
//! duration, so it never feeds the hard grade or `would_act`.
//! Test: `src/watchdog/tests/marks.rs`.
// See #91

/// Marks of one process start.
#[derive(Debug, Default)]
pub struct Marks {
    /// A record with `would_act` true was written.
    pub acted: bool,
    /// When the last record with `over_hard` was written.
    over_at: Option<u64>,
    /// The highest peak seen so far, and the highest one in a record.
    peak: Option<u64>,
    recorded_peak: u64,
    /// The present peak was already there at the first look, so it can be older than
    /// the watchdog.
    peak_is_old: bool,
}

/// How a process was found at or over the hard limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Over {
    /// Looks in a row with the footprint at or over hard; 0 when only the peak was.
    pub samples: u32,
    /// The kernel's highest footprint of this process; macOS only.
    pub peak: Option<u64>,
    /// `look`, `peak` or `peak_before_first_sight`.
    pub seen: &'static str,
    /// The hard limit.
    pub hard: u64,
}

impl Marks {
    /// Takes one accepted reading. `run` is the number of looks in a row at or over
    /// `hard`, this one included. A peak over `cap` (RAM plus swap) is ignored.
    pub fn look(&mut self, peak: Option<u64>, cap: u64, run: u32, hard: u64) -> Option<Over> {
        let peak = peak.filter(|&k| k <= cap);
        if let Some(k) = peak {
            match self.peak {
                None => (self.peak, self.peak_is_old) = (Some(k), true),
                Some(old) if k > old => (self.peak, self.peak_is_old) = (Some(k), false),
                Some(_) => {}
            }
        }
        let seen = if run > 0 {
            self.peak_is_old = false;
            "look"
        } else if peak.is_none_or(|k| k < hard) {
            return None;
        } else if self.peak_is_old {
            "peak_before_first_sight"
        } else {
            "peak"
        };
        Some(Over {
            samples: run,
            peak,
            seen,
            hard,
        })
    }

    /// True when `over` needs a record even if the grade has none due: the first one of
    /// this process start, or a peak that rose since the last record, once that record is
    /// `cooldown` old.
    pub fn due(&self, over: &Over, at: u64, cooldown: u64) -> bool {
        let Some(t) = self.over_at else {
            return true;
        };
        let risen = over.samples == 0 && over.peak.is_some_and(|k| k > self.recorded_peak);
        risen && at.saturating_sub(t) >= cooldown
    }

    /// Notes what the record made at `at` holds.
    pub fn recorded(&mut self, over: Option<&Over>, would_act: bool, at: u64) {
        self.acted |= would_act;
        if let Some(o) = over {
            self.over_at = Some(at);
            self.recorded_peak = self.recorded_peak.max(o.peak.unwrap_or(0));
        }
    }
}
