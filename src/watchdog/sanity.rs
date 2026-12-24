//! The reading-sanity check (plan section 2a): it runs before any grade or signal.
//!
//! Why: a reading the host cannot physically produce (for example, a 546 GB footprint on a 128 GB host)
//! must never count toward a limit; a reused pid must never inherit another process's
//! history.
//! What: `host_cap` needs RAM and swap totals; `check` rejects a process reading whose
//! start time or footprint is missing, whose footprint passes RAM plus swap, whose growth
//! since the last sample passes the configured page-in rate, whose time
//! went backwards, or whose start time changed. The caller traces a rejection and does
//! nothing else with it.
//! Test: `impossible_footprint_is_traced_only`, `impossible_jump_is_traced_only`,
//! `missing_fields_are_traced_only`, `reused_pid_starts_a_new_series`.

use super::{Host, Proc};

/// Why a reading was rejected; every one is traced as `impossible_reading`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    HostRamMissing,
    HostSwapMissing,
    StartMissing,
    FootprintMissing,
    OverRamSwap,
    ImpossibleJump,
    ClockBackwards,
    PidReused,
}

impl Reject {
    pub fn as_str(self) -> &'static str {
        match self {
            Reject::HostRamMissing => "host_ram_missing",
            Reject::HostSwapMissing => "host_swap_missing",
            Reject::StartMissing => "start_missing",
            Reject::FootprintMissing => "footprint_missing",
            Reject::OverRamSwap => "over_ram_plus_swap",
            Reject::ImpossibleJump => "impossible_jump",
            Reject::ClockBackwards => "clock_backwards",
            Reject::PidReused => "pid_reused",
        }
    }
}

/// The last accepted sample of a series.
#[derive(Debug, Clone, Copy)]
pub struct Prev {
    pub start: u64,
    pub at: u64,
    pub footprint: u64,
}

/// RAM plus swap total: no process footprint can be larger.
pub fn host_cap(h: &Host) -> Result<u64, Reject> {
    let ram = h.ram.filter(|&r| r > 0).ok_or(Reject::HostRamMissing)?;
    let swap = h.swap.ok_or(Reject::HostSwapMissing)?;
    Ok(ram.saturating_add(swap))
}

/// Checks one reading against the host cap and the previous sample.
///
/// What: returns `(start, footprint)` for an accepted reading. `max_rate` is the most
/// bytes per second a footprint can grow (the measured page-in rate), when known.
/// Postcondition: an accepted footprint is at most `cap`.
pub fn check(
    p: &Proc,
    at: u64,
    cap: u64,
    prev: Option<Prev>,
    max_rate: Option<u64>,
) -> Result<(u64, u64), Reject> {
    let start = p.start.filter(|&s| s > 0).ok_or(Reject::StartMissing)?;
    let fp = p.footprint.ok_or(Reject::FootprintMissing)?;
    if fp > cap {
        return Err(Reject::OverRamSwap);
    }
    if let Some(prev) = prev {
        if prev.start != start {
            return Err(Reject::PidReused);
        }
        if at < prev.at {
            return Err(Reject::ClockBackwards);
        }
        // Growth past RAM plus swap is already caught above (growth <= fp <= cap).
        let growth = fp.saturating_sub(prev.footprint);
        if let Some(rate) = max_rate {
            let dt = at - prev.at;
            if growth > 0 && (dt == 0 || growth / dt > rate) {
                return Err(Reject::ImpossibleJump);
            }
        }
    }
    debug_assert!(fp <= cap);
    Ok((start, fp))
}
