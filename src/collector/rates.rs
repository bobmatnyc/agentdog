//! Turns consecutive looks into points of 5 s and running totals.
//!
//! Why: a counter can start again, a device can come and go, and a host can sleep. None
//! of these may show as a negative rate or as a peak.
//! What: [`Ring::take`] compares one look with the one before. A counter that went down
//! gives no increase and no rate for that interval, nor does a device that came or went. An
//! interval that is too short, too long or holds a sleep gives no point; its bytes still
//! count in the totals, because the kernel counted them.
//! Test: `src/collector/tests/rates.rs`.
// See #97

use std::collections::VecDeque;

use super::apps::Load;
use super::raw::{Clock, IDLE, Pair, Raw, Ticks};
use crate::health::Reason;

/// Seconds between looks.
pub const PERIOD: f64 = 5.0;
/// Points kept: 2 minutes.
pub const POINTS: usize = 24;
/// Highest clock rate of the kernel's CPU ticks, per second.
const TICK_RATE: f64 = 1000.0;

/// One interval; it ends at `at`. `None` is a value that could not be formed.
#[derive(Debug, Clone, PartialEq)]
pub struct Point {
    pub at: f64,
    pub cpu: f64,
    pub cores: Vec<f64>,
    pub ram: Option<f64>,
    pub gpu: Option<f64>,
    /// Received, sent, read, written: bytes per second.
    pub rates: [Option<f64>; 4],
    /// Input and output tokens per second.
    pub tokens: [Option<f64>; 2],
    pub apps: Vec<Load>,
    /// CPU, in percent of one core, that no readable process accounts for.
    pub unseen: f64,
}

/// Programs of one interval and the tokens counted in it.
#[derive(Debug, Default)]
pub struct Extra {
    pub apps: Vec<Load>,
    pub apps_sum: f64,
    pub tokens: Option<[u64; 2]>,
}

#[derive(Debug, Default)]
pub struct Ring {
    before: Option<Raw>,
    pub points: VecDeque<Point>,
    /// Seconds per core and mode since the start.
    pub cpu_seconds: Vec<[f64; 4]>,
    /// Received, sent, read, written bytes since the start.
    pub totals: [u64; 4],
    /// Intervals left out because of a sleep or a delay.
    pub gaps: u64,
}

/// The increase of a counter `bits` wide, 0 when it went down for another reason.
fn increase(new: u64, old: u64, bits: u32) -> u64 {
    if bits == 32 {
        u64::from((new as u32).wrapping_sub(old as u32))
    } else {
        new.saturating_sub(old)
    }
}

/// The increase per state of every core, or `None` when it cannot be real: the number of
/// cores changed, or a core shows more ticks than fit in `span` seconds.
fn ticks(new: &[Ticks], old: &[Ticks], bits: u32, span: f64) -> Option<Vec<Ticks>> {
    if new.len() != old.len() {
        return None;
    }
    let out: Vec<Ticks> = new
        .iter()
        .zip(old)
        .map(|(n, o)| std::array::from_fn(|i| increase(n[i], o[i], bits)))
        .collect();
    let most = (span + 1.0) * TICK_RATE;
    let possible = |t: &Ticks| t.iter().map(|&n| n as f64).sum::<f64>() <= most;
    out.iter().all(possible).then_some(out)
}

/// The sums of the increases of every device that is in both looks and did not go back,
/// and whether that is every device. If not, the sum is no rate: it lacks something.
fn bytes(new: &[Pair], old: &[Pair]) -> ([u64; 2], bool) {
    let mut sum = [0u64; 2];
    let mut whole = new.len() == old.len();
    for n in new {
        let Some(o) = old.iter().find(|o| o.id == n.id) else {
            whole = false;
            continue;
        };
        // One counter that went down means the device started again: drop both.
        if n.bytes[0] < o.bytes[0] || n.bytes[1] < o.bytes[1] {
            whole = false;
            continue;
        }
        for (sum, (n, o)) in sum.iter_mut().zip(n.bytes.iter().zip(o.bytes)) {
            *sum = sum.saturating_add(n - o);
        }
    }
    (sum, whole)
}

/// Seconds between two looks, when a rate over them has a meaning.
pub fn regular(new: Clock, old: Clock) -> Option<f64> {
    let (span, awake) = (new.at - old.at, new.awake - old.awake);
    let steady = (span - awake).abs() < 1.0;
    (steady && (1.0..=3.0 * PERIOD).contains(&span)).then_some(span)
}

impl Ring {
    /// The look before this one.
    pub fn last(&self) -> Option<&Raw> {
        self.before.as_ref()
    }

    /// Adds one look and returns the one before it, whose buffers can be used again.
    pub fn take(&mut self, raw: Raw, extra: Extra, bits: u32) -> Raw {
        let Some(old) = self.before.take() else {
            self.cpu_seconds = vec![[0.0; 4]; raw.ticks.len()];
            self.before = Some(raw);
            return Raw::default();
        };
        let span = regular(raw.clock, old.clock);
        let both = |a: &Result<(), Reason>, b: &Result<(), Reason>| a.is_ok() && b.is_ok();
        let elapsed = (raw.clock.awake - old.clock.awake).max(0.0);
        let cpu = both(&raw.cpu, &old.cpu)
            .then(|| ticks(&raw.ticks, &old.ticks, bits, elapsed))
            .flatten();
        if let Some(cores) = &cpu {
            self.add_cpu(cores, elapsed);
        }
        let net = both(&raw.net, &old.net).then(|| bytes(&raw.nics, &old.nics));
        let io = both(&raw.io, &old.io).then(|| bytes(&raw.disks, &old.disks));
        for (at, more) in [(0, net), (2, io)] {
            let (more, _) = more.unwrap_or_default();
            for (i, n) in more.into_iter().enumerate() {
                self.totals[at + i] = self.totals[at + i].saturating_add(n);
            }
        }
        match (span, cpu) {
            (Some(span), Some(cores)) => {
                let cores: Vec<f64> = cores.iter().map(busy).collect();
                let cpu = cores.iter().sum::<f64>() / cores.len().max(1) as f64;
                let whole = |v: Option<([u64; 2], bool)>| v.filter(|v| v.1).map(|v| v.0);
                let (net, io) = (whole(net), whole(io));
                let rate = |v: Option<[u64; 2]>, i: usize| v.map(|v| v[i] as f64 / span);
                if self.points.len() == POINTS {
                    self.points.pop_front();
                }
                self.points.push_back(Point {
                    at: raw.clock.at,
                    cpu,
                    // Rounding of ticks can put the readable sum just above the total.
                    unseen: (cores.iter().sum::<f64>() - extra.apps_sum).max(0.0),
                    cores,
                    ram: raw.memory.ok().map(ram),
                    gpu: raw.gpu.ok(),
                    rates: [rate(net, 0), rate(net, 1), rate(io, 0), rate(io, 1)],
                    tokens: [rate(extra.tokens, 0), rate(extra.tokens, 1)],
                    apps: extra.apps,
                });
            }
            (None, _) => self.gaps += 1,
            (Some(_), None) => {}
        }
        self.before = Some(raw);
        old
    }

    /// Adds tokens that were found late to the point that ends at `at`, if it is still
    /// kept. `None`, or a point whose use is not known, stays unknown.
    pub fn add_late(&mut self, at: f64, tokens: Option<[u64; 2]>) {
        let near = |p: &&mut Point| (p.at - at).abs() < PERIOD / 2.0;
        if let Some(p) = self.points.iter_mut().find(near) {
            for (i, slot) in p.tokens.iter_mut().enumerate() {
                *slot = slot.zip(tokens).map(|(v, n)| v + n[i] as f64 / PERIOD);
            }
        }
    }

    /// Adds each core's share of the elapsed time, so the size of a tick is not needed.
    fn add_cpu(&mut self, cores: &[Ticks], elapsed: f64) {
        if self.cpu_seconds.len() < cores.len() {
            self.cpu_seconds.resize(cores.len(), [0.0; 4]);
        }
        for (sum, core) in self.cpu_seconds.iter_mut().zip(cores) {
            let all = core.iter().map(|&n| n as f64).sum::<f64>();
            if all > 0.0 {
                for (s, &n) in sum.iter_mut().zip(core) {
                    *s += elapsed * n as f64 / all;
                }
            }
        }
    }
}

/// Percent of one core's time that was not idle.
fn busy(t: &Ticks) -> f64 {
    let all = t.iter().map(|&n| n as f64).sum::<f64>();
    if all > 0.0 {
        100.0 * (all - t[IDLE] as f64) / all
    } else {
        0.0
    }
}

/// Percent of memory that is not available.
pub fn ram([total, available]: [u64; 2]) -> f64 {
    100.0 * (1.0 - available as f64 / total.max(1) as f64)
}

/// Percent of a volume in use, of what this user can use at all.
pub fn share([used, free]: [u64; 2]) -> f64 {
    100.0 * used as f64 / (used as f64 + free as f64).max(1.0)
}
