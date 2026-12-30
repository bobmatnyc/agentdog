//! Parsers of the Linux kernel's text files, tested on every system.
// See #97
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use super::raw::{CORES, DEVICES, Pair, Ticks};
use crate::health::Reason;

/// Fills one row per `cpuN` line of `/proc/stat`. Time waiting for I/O counts as idle.
pub fn cpu(text: &str, out: &mut Vec<Ticks>) -> Result<(), Reason> {
    out.clear();
    for line in text.lines() {
        let mut f = line.split_ascii_whitespace();
        let Some(n) = f.next().and_then(|n| n.strip_prefix("cpu")) else {
            break;
        };
        if n.is_empty() {
            continue;
        }
        let mut v = [0u64; 8];
        for (i, slot) in v.iter_mut().enumerate() {
            match f.next().map(str::parse::<u64>) {
                Some(Ok(n)) => *slot = n,
                // Old kernels have fewer columns; the first four are always there.
                None if i >= 4 => break,
                _ => return Err(Reason::ReadError),
            }
        }
        let [user, nice, system, idle, wait, irq, soft, steal] = v;
        if out.len() < CORES {
            out.push([
                user,
                nice,
                system
                    .saturating_add(irq)
                    .saturating_add(soft)
                    .saturating_add(steal),
                idle.saturating_add(wait),
            ]);
        }
    }
    (!out.is_empty()).then_some(()).ok_or(Reason::ReadError)
}

/// Fills one row per interface of `/proc/net/dev` that `counted` accepts.
pub fn net_dev(
    text: &str,
    out: &mut Vec<Pair>,
    mut counted: impl FnMut(&str) -> bool,
) -> Result<(), Reason> {
    out.clear();
    for line in text.lines().skip(2) {
        let (name, rest) = line.split_once(':').ok_or(Reason::ReadError)?;
        let name = name.trim();
        if !counted(name) {
            continue;
        }
        let mut f = rest.split_ascii_whitespace();
        let rx = f.next().and_then(|v| v.parse().ok());
        let tx = f.nth(7).and_then(|v| v.parse().ok());
        let (Some(rx), Some(tx)) = (rx, tx) else {
            return Err(Reason::ReadError);
        };
        push(out, name, [rx, tx]);
    }
    some(out)
}

/// Fills one row per disk of `/proc/diskstats` that `counted` accepts. The kernel counts
/// sectors of 512 bytes there, whatever the disk's own sector size is.
pub fn diskstats(
    text: &str,
    out: &mut Vec<Pair>,
    mut counted: impl FnMut(&str) -> bool,
) -> Result<(), Reason> {
    out.clear();
    for line in text.lines() {
        let mut f = line.split_ascii_whitespace().skip(2);
        let name = f.next().ok_or(Reason::ReadError)?;
        if !counted(name) {
            continue;
        }
        let read = f.nth(2).and_then(|v| v.parse::<u64>().ok());
        let written = f.nth(3).and_then(|v| v.parse::<u64>().ok());
        let (Some(read), Some(written)) = (read, written) else {
            return Err(Reason::ReadError);
        };
        push(
            out,
            name,
            [read.saturating_mul(512), written.saturating_mul(512)],
        );
    }
    some(out)
}

fn push(out: &mut Vec<Pair>, name: &str, bytes: [u64; 2]) {
    if out.len() < DEVICES {
        let id = crate::fnv::hash(name.as_bytes());
        out.push(Pair { id, bytes });
    }
}

/// No hardware device, as in a container: there is nothing to count here, which is not 0.
fn some(out: &[Pair]) -> Result<(), Reason> {
    (!out.is_empty()).then_some(()).ok_or(Reason::Unsupported)
}

/// Name, CPU ticks and start of one `/proc/<pid>/stat`.
pub struct Process<'a> {
    pub comm: &'a [u8],
    pub ticks: u64,
    pub start: u64,
}

pub fn process(stat: &[u8]) -> Option<Process<'_>> {
    let open = stat.iter().position(|&b| b == b'(')?;
    // The name itself can hold a parenthesis.
    let close = stat.iter().rposition(|&b| b == b')')?;
    let comm = stat.get(open + 1..close)?;
    let rest = std::str::from_utf8(stat.get(close + 1..)?).ok()?;
    // After the name: state is field 3, utime 14, stime 15, starttime 22.
    let mut f = rest.split_ascii_whitespace();
    let user: u64 = f.nth(11)?.parse().ok()?;
    let system: u64 = f.next()?.parse().ok()?;
    let start = f.nth(6)?.parse().ok()?;
    Some(Process {
        comm,
        ticks: user.saturating_add(system),
        start,
    })
}
