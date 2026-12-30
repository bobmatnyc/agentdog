//! The Linux reader: `/proc`, `/sys`, `statvfs`; no child process.
// See #97

use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use super::apps::Apps;
use super::parse;
use super::raw::{Clock, Raw};
use crate::collect::{reason_from_io, statvfs_root};
use crate::health::Reason;
use crate::parse::{parse_loadavg, parse_meminfo};

/// CPU ticks in `/proc/stat` are 64 bits wide.
pub const TICK_BITS: u32 = 64;

pub struct Host {
    text: Vec<u8>,
    path: String,
    /// Nanoseconds per clock tick of `/proc/<pid>/stat`.
    tick_ns: u64,
}

impl Host {
    pub fn new() -> Host {
        // SAFETY: sysconf takes an integer selector and has no memory side effects.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let hz = u64::try_from(hz).ok().filter(|&h| h > 0).unwrap_or(100);
        Host {
            text: Vec::with_capacity(16 * 1024),
            path: String::with_capacity(64),
            tick_ns: 1_000_000_000 / hz,
        }
    }

    pub fn read(&mut self, out: &mut Raw, apps: &mut Apps) {
        out.clock = clock();
        out.cpu = text(&mut self.text, "/proc/stat").and_then(|t| parse::cpu(t, &mut out.ticks));
        out.load = text(&mut self.text, "/proc/loadavg")
            .and_then(|t| parse_loadavg(t).ok_or(Reason::ReadError));
        out.memory = text(&mut self.text, "/proc/meminfo").and_then(|t| {
            let m = parse_meminfo(t);
            let total = m.total.filter(|&t| t > 0).ok_or(Reason::ReadError)?;
            Ok([total, m.available.ok_or(Reason::ReadError)?.min(total)])
        });
        out.uptime = text(&mut self.text, "/proc/uptime").and_then(|t| {
            crate::parse::parse_uptime(t)
                .map(|s| s as f64)
                .ok_or(Reason::ReadError)
        });
        // A bridge, tunnel, container link, bond or VLAN carries bytes that a hardware
        // link also carries. Only a hardware link has a `device` entry, so each byte is
        // counted once. The loopback has none either.
        out.net = text(&mut self.text, "/proc/net/dev").and_then(|t| {
            parse::net_dev(t, &mut out.nics, |name| {
                hardware("/sys/class/net", name, &mut self.path)
            })
        });
        // The same rule leaves out loop, zram, device-mapper and RAID devices, whose bytes
        // the disks below them count, and partitions, which are not in `/sys/block`.
        out.io = text(&mut self.text, "/proc/diskstats").and_then(|t| {
            parse::diskstats(t, &mut out.disks, |name| {
                hardware("/sys/block", name, &mut self.path)
            })
        });
        out.volume = statvfs_root().and_then(|f| {
            let bytes = |blocks: u64| f.frsize.checked_mul(blocks).ok_or(Reason::ReadError);
            Ok([bytes(f.blocks.saturating_sub(f.bfree))?, bytes(f.bavail)?])
        });
        // The common drivers give no figure without extra rights or a library.
        out.gpu = Err(Reason::Unsupported);
        self.processes(apps);
    }

    fn processes(&mut self, apps: &mut Apps) {
        apps.begin();
        let Ok(list) = std::fs::read_dir("/proc") else {
            return;
        };
        for entry in list.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
                continue;
            };
            self.path.clear();
            let _ = write!(self.path, "/proc/{pid}/stat");
            // A process that ended since the listing is not a failure.
            if bytes(&mut self.text, &self.path).is_err() {
                continue;
            }
            if let Some(p) = parse::process(&self.text) {
                let used = p.ticks.saturating_mul(self.tick_ns);
                apps.see(pid, p.start, used, p.comm, || None);
            }
        }
    }
}

fn hardware(root: &str, name: &str, path: &mut String) -> bool {
    path.clear();
    let _ = write!(path, "{root}/{name}/device");
    Path::new(path.as_str()).exists()
}

fn bytes(buf: &mut Vec<u8>, path: &str) -> Result<(), Reason> {
    buf.clear();
    let mut f = File::open(path).map_err(|e| reason_from_io(&e))?;
    // The bound keeps a surprising file from growing the buffer.
    (&mut f)
        .take(4 * 1024 * 1024)
        .read_to_end(buf)
        .map_err(|e| reason_from_io(&e))?;
    Ok(())
}

fn text<'a>(buf: &'a mut Vec<u8>, path: &str) -> Result<&'a str, Reason> {
    bytes(buf, path)?;
    std::str::from_utf8(buf).map_err(|_| Reason::ReadError)
}

pub fn clock() -> Clock {
    Clock {
        at: super::seconds(libc::CLOCK_BOOTTIME),
        awake: super::seconds(libc::CLOCK_MONOTONIC),
    }
}
