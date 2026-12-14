//! Linux collector: /proc, /etc/os-release, uname and statvfs, read-only.
// See #1

use std::mem::MaybeUninit;

use super::{RootFs, cpu_count, observe, read_text, root_fs_bytes};
use crate::health::{Measurement, Reason, Value};
use crate::parse::{
    MemInfo, parse_loadavg, parse_meminfo, parse_os_release, parse_psi_some_avg10, parse_uptime,
};

const MEMINFO: &str = "linux:/proc/meminfo";
const LOADAVG: &str = "linux:/proc/loadavg";
const STATVFS: &str = "statvfs(/)";

/// Picks one field out of parsed meminfo.
type MemField = fn(&MemInfo) -> Option<u64>;
/// Picks one inode count out of a statvfs result.
type FsField = fn(&RootFs) -> u64;

/// Distribution name from `/etc/os-release` plus the kernel release from `uname`.
pub fn os_version() -> String {
    let distro = read_text("/etc/os-release")
        .ok()
        .and_then(|t| parse_os_release(&t));
    match (distro, kernel_release()) {
        (Some(d), Some(k)) => format!("{d} (kernel {k})"),
        (Some(d), None) => d,
        (None, Some(k)) => format!("kernel {k}"),
        (None, None) => "unknown".to_string(),
    }
}

/// Kernel release string from `uname(2)`.
fn kernel_release() -> Option<String> {
    let mut uts = MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: uts is writable for one utsname.
    if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: uname returned 0, so the struct is filled (and was zeroed before).
    let uts = unsafe { uts.assume_init() };
    let bytes: Vec<u8> = uts
        .release
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| u8::from_ne_bytes(c.to_ne_bytes()))
        .collect();
    String::from_utf8(bytes).ok().filter(|s| !s.is_empty())
}

/// Swap in use: total minus free, when both are known.
fn swap_used(m: &MemInfo) -> Option<u64> {
    m.swap_total?.checked_sub(m.swap_free?)
}

/// Collects every schema measurement in schema order.
pub fn measurements() -> Vec<Measurement> {
    let mut out = vec![cpu_count()];

    let (load, at) = observe(|| {
        let text = read_text("/proc/loadavg")?;
        parse_loadavg(&text).ok_or(Reason::ReadError)
    });
    let load_names = ["load.avg_1m", "load.avg_5m", "load.avg_15m"];
    for (i, name) in load_names.into_iter().enumerate() {
        let value = load.map(|l| Value::Float(l[i]));
        out.push(Measurement::new(name, "count", LOADAVG, at, value));
    }

    let (mem, at) = observe(|| read_text("/proc/meminfo").map(|t| parse_meminfo(&t)));
    let field = |get: MemField| {
        mem.and_then(|m| get(&m).ok_or(Reason::ReadError))
            .map(Value::Int)
    };
    let mem_fields: [(&'static str, MemField); 4] = [
        ("memory.total_bytes", |m| m.total),
        ("memory.available_bytes", |m| m.available),
        ("swap.total_bytes", |m| m.swap_total),
        ("swap.used_bytes", swap_used),
    ];
    for (name, get) in mem_fields {
        out.push(Measurement::new(name, "bytes", MEMINFO, at, field(get)));
    }

    let psi = [
        (
            "memory.pressure",
            "/proc/pressure/memory",
            "linux:/proc/pressure/memory",
        ),
        (
            "cpu.pressure",
            "/proc/pressure/cpu",
            "linux:/proc/pressure/cpu",
        ),
        (
            "io.pressure",
            "/proc/pressure/io",
            "linux:/proc/pressure/io",
        ),
    ];
    for (name, path, source) in psi {
        let (value, at) = observe(|| {
            let text = read_text(path)?;
            parse_psi_some_avg10(&text)
                .map(Value::Float)
                .ok_or(Reason::ReadError)
        });
        out.push(Measurement::new(name, "percent", source, at, value));
    }

    let (fs, at) = root_fs_bytes(&mut out);
    // Some filesystems (btrfs, for one) allocate inodes dynamically and report a zero
    // total; inode counts are not meaningful there.
    let inodes = |get: FsField| match fs {
        Ok(f) if f.files == 0 => Err(Reason::Unsupported),
        Ok(f) => Ok(Value::Int(get(&f))),
        Err(r) => Err(r),
    };
    let inode_fields: [(&'static str, FsField); 2] = [
        ("fs.root.inodes_free", |f| f.favail),
        ("fs.root.inodes_total", |f| f.files),
    ];
    for (name, get) in inode_fields {
        out.push(Measurement::new(name, "count", STATVFS, at, inodes(get)));
    }

    let (uptime, at) = observe(|| {
        let text = read_text("/proc/uptime")?;
        parse_uptime(&text).map(Value::Int).ok_or(Reason::ReadError)
    });
    out.push(Measurement::new(
        "uptime_seconds",
        "seconds",
        "linux:/proc/uptime",
        at,
        uptime,
    ));
    out
}
