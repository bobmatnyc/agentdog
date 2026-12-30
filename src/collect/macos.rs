//! macOS collector: sysctl, host_statistics64, getloadavg and statvfs, read-only.
// See #1

use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{cpu_count, last_os_reason, observe, root_fs_bytes, unsupported};
use crate::health::{Measurement, Reason, Value};
use crate::parse::{decode_c_string, decode_timeval_secs, decode_uint, decode_xsw_usage};

const SWAPUSAGE: &str = "macos:sysctl vm.swapusage";

/// Reads a sysctl value by name into a byte buffer; never sets a value.
pub(crate) fn sysctl(name: &CStr) -> Result<Vec<u8>, Reason> {
    let mut len: libc::size_t = 0;
    // SAFETY: a null old-value pointer asks only for the size; no new value is passed.
    let rc =
        unsafe { libc::sysctlbyname(name.as_ptr(), ptr::null_mut(), &mut len, ptr::null_mut(), 0) };
    if rc != 0 {
        return Err(last_os_reason());
    }
    let mut buf = vec![0u8; len];
    // SAFETY: buf is writable for len bytes; no new value is passed.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(last_os_reason());
    }
    buf.truncate(len);
    Ok(buf)
}

/// Product version such as "15.1", from `kern.osproductversion`.
pub fn os_version() -> String {
    sysctl(c"kern.osproductversion")
        .ok()
        .and_then(|b| decode_c_string(&b))
        .unwrap_or_else(|| "unknown".to_string())
}

/// 1, 5 and 15 minute load averages from `getloadavg(3)`.
pub(crate) fn load_averages() -> Result<[f64; 3], Reason> {
    let mut avg = [0f64; 3];
    // SAFETY: avg is writable for the 3 doubles requested.
    let n = unsafe { libc::getloadavg(avg.as_mut_ptr(), 3) };
    if n == 3 && avg.iter().all(|v| v.is_finite()) {
        Ok(avg)
    } else {
        Err(Reason::ReadError)
    }
}

/// Available memory: free plus inactive pages from `host_statistics64`, times the page size.
fn available_memory() -> Result<u64, Reason> {
    available_memory_on(host_port())
}

/// The host port. Each call adds a reference to it, so a loop asks once and keeps it.
// libc marks mach_host_self deprecated in favour of the mach2 crate, which this project
// does not take as a dependency; the Mach call itself is stable.
#[allow(deprecated)]
pub(crate) fn host_port() -> libc::mach_port_t {
    // SAFETY: returns a send right to the host port and touches no caller memory.
    unsafe { libc::mach_host_self() }
}

/// [`available_memory`] with the host port given.
// #97: the collector reads this every 5 s for weeks.
pub(crate) fn available_memory_on(host: libc::mach_port_t) -> Result<u64, Reason> {
    // SAFETY: sysconf takes an integer selector and has no memory side effects.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page = u64::try_from(page)
        .ok()
        .filter(|&p| p > 0)
        .ok_or(Reason::ReadError)?;
    let mut stats = MaybeUninit::<libc::vm_statistics64>::zeroed();
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: stats is writable for `count` integer_t words, the size the kernel is told.
    let kr = unsafe {
        libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            stats.as_mut_ptr().cast(),
            &mut count,
        )
    };
    if kr != libc::KERN_SUCCESS {
        return Err(Reason::ReadError);
    }
    // SAFETY: the struct was zeroed and the kernel filled its leading `count` words.
    let stats = unsafe { stats.assume_init() };
    let pages = u64::from(stats.free_count) + u64::from(stats.inactive_count);
    pages.checked_mul(page).ok_or(Reason::ReadError)
}

/// Seconds since boot, from `kern.boottime` and the current time.
pub(crate) fn uptime_seconds() -> Result<u64, Reason> {
    let buf = sysctl(c"kern.boottime")?;
    let boot = decode_timeval_secs(&buf).ok_or(Reason::ReadError)?;
    let boot = u64::try_from(boot).map_err(|_| Reason::ReadError)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Reason::ReadError)?
        .as_secs();
    now.checked_sub(boot).ok_or(Reason::ReadError)
}

/// Reads a sysctl integer as a measurement value.
fn sysctl_uint(name: &CStr) -> Result<Value, Reason> {
    let buf = sysctl(name)?;
    decode_uint(&buf).map(Value::Int).ok_or(Reason::ReadError)
}

/// Collects every schema measurement in schema order.
pub fn measurements() -> Vec<Measurement> {
    let mut out = vec![cpu_count()];

    let (load, at) = observe(load_averages);
    let load_names = ["load.avg_1m", "load.avg_5m", "load.avg_15m"];
    for (i, name) in load_names.into_iter().enumerate() {
        let value = load.map(|l| Value::Float(l[i]));
        out.push(Measurement::new(
            name,
            "count",
            "macos:getloadavg",
            at,
            value,
        ));
    }

    let (total, at) = observe(|| sysctl_uint(c"hw.memsize"));
    out.push(Measurement::new(
        "memory.total_bytes",
        "bytes",
        "macos:sysctl hw.memsize",
        at,
        total,
    ));
    let (available, at) = observe(|| available_memory().map(Value::Int));
    out.push(Measurement::new(
        "memory.available_bytes",
        "bytes",
        "macos:host_statistics64",
        at,
        available,
    ));

    let (swap, at) = observe(|| {
        let buf = sysctl(c"vm.swapusage")?;
        decode_xsw_usage(&buf).ok_or(Reason::ReadError)
    });
    let swap_total = swap.map(|s| Value::Int(s.total));
    let swap_used = swap.map(|s| Value::Int(s.used));
    out.push(Measurement::new(
        "swap.total_bytes",
        "bytes",
        SWAPUSAGE,
        at,
        swap_total,
    ));
    out.push(Measurement::new(
        "swap.used_bytes",
        "bytes",
        SWAPUSAGE,
        at,
        swap_used,
    ));

    // Level: 1 normal, 2 warn, 4 critical.
    let (pressure, at) = observe(|| sysctl_uint(c"kern.memorystatus_vm_pressure_level"));
    out.push(Measurement::new(
        "memory.pressure",
        "level",
        "macos:sysctl kern.memorystatus_vm_pressure_level",
        at,
        pressure,
    ));
    // macOS has no pressure stall information for CPU or I/O.
    out.push(unsupported("cpu.pressure", "percent", "macos:none"));
    out.push(unsupported("io.pressure", "percent", "macos:none"));

    let _ = root_fs_bytes(&mut out);
    // APFS volumes share one container and allocate inodes on demand, so statvfs inode
    // counts do not describe real headroom.
    out.push(unsupported("fs.root.inodes_free", "count", "statvfs(/)"));
    out.push(unsupported("fs.root.inodes_total", "count", "statvfs(/)"));

    let (uptime, at) = observe(|| uptime_seconds().map(Value::Int));
    out.push(Measurement::new(
        "uptime_seconds",
        "seconds",
        "macos:sysctl kern.boottime",
        at,
        uptime,
    ));
    out
}
