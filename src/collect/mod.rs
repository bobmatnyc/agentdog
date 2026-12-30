//! Read-only host collectors: shared helpers plus one module per supported OS.
//!
//! Collectors only read; they never write, create or delete anything on the host.
// See #1

use std::ffi::CStr;
use std::io;
use std::mem::MaybeUninit;
use std::time::SystemTime;

use crate::health::{Measurement, Reason, Report, Value};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
pub(crate) mod macos;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("agentdog supports macOS and Linux only");

/// Collects a full health report for the running host.
pub fn collect() -> Report {
    #[cfg(target_os = "linux")]
    let (os, os_version, measurements) = ("linux", linux::os_version(), linux::measurements());
    #[cfg(target_os = "macos")]
    let (os, os_version, measurements) = ("macos", macos::os_version(), macos::measurements());
    Report {
        agentdog_version: env!("CARGO_PKG_VERSION"),
        os,
        os_version,
        arch: std::env::consts::ARCH,
        collected_at: SystemTime::now(),
        measurements,
    }
}

/// Maps an I/O error to a schema reason: absent source is unsupported.
pub(crate) fn reason_from_io(err: &io::Error) -> Reason {
    match err.kind() {
        io::ErrorKind::NotFound => Reason::Unsupported,
        io::ErrorKind::PermissionDenied => Reason::PermissionDenied,
        _ => Reason::ReadError,
    }
}

/// Reason for the most recent failed libc call, from `errno`.
pub(crate) fn last_os_reason() -> Reason {
    reason_from_io(&io::Error::last_os_error())
}

/// Reads a text source, mapping failure to a reason.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn read_text(path: &str) -> Result<String, Reason> {
    std::fs::read_to_string(path).map_err(|e| reason_from_io(&e))
}

/// Runs a read and stamps the time it completed.
pub(crate) fn observe<T>(
    read: impl FnOnce() -> Result<T, Reason>,
) -> (Result<T, Reason>, SystemTime) {
    let result = read();
    (result, SystemTime::now())
}

/// Widens any unsigned libc integer to u64 regardless of its per-platform width.
pub(crate) fn to_u64<T: Into<u64>>(v: T) -> u64 {
    v.into()
}

/// Logical CPUs online, from `sysconf(_SC_NPROCESSORS_ONLN)`.
pub(crate) fn cpu_count() -> Measurement {
    let (outcome, at) = observe(|| {
        // SAFETY: sysconf takes an integer selector and has no memory side effects.
        let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
        u64::try_from(n)
            .ok()
            .filter(|&n| n > 0)
            .map(Value::Int)
            .ok_or(Reason::ReadError)
    });
    Measurement::new(
        "cpu.logical_count",
        "count",
        "sysconf(_SC_NPROCESSORS_ONLN)",
        at,
        outcome,
    )
}

/// Root filesystem figures from `statvfs("/")`, in fragment-size units.
// The macOS collector does not read the inode fields (see macos.rs).
#[cfg_attr(target_os = "macos", allow(dead_code))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct RootFs {
    pub frsize: u64,
    pub blocks: u64,
    /// Free blocks, those kept for the administrator included.
    // #97: used space is the total less these.
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub favail: u64,
}

/// Calls `statvfs("/")`.
pub(crate) fn statvfs_root() -> Result<RootFs, Reason> {
    statvfs_at(c"/")
}

/// Calls `statvfs(path)`.
// #97: on macOS the collector reads the data volume.
pub(crate) fn statvfs_at(path: &CStr) -> Result<RootFs, Reason> {
    let mut buf = MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: the path is a valid NUL-terminated string and buf is writable for one statvfs.
    let rc = unsafe { libc::statvfs(path.as_ptr(), buf.as_mut_ptr()) };
    if rc != 0 {
        return Err(last_os_reason());
    }
    // SAFETY: statvfs returned 0, so it filled the whole struct (and it was zeroed before).
    let s = unsafe { buf.assume_init() };
    Ok(RootFs {
        frsize: to_u64(s.f_frsize),
        blocks: to_u64(s.f_blocks),
        bfree: to_u64(s.f_bfree),
        bavail: to_u64(s.f_bavail),
        files: to_u64(s.f_files),
        favail: to_u64(s.f_favail),
    })
}

/// Pushes root filesystem free and total bytes and returns the statvfs result and its time.
///
/// Free bytes count the blocks available to an unprivileged user (`f_bavail`).
pub(crate) fn root_fs_bytes(out: &mut Vec<Measurement>) -> (Result<RootFs, Reason>, SystemTime) {
    let (fs, at) = observe(statvfs_root);
    let bytes = |count: fn(&RootFs) -> u64| {
        fs.and_then(|f| f.frsize.checked_mul(count(&f)).ok_or(Reason::ReadError))
            .map(Value::Int)
    };
    out.push(Measurement::new(
        "fs.root.free_bytes",
        "bytes",
        "statvfs(/)",
        at,
        bytes(|f| f.bavail),
    ));
    out.push(Measurement::new(
        "fs.root.total_bytes",
        "bytes",
        "statvfs(/)",
        at,
        bytes(|f| f.blocks),
    ));
    (fs, at)
}

/// A measurement the platform cannot provide.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn unsupported(
    name: &'static str,
    unit: &'static str,
    source: &'static str,
) -> Measurement {
    Measurement::new(
        name,
        unit,
        source,
        SystemTime::now(),
        Err(Reason::Unsupported),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_errors_map_to_reasons() {
        let cases = [
            (io::ErrorKind::NotFound, Reason::Unsupported),
            (io::ErrorKind::PermissionDenied, Reason::PermissionDenied),
            (io::ErrorKind::InvalidData, Reason::ReadError),
            (io::ErrorKind::Interrupted, Reason::ReadError),
        ];
        for (kind, want) in cases {
            assert_eq!(
                reason_from_io(&io::Error::from(kind)),
                want,
                "kind={kind:?}"
            );
        }
    }

    #[test]
    fn missing_source_yields_unavailable_and_degraded_coverage() {
        let (outcome, at) =
            observe(|| read_text("/nonexistent-agentdog-fixture/meminfo").map(|_| Value::Int(0)));
        assert_eq!(outcome, Err(Reason::Unsupported));
        let mut report = collect();
        report.measurements.push(Measurement::new(
            "fixture.missing",
            "bytes",
            "fixture:/nonexistent",
            at,
            outcome,
        ));
        assert_eq!(report.coverage(), "degraded");
        assert!(report.unavailable().contains(&"fixture.missing"));
        let json = report.to_json();
        assert!(
            json.contains("{\"name\":\"fixture.missing\",\"value\":null,"),
            "{json}"
        );
    }

    #[test]
    fn collect_reports_every_schema_measurement() {
        let report = collect();
        let names: Vec<&str> = report.measurements.iter().map(|m| m.name).collect();
        let want = [
            "cpu.logical_count",
            "load.avg_1m",
            "load.avg_5m",
            "load.avg_15m",
            "memory.total_bytes",
            "memory.available_bytes",
            "swap.total_bytes",
            "swap.used_bytes",
            "memory.pressure",
            "cpu.pressure",
            "io.pressure",
            "fs.root.free_bytes",
            "fs.root.total_bytes",
            "fs.root.inodes_free",
            "fs.root.inodes_total",
            "uptime_seconds",
        ];
        assert_eq!(names, want);
        assert_eq!(report.exit_code(), 0, "{}", report.to_text());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cpu_pressure_is_unsupported_on_macos() {
        let report = collect();
        for name in ["cpu.pressure", "io.pressure"] {
            let m = report
                .measurements
                .iter()
                .find(|m| m.name == name)
                .expect(name);
            assert_eq!(m.outcome, Err(Reason::Unsupported), "{name}");
        }
    }
}
