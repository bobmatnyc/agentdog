//! The real process table, read-only: macOS libproc and sysctl, Linux `/proc`.
//!
//! Why: the watchdog grades footprint, not RSS or VSZ: RSS understates a compressed
//! process up to 5x and VSZ is never graded.
//! What: [`SystemProcs`] returns one [`Snapshot`]. Host RAM, swap and pressure come from
//! the health collector (`crate::collect`). Footprint is macOS `ri_phys_footprint`
//! (`proc_pid_rusage`) and Linux PSS plus swap (`smaps_rollup`); on Linux, a process
//! whose RSS plus swap (an upper bound of PSS plus swap) is below `prefilter` reports
//! that bound instead, so the costly read runs only where a limit can be reached. A
//! read the OS refuses (another user's process), a kernel thread and a zombie are
//! `readable = false`: no reading at all. Nothing is
//! written and no process is signalled.
//! #91: a look is cheap. Every process gives its pid, parent, start time, short name and
//! footprint. Path, arguments, folder and cgroup cost about four times as much, so they
//! are read only for a process whose footprint or peak reaches `prefilter` ([`is_large`]),
//! at once, and after the pass for that process's ancestors ([`fill_ancestors`]), whose
//! names the protection rules need. A large process that exits before its details are
//! read has no path or cgroup, and `exe_unknown` or `cgroup_unknown` then holds it. When
//! an ancestor of a large process exits during the look, or its arguments cannot be
//! read, `ancestor_unknown` holds the large process.
//! `the_cost_of_a_look` prints the CPU time of both kinds of look.
//! Test: `a_look_skips_the_details_of_small_processes`,
//! `ancestors_of_a_large_process_have_details`, `an_unreadable_ancestor_holds_the_process`,
//! `a_readable_chain_is_not_held`, `parse_procargs_reads_argv`,
//! `parse_linux_stat_reads_ppid_and_start`, `parse_linux_status_and_rollup`.

use std::collections::HashMap;

use super::{Host, Os, Proc, ProcSource, Snapshot, now_secs};
use crate::health::Value;

/// The live OS process table.
pub struct SystemProcs;

/// Host totals and pressure from the health collector.
fn host() -> Host {
    let report = crate::collect::collect();
    let get = |name: &str| {
        report
            .measurements
            .iter()
            .find(|m| m.name == name)
            .and_then(|m| m.outcome.ok())
    };
    let int = |v: Option<Value>| match v {
        Some(Value::Int(i)) => Some(i),
        _ => None,
    };
    let pressure_raw = match get("memory.pressure") {
        Some(Value::Int(i)) => Some(i as f64),
        Some(Value::Float(f)) => Some(f),
        None => None,
    };
    Host {
        ram: int(get("memory.total_bytes")),
        swap: int(get("swap.total_bytes")),
        pressure_raw,
    }
}

impl ProcSource for SystemProcs {
    fn snapshot(&mut self, prefilter: u64) -> Result<Snapshot, String> {
        #[cfg(target_os = "macos")]
        let (os, procs) = (Os::Macos, macos::procs(prefilter));
        #[cfg(target_os = "linux")]
        let (os, procs) = (Os::Linux, linux::procs(prefilter));
        if procs.is_empty() {
            return Err("process table unreadable".to_string());
        }
        // SAFETY: getuid has no failure mode and touches no memory.
        let own_uid = unsafe { libc::getuid() };
        Ok(Snapshot {
            os,
            at: now_secs(),
            host: host(),
            procs,
            own_pid: std::process::id() as i32,
            own_uid,
        })
    }
}

/// #91: true when `p` can reach a limit or a mark, so its details are read. With
/// `prefilter` 0 every process is large.
fn is_large(p: &Proc, prefilter: u64) -> bool {
    p.footprint.max(p.peak).unwrap_or(0) >= prefilter
}

/// #91: calls `read` once on each ancestor of a large process that is not large itself,
/// and sets `parent_unread` below each one that could not be read. The arguments decide:
/// they are gone when a process has exited (empty for a Linux zombie), and with the short
/// name they give the rules every name. A path alone can be unreadable for good, as that
/// of another user's process is on Linux. `lost` says whether a parent that is not in
/// `procs` was lost during the look; false for another user's process on macOS.
pub(super) fn fill_ancestors(
    procs: &mut [Proc],
    prefilter: u64,
    mut read: impl FnMut(&mut Proc),
    lost: impl Fn(i32) -> bool,
) {
    let at: HashMap<i32, usize> = procs.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
    let mut done: Vec<bool> = procs.iter().map(|p| is_large(p, prefilter)).collect();
    let large: Vec<usize> = (0..procs.len()).filter(|&i| done[i]).collect();
    for i in large {
        let mut child = i;
        loop {
            let ppid = procs[child].ppid;
            let Some(&j) = at.get(&ppid) else {
                procs[child].parent_unread = ppid > 1 && lost(ppid);
                break;
            };
            let was_done = std::mem::replace(&mut done[j], true);
            if !was_done {
                read(&mut procs[j]);
            }
            procs[child].parent_unread = procs[j].argv.as_ref().is_none_or(Vec::is_empty);
            // One already done has its own walk, or was reached by one; a cycle ends here.
            if was_done {
                break;
            }
            child = j;
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
pub(super) use macos::lost;

/// Parses a `KERN_PROCARGS2` buffer: argc, the exec path, NUL padding, then argv.
#[cfg(any(test, target_os = "macos"))]
pub fn parse_procargs(buf: &[u8]) -> Option<Vec<String>> {
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    let argc = usize::try_from(argc).ok().filter(|&n| n <= 4096)?;
    let mut rest = &buf[4..];
    let path_end = rest.iter().position(|&b| b == 0)?;
    rest = &rest[path_end..];
    let first = rest.iter().position(|&b| b != 0)?;
    rest = &rest[first..];
    let mut argv = Vec::with_capacity(argc);
    for word in rest.split(|&b| b == 0).take(argc) {
        argv.push(String::from_utf8_lossy(word).into_owned());
    }
    (argv.len() == argc).then_some(argv)
}

/// `(comm, ppid, start ticks)` from `/proc/<pid>/stat`.
#[cfg(any(test, target_os = "linux"))]
pub fn parse_linux_stat(text: &str) -> Option<(String, i32, u64)> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let comm = text.get(open + 1..close)?.to_string();
    // Fields after the comm start at field 3 (state); ppid is field 4, starttime 22.
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    let ppid = rest.get(1)?.parse().ok()?;
    let start = rest.get(19)?.parse().ok()?;
    Some((comm, ppid, start))
}

/// `(real uid, RSS + swap bytes)` from `/proc/<pid>/status`; the bytes are `None` for a
/// kernel thread or a malformed line.
#[cfg(any(test, target_os = "linux"))]
pub fn parse_linux_status(text: &str) -> (Option<u32>, Option<u64>) {
    let mut uid = None;
    let (mut rss, mut swap) = (None, None);
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Uid:") {
            uid = v.split_whitespace().next().and_then(|u| u.parse().ok());
        } else if let Some(v) = line.strip_prefix("VmRSS:") {
            rss = kib(v);
        } else if let Some(v) = line.strip_prefix("VmSwap:") {
            swap = kib(v);
        }
    }
    let bytes = match (rss, swap) {
        (Some(r), Some(s)) => r.checked_add(s),
        _ => None,
    };
    (uid, bytes)
}

/// PSS plus swapped PSS (or swap) in bytes from `/proc/<pid>/smaps_rollup`.
#[cfg(any(test, target_os = "linux"))]
pub fn parse_linux_rollup(text: &str) -> Option<u64> {
    let (mut pss, mut swap_pss, mut swap) = (None, None, None);
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Pss:") {
            pss = kib(v);
        } else if let Some(v) = line.strip_prefix("SwapPss:") {
            swap_pss = kib(v);
        } else if let Some(v) = line.strip_prefix("Swap:") {
            swap = kib(v);
        }
    }
    pss?.checked_add(swap_pss.or(swap)?)
}

/// `"  1234 kB"` -> bytes; anything else (a negative number included) is `None`.
#[cfg(any(test, target_os = "linux"))]
fn kib(v: &str) -> Option<u64> {
    let mut it = v.split_whitespace();
    let n: u64 = it.next()?.parse().ok()?;
    (it.next() == Some("kB")).then_some(())?;
    n.checked_mul(1024)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::ErrorKind;

    use super::super::Proc;
    use super::{
        fill_ancestors, is_large, parse_linux_rollup, parse_linux_stat, parse_linux_status,
    };

    fn read(pid: i32, name: &str) -> std::io::Result<String> {
        std::fs::read_to_string(format!("/proc/{pid}/{name}"))
    }

    fn link(pid: i32, name: &str) -> Option<String> {
        std::fs::read_link(format!("/proc/{pid}/{name}"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    fn one(pid: i32, prefilter: u64) -> Option<Proc> {
        let (comm, ppid, start) = parse_linux_stat(&read(pid, "stat").ok()?)?;
        let (uid, upper) = parse_linux_status(&read(pid, "status").ok()?);
        let uid = uid?;
        let (footprint, readable) = match upper {
            // A kernel thread or a zombie has no memory to read: no reading at all.
            None => (None, false),
            Some(u) if u < prefilter => (Some(u), true),
            Some(_) => match read(pid, "smaps_rollup") {
                Ok(t) => (parse_linux_rollup(&t), true),
                Err(e) if e.kind() == ErrorKind::PermissionDenied => (None, false),
                // A process that exited since the listing is skipped.
                Err(e) if e.kind() == ErrorKind::NotFound => return None,
                Err(_) => (None, true),
            },
        };
        let mut p = Proc {
            pid,
            ppid,
            uid,
            start: Some(start),
            comm,
            footprint,
            readable,
            ..Proc::default()
        };
        if is_large(&p, prefilter) {
            details(&mut p);
        }
        Some(p)
    }

    /// Arguments, cgroup, path and folder.
    fn details(p: &mut Proc) {
        let pid = p.pid;
        p.argv = std::fs::read(format!("/proc/{pid}/cmdline")).ok().map(|b| {
            b.split(|&c| c == 0)
                .filter(|w| !w.is_empty())
                .map(|w| String::from_utf8_lossy(w).into_owned())
                .collect::<Vec<_>>()
        });
        p.cgroup = read(pid, "cgroup").ok().map(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("0::"))
                .map_or_else(|| t.trim().to_string(), str::to_string)
        });
        p.exe = link(pid, "exe");
        p.cwd = link(pid, "cwd");
    }

    pub fn procs(prefilter: u64) -> Vec<Proc> {
        let Ok(rd) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut out: Vec<Proc> = rd
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
            .filter_map(|pid| one(pid, prefilter))
            .collect();
        // Every process is listed here, so a parent that is missing has exited.
        fill_ancestors(&mut out, prefilter, details, |_| true);
        out
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::c_int;
    use std::mem::{size_of, zeroed};
    use std::ptr;

    use super::super::Proc;
    use super::{fill_ancestors, is_large, parse_procargs};

    /// `PROC_PIDVNODEPATHINFO` and its struct: two `vnode_info_path` (152-byte
    /// `vnode_info` plus a 1024-byte path), 2352 bytes in all.
    const PROC_PIDVNODEPATHINFO: c_int = 9;
    /// Only `cdir_path` is read; the rest is layout the kernel fills.
    #[allow(dead_code)]
    #[repr(C)]
    struct VnodePathInfo {
        cdir_info: [u8; 152],
        cdir_path: [u8; 1024],
        rdir_info: [u8; 152],
        rdir_path: [u8; 1024],
    }
    /// `PROC_PIDPATHINFO_MAXSIZE` (4 * MAXPATHLEN).
    const PATH_MAX: usize = 4096;
    /// `kern.argmax` on current macOS.
    const ARGS_MAX: usize = 1024 * 1024;

    fn c_text(b: &[u8]) -> String {
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).into_owned()
    }

    fn pids() -> Vec<i32> {
        // SAFETY: a null buffer asks only for the count.
        let n = unsafe { libc::proc_listallpids(ptr::null_mut(), 0) };
        let Ok(n) = usize::try_from(n) else {
            return Vec::new();
        };
        let mut buf = vec![0i32; n + 64];
        let bytes = c_int::try_from(buf.len() * size_of::<i32>()).unwrap_or(c_int::MAX);
        // SAFETY: buf is writable for `bytes` bytes.
        let got = unsafe { libc::proc_listallpids(buf.as_mut_ptr().cast(), bytes) };
        buf.truncate(usize::try_from(got).unwrap_or(0).min(n + 64));
        buf.retain(|&p| p > 0);
        buf
    }

    fn exe(pid: i32) -> Option<String> {
        let mut buf = vec![0u8; PATH_MAX];
        let len = u32::try_from(buf.len()).ok()?;
        // SAFETY: buf is writable for `len` bytes.
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), len) };
        let n = usize::try_from(n).ok().filter(|&n| n > 0)?;
        Some(String::from_utf8_lossy(&buf[..n.min(buf.len())]).into_owned())
    }

    fn cwd(pid: i32) -> Option<String> {
        // SAFETY: a zeroed byte struct is valid.
        let mut info: VnodePathInfo = unsafe { zeroed() };
        let size = c_int::try_from(size_of::<VnodePathInfo>()).ok()?;
        let out = (&raw mut info).cast();
        // SAFETY: info is writable for `size` bytes.
        let rc = unsafe { libc::proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, out, size) };
        (rc == size).then(|| c_text(&info.cdir_path))
    }

    fn argv(pid: i32, buf: &mut Vec<u8>) -> Option<Vec<String>> {
        // #91: most looks read no arguments, so the buffer is made on first use.
        if buf.is_empty() {
            *buf = vec![0u8; ARGS_MAX];
        }
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let mut len: libc::size_t = buf.len();
        // SAFETY: mib names 3 integers; buf is writable for len bytes; no new value.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast(),
                &mut len,
                ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return None;
        }
        parse_procargs(&buf[..len.min(buf.len())])
    }

    /// `(footprint, peak, readable)` from `proc_pid_rusage`.
    fn footprint(pid: i32) -> (Option<u64>, Option<u64>, bool) {
        // SAFETY: a zeroed integer struct is valid.
        let mut ri: libc::rusage_info_v4 = unsafe { zeroed() };
        let out = (&raw mut ri).cast();
        // SAFETY: ri is the struct for flavor RUSAGE_INFO_V4.
        let rc = unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, out) };
        if rc == 0 {
            // #91: the peak comes with the same call.
            let peak = Some(ri.ri_lifetime_max_phys_footprint);
            return (Some(ri.ri_phys_footprint), peak, true);
        }
        let errno = std::io::Error::last_os_error().raw_os_error();
        (None, None, errno != Some(libc::EPERM))
    }

    /// Path, arguments and folder.
    fn details(p: &mut Proc, args: &mut Vec<u8>) {
        p.exe = exe(p.pid);
        p.argv = argv(p.pid, args);
        p.cwd = cwd(p.pid);
    }

    /// Parent, uid, start time and short name.
    fn bsdinfo(pid: i32) -> Option<libc::proc_bsdinfo> {
        // SAFETY: a zeroed integer struct is valid.
        let mut bsd: libc::proc_bsdinfo = unsafe { zeroed() };
        let size = c_int::try_from(size_of::<libc::proc_bsdinfo>()).ok()?;
        let out = (&raw mut bsd).cast();
        // SAFETY: bsd is writable for `size` bytes.
        let rc = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, out, size) };
        (rc == size).then_some(bsd)
    }

    /// #91: why the look has no entry for `pid`: false when the system refuses the read,
    /// as it always does for another user's process; true when it exited or failed.
    pub fn lost(pid: i32) -> bool {
        bsdinfo(pid).is_some()
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
    }

    fn one(pid: i32, prefilter: u64, args: &mut Vec<u8>) -> Option<Proc> {
        let bsd = bsdinfo(pid)?;
        let comm: Vec<u8> = bsd.pbi_comm.iter().map(|&c| c as u8).collect();
        let start = bsd
            .pbi_start_tvsec
            .checked_mul(1_000_000)
            .and_then(|s| s.checked_add(bsd.pbi_start_tvusec));
        let (footprint, peak, readable) = footprint(pid);
        let mut p = Proc {
            pid,
            ppid: i32::try_from(bsd.pbi_ppid).unwrap_or(0),
            uid: bsd.pbi_uid,
            start,
            comm: c_text(&comm),
            footprint,
            peak,
            readable,
            ..Proc::default()
        };
        if is_large(&p, prefilter) {
            details(&mut p, args);
        }
        Some(p)
    }

    pub fn procs(prefilter: u64) -> Vec<Proc> {
        let mut args = Vec::new();
        let mut out: Vec<Proc> = pids()
            .into_iter()
            .filter_map(|p| one(p, prefilter, &mut args))
            .collect();
        fill_ancestors(&mut out, prefilter, |p| details(p, &mut args), lost);
        out
    }
}
