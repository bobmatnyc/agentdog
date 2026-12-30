//! The macOS reader: Mach, `sysctl`, libproc and IOKit calls; no child process.
// See #97

use std::ffi::{c_int, c_void};
use std::mem::{size_of, zeroed};
use std::ptr;

use super::apps::Apps;
use super::iokit::Registry;
use super::raw::{CORES, Clock, DEVICES, Pair, Raw, Ticks};
use crate::collect::{last_os_reason, macos, statvfs_at};
use crate::health::Reason;
use crate::parse::decode_uint;

/// The kernel hands out CPU ticks cut to 32 bits.
pub const TICK_BITS: u32 = 32;
/// Most interface numbers asked for.
const INTERFACES: c_int = 4096;

pub struct Host {
    port: libc::mach_port_t,
    registry: Registry,
    pids: Vec<i32>,
    /// Nanoseconds per unit of a process's CPU time, as a fraction.
    timebase: Option<(u64, u64)>,
}

impl Host {
    pub fn new() -> Host {
        Host {
            port: macos::host_port(),
            registry: Registry::new(),
            pids: Vec::new(),
            timebase: timebase(),
        }
    }

    pub fn read(&mut self, out: &mut Raw, apps: &mut Apps) {
        out.clock = clock();
        out.cpu = ticks(self.port, &mut out.ticks);
        out.load = macos::load_averages();
        out.memory = memory(self.port);
        out.uptime = macos::uptime_seconds().map(|s| s as f64);
        out.net = network(&mut out.nics);
        out.io = self.registry.disks(&mut out.disks);
        // The root is a small sealed system volume; the user's files are on this one.
        out.volume = statvfs_at(c"/System/Volumes/Data").and_then(|f| {
            // The volumes of one container share its space; this is the use of them all.
            let used = f.blocks.saturating_sub(f.bfree);
            let bytes = |blocks: u64| f.frsize.checked_mul(blocks).ok_or(Reason::ReadError);
            Ok([bytes(used)?, bytes(f.bavail)?])
        });
        out.gpu = self.registry.gpu();
        self.processes(apps);
    }

    fn processes(&mut self, apps: &mut Apps) {
        apps.begin();
        let Some((numer, denom)) = self.timebase else {
            return;
        };
        self.list();
        for &pid in &self.pids {
            // Another user's process is refused here. Its time is in the total only.
            let Some(usage) = usage(pid) else {
                continue;
            };
            let units = u128::from(usage.ri_user_time) + u128::from(usage.ri_system_time);
            let ns = units * u128::from(numer) / u128::from(denom);
            let used = u64::try_from(ns).unwrap_or(u64::MAX);
            let start = usage.ri_proc_start_abstime;
            let comm = if apps.wants_name(pid, start, used) {
                short_name(pid)
            } else {
                Vec::new()
            };
            apps.see(pid, start, used, &comm, || whole_name(pid, &comm));
        }
    }

    fn list(&mut self) {
        // SAFETY: a null buffer asks only for the count.
        let n = unsafe { libc::proc_listallpids(ptr::null_mut(), 0) };
        let n = usize::try_from(n).unwrap_or(0) + 64;
        self.pids.clear();
        self.pids.resize(n, 0);
        let bytes = c_int::try_from(n * size_of::<i32>()).unwrap_or(0);
        // SAFETY: pids is writable for `bytes` bytes.
        let got = unsafe { libc::proc_listallpids(self.pids.as_mut_ptr().cast(), bytes) };
        self.pids.truncate(usize::try_from(got).unwrap_or(0));
        self.pids.retain(|&p| p > 0);
    }
}

pub fn clock() -> Clock {
    Clock {
        at: super::seconds(libc::CLOCK_MONOTONIC_RAW),
        awake: super::seconds(libc::CLOCK_UPTIME_RAW),
    }
}

// The mach2 crate that libc points to is not a dependency here; the calls are stable.
#[allow(deprecated)]
fn timebase() -> Option<(u64, u64)> {
    let mut t = libc::mach_timebase_info { numer: 0, denom: 0 };
    // SAFETY: t is writable for one struct.
    let rc = unsafe { libc::mach_timebase_info(&mut t) };
    (rc == 0 && t.numer > 0 && t.denom > 0).then_some((u64::from(t.numer), u64::from(t.denom)))
}

#[allow(deprecated)]
fn ticks(port: libc::mach_port_t, out: &mut Vec<Ticks>) -> Result<(), Reason> {
    out.clear();
    let (mut cores, mut words) = (0, 0);
    let mut info: *mut c_int = ptr::null_mut();
    // SAFETY: the three out pointers are to live locals of the types the call fills.
    let kr = unsafe {
        libc::host_processor_info(
            port,
            libc::PROCESSOR_CPU_LOAD_INFO,
            &mut cores,
            &mut info,
            &mut words,
        )
    };
    if kr != libc::KERN_SUCCESS || info.is_null() {
        return Err(Reason::ReadError);
    }
    // SAFETY: on success the kernel mapped `words` integers at info, until deallocated.
    let table = unsafe { std::slice::from_raw_parts(info.cast_const(), words as usize) };
    for row in table.chunks_exact(4).take((cores as usize).min(CORES)) {
        // The kernel's order is user, system, idle, nice.
        let [user, system, idle, nice] = [0, 1, 2, 3].map(|i| u64::from(row[i] as u32));
        out.push([user, nice, system, idle]);
    }
    let bytes = words as usize * size_of::<c_int>();
    // SAFETY: this is the mapping made above, and `table` is not used after this.
    unsafe { libc::vm_deallocate(libc::mach_task_self(), info as usize, bytes) };
    (!out.is_empty()).then_some(()).ok_or(Reason::ReadError)
}

fn memory(port: libc::mach_port_t) -> Result<[u64; 2], Reason> {
    let total = macos::sysctl(c"hw.memsize")?;
    let total = decode_uint(&total)
        .filter(|&t| t > 0)
        .ok_or(Reason::ReadError)?;
    Ok([total, macos::available_memory_on(port)?.min(total)])
}

/// Reads one `net.link.generic` entry. The other route, the interface list, gives a
/// program not from Apple byte counts cut to 32 bits and rounded.
fn link<T>(mut mib: [c_int; 6], names: u32) -> Result<T, Reason> {
    // SAFETY: T is an integer or a C struct of integers, for which all zeros is valid.
    let mut out: T = unsafe { zeroed() };
    let mut len = size_of::<T>();
    let to: *mut c_void = (&raw mut out).cast();
    // SAFETY: mib holds `names` integers; out is writable for len bytes; no new value.
    let rc = unsafe { libc::sysctl(mib.as_mut_ptr(), names, to, &mut len, ptr::null_mut(), 0) };
    if rc != 0 {
        return Err(last_os_reason());
    }
    (len == size_of::<T>())
        .then_some(out)
        .ok_or(Reason::ReadError)
}

/// Only `en0`, `en1`, … are counted: the hardware links. Loopback (`lo`), tunnels
/// (`utun`, `gif`), bridges and peer links (`bridge`, `awdl`, `llw`, `ap`) carry bytes
/// that never leave the host or that an `en` link carries too.
fn hardware(name: &[libc::c_char]) -> bool {
    let b = |i: usize| name.get(i).map_or(0, |&c| c as u8);
    b(0) == b'e' && b(1) == b'n' && b(2).is_ascii_digit()
}

fn network(out: &mut Vec<Pair>) -> Result<(), Reason> {
    out.clear();
    let base = [libc::CTL_NET, libc::PF_LINK, libc::NETLINK_GENERIC];
    let [a, b, c] = base;
    let count: c_int = link([a, b, c, libc::IFMIB_SYSTEM, libc::IFMIB_IFCOUNT, 0], 5)?;
    for row in 1..=count.min(INTERFACES) {
        let mib = [a, b, c, libc::IFMIB_IFDATA, row, libc::IFDATA_GENERAL];
        let data: libc::ifmibdata = match link(mib, 6) {
            Ok(d) => d,
            // The number belongs to an interface that is gone.
            Err(Reason::Unsupported) => continue,
            Err(r) => return Err(r),
        };
        if hardware(&data.ifmd_name) && out.len() < DEVICES {
            let bytes = [data.ifmd_data.ifi_ibytes, data.ifmd_data.ifi_obytes];
            out.push(Pair {
                id: row as u64,
                bytes,
            });
        }
    }
    (!out.is_empty()).then_some(()).ok_or(Reason::Unsupported)
}

fn usage(pid: i32) -> Option<libc::rusage_info_v4> {
    // SAFETY: a zeroed integer struct is valid.
    let mut ri: libc::rusage_info_v4 = unsafe { zeroed() };
    let out = (&raw mut ri).cast();
    // SAFETY: ri is the struct for flavor RUSAGE_INFO_V4.
    let rc = unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, out) };
    (rc == 0).then_some(ri)
}

/// The name the kernel keeps, cut to 15 bytes.
fn short_name(pid: i32) -> Vec<u8> {
    // SAFETY: a zeroed integer struct is valid.
    let mut bsd: libc::proc_bsdinfo = unsafe { zeroed() };
    let size = size_of::<libc::proc_bsdinfo>() as c_int;
    let out = (&raw mut bsd).cast();
    // SAFETY: bsd is writable for `size` bytes.
    let rc = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, out, size) };
    if rc != size {
        return Vec::new();
    }
    let name = bsd.pbi_comm.iter().map(|&c| c as u8);
    name.take_while(|&c| c != 0).collect()
}

/// The last part of the program's path, when the short name was cut and the path fits it.
fn whole_name(pid: i32, short: &[u8]) -> Option<String> {
    if short.len() < 15 {
        return None;
    }
    let mut buf = [0u8; 4096];
    // SAFETY: buf is writable for the length given.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    let path = buf.get(..usize::try_from(n).ok()?)?;
    let last = path.rsplit(|&b| b == b'/').next()?;
    last.starts_with(short)
        .then(|| String::from_utf8_lossy(last).into_owned())
}
