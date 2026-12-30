//! `agentdog collect`: host metrics and inference counts, served on loopback.
//!
//! Why: consoles and Prometheus each need the present state of a host. Without a resident
//! reader, each of them starts many helper processes for every look.
//! What: one loop looks at the kernel's counters and at the new lines of the agent
//! clients' logs every 5 s, without a child process, and keeps 2 minutes in memory. A
//! second thread answers `GET /v1/sample` and `GET /metrics` on 127.0.0.1. Nothing is
//! written. A source that fails is reported with its reason; the others go on.
//! Test: `src/collector/tests/`, `tests/collect.rs`.
// #97: docs/agent/collector.md is the contract.

mod apps;
mod folders;
mod http;
mod inference;
#[cfg(target_os = "macos")]
mod iokit;
mod label;
mod metrics;
mod parse;
mod rates;
mod raw;
mod sample;
mod tail;

#[cfg(target_os = "linux")]
#[path = "host_linux.rs"]
mod host;
#[cfg(target_os = "macos")]
#[path = "host_macos.rs"]
mod host;

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use http::Answer;
use inference::{Inference, View};
use rates::{Extra, PERIOD, Ring};
use raw::Raw;

pub const PORT: u16 = 18463;

static STOP: AtomicBool = AtomicBool::new(false);

/// Parses the words after `collect`; `Err` means usage error.
pub fn parse(args: &[String]) -> Result<u16, ()> {
    match args {
        [] => Ok(PORT),
        [flag, port] if flag == "--port" => port.parse().ok().filter(|&p| p != 0).ok_or(()),
        _ => Err(()),
    }
}

/// What the answers are made from.
#[derive(Default)]
struct State {
    ring: Ring,
    ai: View,
}

/// The state; a panic in another thread does not lose it.
fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Seconds on `clock`; 0 when the system refuses, which makes every interval irregular.
fn seconds(clock: libc::clockid_t) -> f64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: t is writable for one timespec.
    if unsafe { libc::clock_gettime(clock, &mut t) } != 0 {
        return 0.0;
    }
    t.tv_sec as f64 + t.tv_nsec as f64 / 1e9
}

/// The first part of the host's name, which a reader compares with the host it asked.
fn host_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buf is writable for its length less one, so the last byte stays 0.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) };
    let end = buf.iter().position(|&b| b == 0).unwrap_or(0);
    let name = String::from_utf8_lossy(&buf[..end]);
    match name.split('.').next() {
        Some(n) if rc == 0 && !n.is_empty() => n.to_string(),
        _ => label::UNKNOWN.to_string(),
    }
}

fn page(path: &str, state: &Mutex<State>, name: &str, started: f64) -> Option<Answer> {
    let now = host::clock().at;
    match path {
        "/v1/sample" => {
            let s = lock(state);
            let (code, body) = match sample::render(&s.ring, &s.ai, name, now) {
                Ok(body) => (200, body),
                Err(missing) => (503, missing.json()),
            };
            Some(Answer {
                code,
                kind: http::JSON,
                body,
            })
        }
        "/metrics" => {
            let s = lock(state);
            Some(Answer {
                code: 200,
                kind: http::PROMETHEUS,
                body: metrics::render(&s.ring, &s.ai, started, now),
            })
        }
        _ => None,
    }
}

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn install_signals() {
    // SAFETY: a zeroed sigaction is valid; the handler only stores an atomic, which is
    // async-signal-safe; the pointers passed are to live locals.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

/// Waits until `end`; false when the process is asked to stop. A signal can reach the
/// other thread, which does not end this wait, so no wait is longer than a second.
fn wait(end: Instant) -> bool {
    loop {
        if STOP.load(Ordering::SeqCst) {
            return false;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        let ms = i32::try_from(left.as_millis())
            .unwrap_or(1000)
            .clamp(1, 1000);
        // SAFETY: with no descriptors the pointer is not used; this only waits.
        unsafe { libc::poll(std::ptr::null_mut(), 0, ms) };
    }
}

/// Runs until SIGTERM or SIGINT; `Err((exit code, message))` on a start failure.
pub fn run(port: u16, env: &dyn Fn(&str) -> Option<OsString>) -> Result<(), (u8, String)> {
    let listener =
        http::bind(port).map_err(|e| (1, format!("cannot listen on 127.0.0.1:{port}: {e}")))?;
    install_signals();
    let start = SystemTime::now();
    let state = Arc::new(Mutex::new(State::default()));
    let pages: Arc<http::Pages> = {
        let (state, name) = (Arc::clone(&state), host_name());
        let started = start
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        Arc::new(move |path: &str| page(path, &state, &name, started))
    };
    std::thread::Builder::new()
        .name("collect-listen".to_string())
        .spawn(move || http::serve(&listener, &pages))
        .map_err(|e| (1, format!("cannot start the listener: {e}")))?;

    let mut host = host::Host::new();
    let mut programs = apps::Apps::default();
    let mut ai = Inference::new(env, start);
    let mut raw = Raw::default();
    let mut before = None;
    let period = std::time::Duration::from_secs_f64(PERIOD);
    let mut next = Instant::now();
    loop {
        // No lock is held while the kernel and the logs are read.
        host.read(&mut raw, &mut programs);
        let clock = raw.clock;
        let span = before.map_or(PERIOD, |b: raw::Clock| clock.at - b.at);
        before = Some(clock);
        let (apps, apps_sum) = programs.end(span.max(0.001));
        let tokens = ai.poll(clock.at);
        let view = ai.view();
        let extra = Extra {
            apps,
            apps_sum,
            tokens,
        };
        {
            let mut s = lock(&state);
            raw = s.ring.take(raw, extra, host::TICK_BITS);
            for (at, tokens) in ai.late() {
                s.ring.add_late(at, tokens);
            }
            s.ai = view;
        }
        next += period;
        let now = Instant::now();
        if next < now {
            // Late: take the next look a whole period from here, not at once.
            next = now + period;
        }
        if !wait(next) {
            return Ok(());
        }
    }
}
