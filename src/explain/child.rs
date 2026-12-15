//! Bounded child processes: own process group, stdin fed by a thread, capped output, and
//! a wall-clock limit that kills the whole group.
//!
//! Why: every explanation transport (curl, the Claude CLI, the macOS `security` tool) is a
//! child process; none may outlive its time limit or leave grandchildren behind.
// See #3

use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// Most stderr bytes kept; the rest is drained and dropped.
const STDERR_MAX: usize = 16 * 1024;

/// A child that exited on its own.
#[derive(Debug)]
pub struct Finished {
    /// Exit code; `None` when a signal ended the child.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Why a child produced no usable result.
#[derive(Debug, PartialEq, Eq)]
pub enum ChildError {
    /// The executable could not be started.
    Spawn(String),
    /// The wall-clock limit passed; the process group was killed.
    Timeout,
    /// Stdout passed `max_out`; the process group was killed.
    OutputTooLarge,
    /// The line callback asked to stop; the process group was killed.
    Stopped,
}

/// Called with each stdout line (without its newline); `false` stops the child.
pub type LineFn = Box<dyn FnMut(&[u8]) -> bool + Send>;

/// Least time left for collecting reader output after the group is killed.
const COLLECT_MIN: Duration = Duration::from_millis(200);

/// Reads up to `max` bytes on a thread and sends what it kept on the returned channel.
///
/// What: past `max` it sets `over` (when given) and stops reading, closing the pipe. With
/// `lines`, each complete line (and a final partial one) goes to the callback and no
/// bytes are kept; a `false` from the callback sets `stopped`, kills group `pgid` at once
/// and stops reading. See #3.
fn capped_reader(
    mut src: impl Read + Send + 'static,
    max: usize,
    over: Option<Arc<AtomicBool>>,
    mut lines: Option<(LineFn, Arc<AtomicBool>, u32)>,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut total = 0usize;
        let mut chunk = [0u8; 8192];
        let mut stop = false;
        loop {
            let n = match src.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let room = max.saturating_sub(total);
            total += n.min(room);
            buf.extend_from_slice(&chunk[..n.min(room)]);
            if let Some((on_line, stopped, pgid)) = lines.as_mut() {
                while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=nl).collect();
                    if !on_line(&line[..nl]) {
                        stopped.store(true, Ordering::SeqCst);
                        kill_group(*pgid);
                        stop = true;
                        break;
                    }
                }
            }
            if stop {
                break;
            }
            if n > room {
                if let Some(flag) = &over {
                    flag.store(true, Ordering::SeqCst);
                    break;
                }
            }
        }
        if let Some((mut on_line, stopped, pgid)) = lines {
            if !stop && !buf.is_empty() && !on_line(&buf) {
                stopped.store(true, Ordering::SeqCst);
                kill_group(pgid);
            }
            buf.clear();
        }
        let _ = tx.send(buf);
    });
    rx
}

/// Sends SIGKILL to every process in group `pgid`; a group already gone is fine.
fn kill_group(pgid: u32) {
    if let Ok(pgid) = libc::pid_t::try_from(pgid) {
        // SAFETY: plain syscall on a process group this module created.
        unsafe { libc::killpg(pgid, libc::SIGKILL) };
    }
}

/// Runs `cmd` in a new process group with `stdin` written to it.
///
/// What: stdout is read up to `max_out` bytes; over that, or past `timeout`, the whole group
/// is killed. After a normal exit the group is killed too, so a backgrounded grandchild
/// cannot outlive the call. A descendant that left the group and still holds a pipe open
/// is abandoned at the time limit and the call is a `Timeout`.
/// Test: `run_returns_output_and_code`, `run_kills_group_on_timeout`,
/// `run_kills_on_output_cap`, `run_does_not_wait_for_setsid_grandchild`.
pub fn run(
    cmd: Command,
    stdin: &[u8],
    timeout: Duration,
    max_out: usize,
) -> Result<Finished, ChildError> {
    run_inner(cmd, stdin, timeout, max_out, None)
}

/// [`run`], with each stdout line passed to `on_line` while the child runs; a `false`
/// kills the group at once and yields [`ChildError::Stopped`]. `Finished::stdout` is
/// empty: the callback keeps what it needs. See #3.
/// Test: `run_lines_stops_and_kills_on_callback`.
pub fn run_lines(
    cmd: Command,
    stdin: &[u8],
    timeout: Duration,
    max_out: usize,
    on_line: LineFn,
) -> Result<Finished, ChildError> {
    run_inner(cmd, stdin, timeout, max_out, Some(on_line))
}

fn run_inner(
    mut cmd: Command,
    stdin: &[u8],
    timeout: Duration,
    max_out: usize,
    on_line: Option<LineFn>,
) -> Result<Finished, ChildError> {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = cmd
        .spawn()
        .map_err(|e| ChildError::Spawn(e.kind().to_string()))?;
    let pgid = child.id();
    let input = stdin.to_vec();
    let mut pipe_in = child.stdin.take();
    // Never joined: a descendant holding stdin open must not block the call. See #3.
    thread::spawn(move || {
        if let Some(p) = pipe_in.as_mut() {
            let _ = p.write_all(&input);
        }
        drop(pipe_in);
    });
    let over = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(AtomicBool::new(false));
    let lines = on_line.map(|f| (f, stopped.clone(), pgid));
    let out = capped_reader(
        child.stdout.take().unwrap(),
        max_out,
        Some(over.clone()),
        lines,
    );
    let err = capped_reader(child.stderr.take().unwrap(), STDERR_MAX, None, None);

    let start = Instant::now();
    let outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status.code()),
            Ok(None) => {}
            Err(e) => break Err(ChildError::Spawn(e.kind().to_string())),
        }
        if stopped.load(Ordering::SeqCst) {
            break Err(ChildError::Stopped);
        }
        if over.load(Ordering::SeqCst) {
            break Err(ChildError::OutputTooLarge);
        }
        if start.elapsed() >= timeout {
            break Err(ChildError::Timeout);
        }
        thread::sleep(Duration::from_millis(10));
    };
    kill_group(pgid);
    let _ = child.wait();
    // #3: a descendant that called setsid escaped the group kill and may hold the pipes;
    // wait for the readers only until the time limit, then abandon them.
    let until = Instant::now() + timeout.saturating_sub(start.elapsed()).max(COLLECT_MIN);
    let left = || until.saturating_duration_since(Instant::now());
    let stdout = out.recv_timeout(left());
    let stderr = err.recv_timeout(left());
    // The reader closes the pipe at the cap, and a callback kills the group, so the child
    // may exit before the loop sees either flag; the flags decide.
    if stopped.load(Ordering::SeqCst) {
        return Err(ChildError::Stopped);
    }
    if over.load(Ordering::SeqCst) {
        return Err(ChildError::OutputTooLarge);
    }
    let code = outcome?;
    match (stdout, stderr) {
        (Ok(stdout), Ok(stderr)) => Ok(Finished {
            code,
            stdout,
            stderr,
        }),
        _ => Err(ChildError::Timeout),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(script).env_clear();
        c
    }

    #[test]
    fn run_returns_output_and_code() {
        let done = run(
            sh("cat; echo err >&2; exit 3"),
            b"hello",
            Duration::from_secs(5),
            64,
        )
        .unwrap();
        assert_eq!(done.code, Some(3));
        assert_eq!(done.stdout, b"hello");
        assert_eq!(done.stderr, b"err\n");
    }

    #[test]
    fn run_kills_group_on_timeout() {
        let dir = std::env::temp_dir().join(format!("agentdog-child-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pidfile = dir.join("grandchild.pid");
        let script = format!("sleep 30 & echo $! > {}; wait", pidfile.display());
        let start = Instant::now();
        let got = run(sh(&script), b"", Duration::from_millis(500), 64);
        assert_eq!(got.unwrap_err(), ChildError::Timeout);
        assert!(start.elapsed() < Duration::from_secs(10));
        let pid: libc::pid_t = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // The grandchild was in the killed group; allow the reaper a moment.
        let dead = gone(pid);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(dead, "grandchild {pid} survived the group kill");
    }

    #[test]
    fn run_kills_on_output_cap() {
        let got = run(sh("/usr/bin/yes"), b"", Duration::from_secs(10), 1024);
        assert_eq!(got.unwrap_err(), ChildError::OutputTooLarge);
    }

    /// Polls until `pid` is gone, for up to two seconds.
    fn gone(pid: libc::pid_t) -> bool {
        for _ in 0..100 {
            // SAFETY: signal 0 only probes for existence.
            if unsafe { libc::kill(pid, 0) } != 0 {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// Kills the escaped grandchild and removes its directory on drop, so a failing
    /// assertion never leaks a 30 s sleeper.
    struct Escaped {
        dir: std::path::PathBuf,
        pid: Option<libc::pid_t>,
    }

    impl Drop for Escaped {
        fn drop(&mut self) {
            if let Some(pid) = self.pid {
                // SAFETY: the test's own escaped grandchild.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// #3: a grandchild that leaves the group with setsid and keeps stdout open must not
    /// hold the call past its time limit.
    #[test]
    fn run_does_not_wait_for_setsid_grandchild() {
        let dir = std::env::temp_dir().join(format!("agentdog-setsid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut escaped = Escaped {
            dir: dir.clone(),
            pid: None,
        };
        let pidfile = dir.join("gc.pid");
        let tmpfile = dir.join("gc.tmp");
        // #53: `sh` must not exit, and so trigger the group kill, until the
        // grandchild has left the group; a fixed sleep lost that race under load. The pidfile
        // appears by rename only after setsid, so its presence means the grandchild escaped.
        let script = format!(
            "/usr/bin/perl -e 'use POSIX; POSIX::setsid(); open(F, \">{tmp}\"); print F $$; close F; rename(\"{tmp}\", \"{pid}\"); exec \"/bin/sleep\", \"30\"' &\nwhile [ ! -f {pid} ]; do sleep 0.05; done; echo early; exit 0",
            tmp = tmpfile.display(),
            pid = pidfile.display()
        );
        let start = Instant::now();
        let got = run(sh(&script), b"", Duration::from_secs(2), 64);
        let took = start.elapsed();
        let pid: libc::pid_t = std::fs::read_to_string(&pidfile)
            .expect("grandchild never left the group")
            .trim()
            .parse()
            .unwrap();
        escaped.pid = Some(pid);
        assert!(took < Duration::from_secs(5), "waited {took:?}");
        assert_eq!(got.unwrap_err(), ChildError::Timeout);
        // SAFETY: signal 0 only probes for existence.
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        assert!(alive, "grandchild {pid} did not survive the group kill");
    }

    /// #3: a `false` from the line callback kills the group before the child's next line.
    #[test]
    fn run_lines_stops_and_kills_on_callback() {
        let dir = std::env::temp_dir().join(format!("agentdog-lines-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("after");
        let script = format!(
            "echo one; echo stop; sleep 1; touch {}; echo late",
            marker.display()
        );
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
        let cb: LineFn = Box::new(move |l| {
            let l = String::from_utf8_lossy(l).into_owned();
            let go = l != "stop";
            log.lock().unwrap().push(l);
            go
        });
        let got = run_lines(sh(&script), b"", Duration::from_secs(10), 1024, cb);
        assert_eq!(got.unwrap_err(), ChildError::Stopped);
        thread::sleep(Duration::from_millis(1500));
        let after = marker.exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!after, "child ran on after the stop");
        assert_eq!(*seen.lock().unwrap(), vec!["one", "stop"]);
        let done = run_lines(
            sh("printf 'a\\nb'"),
            b"",
            Duration::from_secs(5),
            64,
            Box::new(|_| true),
        )
        .unwrap();
        assert!(done.stdout.is_empty() && done.code == Some(0));
    }

    #[test]
    fn run_reports_missing_executable() {
        let got = run(
            Command::new("/nonexistent/agentdog-test"),
            b"",
            Duration::from_secs(1),
            16,
        );
        assert!(matches!(got, Err(ChildError::Spawn(_))));
    }
}
