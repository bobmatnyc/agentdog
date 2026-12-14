//! Bounded child processes: own process group, stdin fed by a thread, capped output, and
//! a wall-clock limit that kills the whole group.
//!
//! Why: every explanation transport (curl, the Claude CLI, the macOS `security` tool) is a
//! child process; none may outlive its time limit or leave grandchildren behind.
// See #3

use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
}

/// Reads up to `max` bytes, then sets `over` and stops reading (closing the pipe).
fn capped_reader(
    mut src: impl Read + Send + 'static,
    max: usize,
    over: Option<Arc<AtomicBool>>,
) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match src.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = max.saturating_sub(buf.len());
                    buf.extend_from_slice(&chunk[..n.min(room)]);
                    if n > room {
                        if let Some(flag) = &over {
                            flag.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
            }
        }
        buf
    })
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
/// cannot outlive the call.
/// Test: `run_returns_output_and_code`, `run_kills_group_on_timeout`,
/// `run_kills_on_output_cap`.
pub fn run(
    mut cmd: Command,
    stdin: &[u8],
    timeout: Duration,
    max_out: usize,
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
    let writer = thread::spawn(move || {
        if let Some(p) = pipe_in.as_mut() {
            let _ = p.write_all(&input);
        }
        drop(pipe_in);
    });
    let over = Arc::new(AtomicBool::new(false));
    let out = capped_reader(child.stdout.take().unwrap(), max_out, Some(over.clone()));
    let err = capped_reader(child.stderr.take().unwrap(), STDERR_MAX, None);

    let start = Instant::now();
    let outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status.code()),
            Ok(None) => {}
            Err(e) => break Err(ChildError::Spawn(e.kind().to_string())),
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
    let stdout = out.join().unwrap_or_default();
    let stderr = err.join().unwrap_or_default();
    let _ = writer.join();
    // The reader closes the pipe at the cap, so the child may exit (SIGPIPE) before the
    // loop sees the flag; the flag decides.
    if over.load(Ordering::SeqCst) {
        return Err(ChildError::OutputTooLarge);
    }
    outcome.map(|code| Finished {
        code,
        stdout,
        stderr,
    })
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
        let mut alive = true;
        for _ in 0..100 {
            // SAFETY: signal 0 only probes for existence.
            alive = unsafe { libc::kill(pid, 0) } == 0;
            if !alive {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!alive, "grandchild {pid} survived the group kill");
    }

    #[test]
    fn run_kills_on_output_cap() {
        let got = run(sh("/usr/bin/yes"), b"", Duration::from_secs(10), 1024);
        assert_eq!(got.unwrap_err(), ChildError::OutputTooLarge);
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
