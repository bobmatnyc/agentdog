//! The status file: when the watchdog last completed a look, and the check on it (#92).
//!
//! Why: a watchdog that finds nothing and one that has stalled are both silent, and the
//! service manager reports both as running. Only an old time on disk tells them apart.
//! What: [`Status::write`] replaces `<state dir>/watchdog-status.json` by rename. It is
//! beside the record folder, not in it, so blocked record files do not block it. It is
//! not synced: at a look every 5 s that would be about 17,000 drive flushes a day, and a
//! file lost with the power reads as not healthy. [`check`] says healthy only for a
//! readable, valid file whose age is 0 to [`stale_after`]; everything else is a reason.
//! The file holds no process, folder or repository.
//! Test: `src/watchdog/tests/status.rs`.
// See #92

use std::io::Read;
use std::path::Path;

use serde_json::{Value, json};

use crate::state::{self, WATCHDOG_STATUS_FILE};

/// A longer interval in the file is not believed: it would hide a stall for days.
const INTERVAL_MAX: u64 = 86_400;
/// Largest status file read, in bytes.
const MAX_BYTES: u64 = 4096;

/// What the file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Unix seconds of the last completed look.
    pub last_sample: u64,
    /// Completed looks since this service started.
    pub samples: u64,
    /// The longer of `sample_secs` and `--interval`.
    pub interval_secs: u64,
}

/// The age in seconds past which a status is stale: one missed look plus one notify
/// timeout must not reach it, two missed looks and a minute must.
pub fn stale_after(interval_secs: u64) -> u64 {
    interval_secs.saturating_mul(3).saturating_add(60)
}

impl Status {
    /// Replaces the status file in `state_dir`.
    pub fn write(&self, state_dir: &Path) -> std::io::Result<()> {
        let body = json!({
            "v": 1,
            "last_sample": self.last_sample,
            "samples": self.samples,
            "interval_secs": self.interval_secs,
            "version": crate::version_text(),
        });
        state::replace_file(
            &state_dir.join(WATCHDOG_STATUS_FILE),
            format!("{body}\n").as_bytes(),
        )
    }

    /// Reads the file in `state_dir`; `Err` holds the reason, without a path.
    fn read(state_dir: &Path) -> Result<(Status, String), String> {
        let path = state_dir.join(WATCHDOG_STATUS_FILE);
        let kind = |e: std::io::Error| match e.kind() {
            std::io::ErrorKind::NotFound => "missing: no status file".to_string(),
            k => format!("unreadable: {k}"),
        };
        // Checked first: opening a pipe would wait for a writer.
        if !std::fs::metadata(&path).map_err(kind)?.is_file() {
            return Err("unreadable: not a regular file".to_string());
        }
        let mut text = String::new();
        std::fs::File::open(&path)
            .and_then(|f| f.take(MAX_BYTES).read_to_string(&mut text))
            .map_err(kind)?;
        let v: Value = serde_json::from_str(&text).map_err(|_| "invalid: not JSON".to_string())?;
        if v["v"].as_u64() != Some(1) {
            return Err("invalid: unknown format version".to_string());
        }
        let int = |key: &str| v[key].as_u64().ok_or_else(|| format!("invalid: no {key}"));
        let s = Status {
            last_sample: int("last_sample")?,
            samples: int("samples")?,
            interval_secs: int("interval_secs")?,
        };
        if s.samples == 0 || !(1..=INTERVAL_MAX).contains(&s.interval_secs) {
            return Err("invalid: a value is out of range".to_string());
        }
        let version = v["version"].as_str().ok_or("invalid: no version")?;
        Ok((s, version.to_string()))
    }
}

/// `Ok(line)` when the status in `state_dir` is healthy at `now`, else `Err(reason)`.
pub fn check(state_dir: &Path, now: u64) -> Result<String, String> {
    let (s, version) = Status::read(state_dir)?;
    let limit = stale_after(s.interval_secs);
    let Some(age) = now.checked_sub(s.last_sample) else {
        return Err("invalid: the last sample is in the future".to_string());
    };
    if age > limit {
        return Err(format!(
            "stale: last sample {age} s ago, limit {limit} s, version {version}"
        ));
    }
    Ok(format!(
        "last sample {age} s ago, limit {limit} s, {} samples, version {version}",
        s.samples
    ))
}

/// `agentdog watchdog-status`: the line to print and whether it is healthy.
pub fn command(state_dir: Option<&Path>) -> (String, bool) {
    let r = state::resolve_dir(state_dir)
        .ok_or_else(|| "missing: no state directory: HOME is unset".to_string())
        .and_then(|d| check(&d, super::now_secs()));
    match r {
        Ok(line) => (format!("healthy: {line}\n"), true),
        Err(why) => (
            format!("not healthy: {}\n", crate::redact::redact(&why).0),
            false,
        ),
    }
}
