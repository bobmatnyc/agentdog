//! Log lines that cannot end the process (#92).
//!
//! Why: `eprintln!` panics when stderr cannot be written, so a service log on a full
//! disk would stop the watchdog at the moment it reports a failed write.
//! What: [`say`] writes one redacted line to stderr and drops a write error. [`Run`]
//! logs only the first of a run of equal failures: a look every 5 s would otherwise
//! repeat a lasting one 17,000 times a day.
//! Test: `a_failing_log_does_not_panic`, `a_lasting_failure_is_logged_once`.
// See #92

use std::io::Write;

/// Writes `text` as one redacted line on stderr; a failed write is ignored.
pub fn say(text: &str) {
    say_to(&mut std::io::stderr().lock(), text);
}

fn line(text: &str) -> String {
    format!("{}\n", crate::redact::redact(text).0)
}

/// [`say`] on `out`.
pub fn say_to(out: &mut dyn Write, text: &str) {
    // #92: the error is dropped on purpose; there is no other place to report it.
    let _ = out.write_all(line(text).as_bytes());
}

/// Whether the last result of one repeated step was a failure.
#[derive(Debug, Default)]
pub struct Run {
    failing: bool,
}

impl Run {
    /// Records a result; returns the text to log for the first failure of a run.
    pub fn note(&mut self, what: &str, r: Result<(), String>) -> Option<String> {
        match r {
            Ok(()) => {
                self.failing = false;
                None
            }
            Err(e) => (!std::mem::replace(&mut self.failing, true))
                .then(|| format!("agentdog watchdog: {what}: {e}")),
        }
    }

    /// [`Run::note`], logged with [`say`].
    pub fn report(&mut self, what: &str, r: Result<(), String>) {
        if let Some(text) = self.note(what, r) {
            say(&text);
        }
    }
}
