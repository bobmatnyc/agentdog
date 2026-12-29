//! The watchdog inside `agentdog run`, the existing observe service (launchd agent or
//! systemd user service); no new daemon.
//!
//! Why: the sampler already runs resident on every host under the user's service
//! manager, so the watchdog adds a timer to it rather than a second process.
//! What: [`Service::start`] returns `None` for `mode = "off"` and for a host with no
//! limits (it says so on stderr once). Otherwise [`Service::tick`], called by the sampler
//! loop whenever [`Service::due`], takes a snapshot and runs [`Watchdog::tick`]. After a
//! look that was graded it writes the status file ([`super::status`]), hands the records
//! to the [`super::worker`] thread, which writes them under `<state dir>/watchdog/`, and
//! appends a line to the look log ([`super::coverage`]). A look that failed or graded
//! nothing changes neither file. Known repositories are the config's `repo_roots` plus
//! the sampler's enrolled list.
//! Test: `service_is_off_without_limits_or_in_mode_off`, `src/watchdog/tests/status.rs`.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::alert::{Files, NoNotify, Notifier, PmNotify};
use super::coverage::Coverage;
use super::log::{self, Run};
use super::procs::SystemProcs;
use super::status::Status;
use super::worker::{self, Worker};
use super::{Config, Mode, ProcSource, Watchdog};
use crate::state::ENROLLED_FILE;

/// The watchdog's directory inside the state directory.
pub const DIR: &str = "watchdog";
/// The default config file inside the state directory.
pub const CONFIG_FILE: &str = "watchdog.conf";

/// #91: how long a stop waits for queued alerts: under launchd's 20 s before it kills.
const STOP_WAIT: Duration = Duration::from_secs(5);
/// The same for `--once`, where nothing waits for the process: a few slow notify calls.
const ONCE_WAIT: Duration = Duration::from_secs(120);

/// A running watchdog: engine, process source, files and alert route.
pub struct Service {
    wd: Watchdog,
    src: Box<dyn ProcSource>,
    files: Files,
    worker: Worker,
    coverage: Coverage,
    every: Duration,
    /// #92: the longer of `sample_secs` and `--interval`: looks cannot be closer.
    interval_secs: u64,
    samples: u64,
    last: Option<Instant>,
    state_dir: PathBuf,
    snapshot_log: Run,
    status_log: Run,
    coverage_log: Run,
}

impl Service {
    /// The service for `cfg`, or `None` when it has nothing to do. `pass` is the period
    /// of the loop that calls it. See the module doc.
    pub fn start(cfg: Config, state_dir: &Path, pass: Duration) -> Option<Service> {
        if cfg.mode == Mode::Off {
            return None;
        }
        if cfg.limits.is_none() {
            log::say(
                "agentdog run: watchdog idle: no limits are configured for this host \
                 (docs/agent/watchdog.md)",
            );
            return None;
        }
        let notifier: Box<dyn Notifier + Send> = match (&cfg.notify_script, &cfg.notify_session) {
            (Some(script), Some(session)) => Box::new(PmNotify {
                script: script.clone(),
                session: session.clone(),
            }),
            _ => Box::new(NoNotify),
        };
        Some(Service::with(
            cfg,
            state_dir,
            pass,
            Box::new(SystemProcs),
            notifier,
        ))
    }

    /// A service on `src` and `notifier`; the tests pass their own.
    pub(super) fn with(
        cfg: Config,
        state_dir: &Path,
        pass: Duration,
        src: Box<dyn ProcSource>,
        notifier: Box<dyn Notifier + Send>,
    ) -> Service {
        let files = Files::new(state_dir.join(DIR));
        let interval_secs = cfg.sample.max(pass.as_secs());
        Service {
            every: Duration::from_secs(cfg.sample),
            wd: Watchdog::new(cfg),
            src,
            worker: Worker::start(files.clone(), notifier, worker::QUEUE),
            coverage: Coverage::new(interval_secs),
            files,
            interval_secs,
            samples: 0,
            last: None,
            state_dir: state_dir.to_path_buf(),
            snapshot_log: Run::default(),
            status_log: Run::default(),
            coverage_log: Run::default(),
        }
    }

    /// True when a snapshot is due.
    pub fn due(&self) -> bool {
        self.last.is_none_or(|t| t.elapsed() >= self.every)
    }

    /// One look. It never waits for a notify command.
    pub fn tick(&mut self) {
        self.last = Some(Instant::now());
        let enrolled = crate::sampler::load_enrolled(&self.state_dir.join(ENROLLED_FILE));
        self.wd.set_repos(enrolled.into_iter().collect());
        let prefilter = self
            .wd
            .config()
            .limits
            .as_ref()
            .map_or(0, |l| l.prefilter());
        let snap = match self.src.snapshot(prefilter) {
            Ok(snap) => snap,
            Err(e) => return self.snapshot_log.report("snapshot failed", Err(e)),
        };
        self.snapshot_log.report("snapshot failed", Ok(()));
        let out = self.wd.tick(&snap);
        let (graded, pressure_known) = (out.graded, out.pressure_known);
        if graded {
            self.samples += 1;
            // #92: before the alerts, so a look that is complete does not wait for them.
            let status = Status {
                last_sample: snap.at,
                samples: self.samples,
                interval_secs: self.interval_secs,
            };
            let r = status.write(&self.state_dir).map_err(|e| e.to_string());
            self.status_log.report("status not written", r);
        }
        self.worker.queue(out);
        if graded {
            let lost = self.worker.take_lost();
            let r = self
                .coverage
                .look(&self.files, snap.at, pressure_known, lost);
            self.coverage_log.report("look log not written", r);
        }
    }

    /// Ends the alert thread. `once` is a single-pass run, which waits longer.
    pub fn stop(&mut self, once: bool) {
        self.stop_within(if once { ONCE_WAIT } else { STOP_WAIT });
    }

    pub(super) fn stop_within(&mut self, bound: Duration) {
        let lost = self.worker.stop(bound);
        let r = self.coverage.close(&self.files, lost);
        self.coverage_log.report("look log not written", r);
    }
}
