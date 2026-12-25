//! The watchdog inside `agentdog run`, the existing observe service (launchd agent or
//! systemd user service); no new daemon.
//!
//! Why: the sampler already runs resident on every host under the user's service
//! manager, so the watchdog adds a timer to it rather than a second process.
//! What: [`Service::start`] returns `None` for `mode = "off"` and for a host with no
//! limits (it says so on stderr once). Otherwise [`Service::tick`], called by the sampler
//! loop whenever [`Service::due`], takes a snapshot, runs [`Watchdog::tick`] and persists
//! the outcome under `<state dir>/watchdog/`. Known repositories are the config's
//! `repo_roots` plus the sampler's enrolled list.
//! Test: `service_is_off_without_limits_or_in_mode_off`.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::alert::{self, Files, NoNotify, Notifier, PmNotify};
use super::procs::SystemProcs;
use super::{Config, Mode, ProcSource, Watchdog};
use crate::state::ENROLLED_FILE;

/// The watchdog's directory inside the state directory.
pub const DIR: &str = "watchdog";
/// The default config file inside the state directory.
pub const CONFIG_FILE: &str = "watchdog.conf";

/// A running watchdog: engine, process source, files and alert route.
pub struct Service {
    wd: Watchdog,
    src: Box<dyn ProcSource>,
    files: Files,
    notifier: Box<dyn Notifier>,
    every: Duration,
    last: Option<Instant>,
    state_dir: PathBuf,
}

impl Service {
    /// The service for `cfg`, or `None` when it has nothing to do. See the module doc.
    pub fn start(cfg: Config, state_dir: &Path) -> Option<Service> {
        if cfg.mode == Mode::Off {
            return None;
        }
        if cfg.limits.is_none() {
            eprintln!(
                "agentdog run: watchdog idle: no limits are configured for this host \
                 (docs/agent/watchdog.md)"
            );
            return None;
        }
        let notifier: Box<dyn Notifier> = match (&cfg.notify_script, &cfg.notify_session) {
            (Some(script), Some(session)) => Box::new(PmNotify {
                script: script.clone(),
                session: session.clone(),
            }),
            _ => Box::new(NoNotify),
        };
        Some(Service {
            every: Duration::from_secs(cfg.sample),
            wd: Watchdog::new(cfg),
            src: Box::new(SystemProcs),
            files: Files::new(state_dir.join(DIR)),
            notifier,
            last: None,
            state_dir: state_dir.to_path_buf(),
        })
    }

    /// True when a snapshot is due.
    pub fn due(&self) -> bool {
        self.last.is_none_or(|t| t.elapsed() >= self.every)
    }

    /// One snapshot, grade and persist. A failed snapshot is reported on stderr.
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
        match self.src.snapshot(prefilter) {
            Ok(snap) => {
                let out = self.wd.tick(&snap);
                alert::persist(&out, &self.files, self.notifier.as_mut());
            }
            Err(e) => eprintln!("agentdog run: watchdog snapshot failed: {e}"),
        }
    }
}
