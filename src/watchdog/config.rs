//! Watchdog configuration: a `[watchdog]` section in the explain config's TOML subset.
//!
//! Why: limits are fixed GiB per host and come from that host's measured normal load, so
//! they live in a per-host file, never in code; a host with no measurement grades nothing.
//! What: `mode` is `off` or `observe` (the default); `enforce` is refused with an error,
//! because this build cannot act. `preset = "mac-studio-128g"` loads provisional
//! example limits from one measured workstation; explicit keys override it. A missing file is
//! the default config: observe, no limits. Keys: docs/agent/watchdog.md.
//! Test: `config_refuses_enforce`, `config_reads_every_key`, `config_rejects_bad_input`.

use std::path::{Path, PathBuf};

use super::GIB;
use crate::explain::{Val, abs_path, parse_value, string, strip_comment};

/// Largest config file read, in bytes.
const CONFIG_MAX_BYTES: u64 = 64 * 1024;

/// The error for `mode = "enforce"`.
pub const ENFORCE_REFUSED: &str = "watchdog mode `enforce` is not available in this build: \
     it observes and alerts only; use `observe` or `off` (docs/agent/watchdog.md)";

/// What the watchdog may do. There is no enforce mode outside tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Observe,
    /// Test only: drives the trait-backed termination path with fakes.
    #[cfg(test)]
    Enforce,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Observe => "observe",
            #[cfg(test)]
            Mode::Enforce => "enforce",
        }
    }
}

/// Fixed per-host limits, in bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub soft: u64,
    pub hard: u64,
    /// Growth of one process inside the growth window that is a soft hit.
    pub growth_soft: u64,
    /// Process name -> soft limit; a named process is alert only and never graded hard.
    pub named_soft: Vec<(String, u64)>,
}

impl Limits {
    pub fn named_soft(&self, name: &str) -> Option<u64> {
        self.named_soft
            .iter()
            .find(|(n, _)| n == name)
            .map(|&(_, l)| l)
    }

    /// The smallest footprint that can grade: a source may skip the costly read below it.
    pub fn prefilter(&self) -> u64 {
        let named = self.named_soft.iter().map(|&(_, l)| l);
        named
            .chain([self.soft, self.growth_soft])
            .min()
            .unwrap_or(0)
    }
}

/// Parsed `[watchdog]` settings with defaults applied.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub mode: Mode,
    pub limits: Option<Limits>,
    /// Seconds between snapshots.
    pub sample: u64,
    /// A hard hit needs this many consecutive samples at or over hard ...
    pub hard_samples: u32,
    /// ... spanning at least this many seconds.
    pub hard_window: u64,
    /// Pressure at warn for this long counts as hard.
    pub warn_hold: u64,
    pub cooldown: u64,
    pub growth_window: u64,
    /// Bytes per second; growth faster than this is an impossible reading.
    pub max_growth_rate: Option<u64>,
    /// Linux `/proc/pressure/memory` some avg10 percent for warn and critical.
    pub linux_warn: Option<f64>,
    pub linux_critical: Option<f64>,
    pub notify_script: Option<PathBuf>,
    pub notify_session: Option<String>,
    pub repo_roots: Vec<PathBuf>,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            mode: Mode::Observe,
            limits: None,
            sample: 40,
            hard_samples: 3,
            hard_window: 120,
            warn_hold: 300,
            cooldown: 1800,
            growth_window: 300,
            max_growth_rate: None,
            linux_warn: None,
            linux_critical: None,
            notify_script: None,
            notify_session: None,
            repo_roots: Vec::new(),
        }
    }
}

/// Provisional example limits from one measured workstation (minutes of samples).
fn workstation_preset() -> Limits {
    Limits {
        soft: 8 * GIB,
        hard: 24 * GIB,
        growth_soft: 4 * GIB,
        named_soft: vec![("trusty-search".to_string(), 22 * GIB)],
    }
}

fn gib(key: &str, v: &Val) -> Result<u64, String> {
    let n = match v {
        Val::Num(n) => n.parse::<f64>().ok(),
        _ => None,
    };
    match n {
        Some(g) if g > 0.0 && g <= 4096.0 => Ok((g * GIB as f64) as u64),
        _ => Err(format!("{key}: expected GiB as a number in (0, 4096]")),
    }
}

fn percent(key: &str, v: &Val) -> Result<f64, String> {
    match v {
        Val::Num(n) => n
            .parse::<f64>()
            .ok()
            .filter(|p| *p > 0.0 && *p <= 100.0)
            .ok_or_else(|| format!("{key}: expected a percent in (0, 100]")),
        _ => Err(format!("{key}: expected a percent")),
    }
}

fn secs(key: &str, v: &Val, lo: u64, hi: u64) -> Result<u64, String> {
    match v {
        Val::Num(n) => n
            .parse::<u64>()
            .ok()
            .filter(|n| (lo..=hi).contains(n))
            .ok_or_else(|| format!("{key}: expected an integer in {lo}..={hi}")),
        _ => Err(format!("{key}: expected an integer")),
    }
}

/// `["name=GiB", ...]` for `named_soft_gib`.
fn named(key: &str, v: &Val) -> Result<Vec<(String, u64)>, String> {
    let Val::List(items) = v else {
        return Err(format!("{key}: expected a list of \"name=GiB\""));
    };
    items
        .iter()
        .map(|item| {
            let (n, g) = item
                .split_once('=')
                .filter(|(n, _)| !n.is_empty() && n.len() <= 64)
                .ok_or_else(|| format!("{key}: `{item}` is not name=GiB"))?;
            let g = parse_value(g)
                .ok_or_else(|| format!("{key}: `{item}` is not name=GiB"))
                .and_then(|g| gib(key, &g))?;
            Ok((n.to_string(), g))
        })
        .collect()
}

/// Parses config text. An unknown key, a repeated key, another section, a malformed value
/// or `mode = "enforce"` is an error naming the line.
pub fn parse(text: &str) -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut seen: Vec<String> = Vec::new();
    let mut preset = None;
    let (mut soft, mut hard, mut growth, mut named_soft) = (None, None, None, None);
    for (n, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        let at = |m: String| format!("watchdog config line {}: {m}", n + 1);
        if line.is_empty() || line == "[watchdog]" {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| at("expected `key = value`".to_string()))?;
        let key = key.trim();
        let v = parse_value(value).ok_or_else(|| at(format!("{key}: malformed value")))?;
        if seen.iter().any(|k| k == key) {
            return Err(at(format!("{key}: repeated")));
        }
        seen.push(key.to_string());
        match key {
            "mode" => {
                cfg.mode = match string(key, &v).map_err(at)?.as_str() {
                    "off" => Mode::Off,
                    "observe" => Mode::Observe,
                    "enforce" => return Err(at(ENFORCE_REFUSED.to_string())),
                    other => return Err(at(format!("mode: unknown mode `{other}`"))),
                };
            }
            "preset" => match string(key, &v).map_err(at)?.as_str() {
                "mac-studio-128g" => preset = Some(workstation_preset()),
                other => return Err(at(format!("preset: unknown preset `{other}`"))),
            },
            "soft_footprint_gib" => soft = Some(gib(key, &v).map_err(at)?),
            "hard_footprint_gib" => hard = Some(gib(key, &v).map_err(at)?),
            "growth_soft_gib" => growth = Some(gib(key, &v).map_err(at)?),
            "named_soft_gib" => named_soft = Some(named(key, &v).map_err(at)?),
            "sample_secs" => cfg.sample = secs(key, &v, 5, 3600).map_err(at)?,
            "hard_samples" => cfg.hard_samples = secs(key, &v, 1, 100).map_err(at)? as u32,
            "hard_window_secs" => cfg.hard_window = secs(key, &v, 0, 86_400).map_err(at)?,
            "warn_hold_secs" => cfg.warn_hold = secs(key, &v, 0, 86_400).map_err(at)?,
            "cooldown_secs" => cfg.cooldown = secs(key, &v, 0, 86_400).map_err(at)?,
            "growth_window_secs" => cfg.growth_window = secs(key, &v, 10, 86_400).map_err(at)?,
            "max_growth_gib_per_sec" => cfg.max_growth_rate = Some(gib(key, &v).map_err(at)?),
            "linux_pressure_warn" => cfg.linux_warn = Some(percent(key, &v).map_err(at)?),
            "linux_pressure_critical" => cfg.linux_critical = Some(percent(key, &v).map_err(at)?),
            "notify_script" => cfg.notify_script = Some(abs_path(key, &v).map_err(at)?),
            "notify_session" => cfg.notify_session = Some(string(key, &v).map_err(at)?),
            "repo_roots" => {
                let Val::List(items) = &v else {
                    return Err(at("repo_roots: expected a list of absolute paths".into()));
                };
                let home = std::env::var_os("HOME").map(PathBuf::from);
                for item in items {
                    let p = abs_path(key, &Val::Str(item.clone())).map_err(at)?;
                    if !repo_root_ok(&p, home.as_deref()) {
                        return Err(at(format!(
                            "repo_roots: `{item}` is too broad (/, the home directory or \
                             fewer than 3 path components)"
                        )));
                    }
                    cfg.repo_roots.push(p);
                }
            }
            _ => return Err(at(format!("unknown key `{key}`"))),
        }
    }
    let mut limits = preset;
    match (soft, hard, growth) {
        (None, None, None) => {}
        (Some(s), Some(h), Some(g)) => {
            let named = limits.take().map(|l| l.named_soft).unwrap_or_default();
            limits = Some(Limits {
                soft: s,
                hard: h,
                growth_soft: g,
                named_soft: named,
            });
        }
        _ if limits.is_some() => {
            let l = limits.as_mut().expect("checked above");
            l.soft = soft.unwrap_or(l.soft);
            l.hard = hard.unwrap_or(l.hard);
            l.growth_soft = growth.unwrap_or(l.growth_soft);
        }
        _ => {
            return Err(
                "watchdog config: without a preset, set soft_footprint_gib, \
                 hard_footprint_gib and growth_soft_gib together"
                    .into(),
            );
        }
    }
    if let Some(named) = named_soft {
        match limits.as_mut() {
            Some(l) => l.named_soft = named,
            None => return Err("watchdog config: named_soft_gib needs limits".into()),
        }
    }
    if let Some(l) = &limits
        && l.soft >= l.hard
    {
        return Err("watchdog config: soft_footprint_gib must be below hard_footprint_gib".into());
    }
    if cfg.notify_script.is_some() != cfg.notify_session.is_some() {
        return Err("watchdog config: set notify_script and notify_session together".into());
    }
    match (cfg.linux_warn, cfg.linux_critical) {
        (Some(w), Some(c)) if w >= c => {
            return Err("watchdog config: linux_pressure_warn must be below critical".into());
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err("watchdog config: set both linux_pressure_warn and critical".into());
        }
        _ => {}
    }
    cfg.limits = limits;
    Ok(cfg)
}

/// A repository root narrow enough to name an owner: absolute, not `/`, not the home
/// directory, and at least 3 path components counting the root (`/work/repo`).
pub fn repo_root_ok(p: &Path, home: Option<&Path>) -> bool {
    p.is_absolute() && p.components().count() >= 3 && home.is_none_or(|h| p != h)
}

/// Reads and parses `path`; a missing file is the default config.
pub fn load(path: &Path) -> Result<Config, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => return Err(format!("watchdog config {}: {e}", path.display())),
    };
    if !meta.is_file() || meta.len() > CONFIG_MAX_BYTES {
        return Err(format!(
            "watchdog config {}: not a regular file of at most {CONFIG_MAX_BYTES} bytes",
            path.display()
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("watchdog config {}: {e}", path.display()))?;
    parse(&text)
}
