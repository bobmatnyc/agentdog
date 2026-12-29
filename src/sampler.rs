//! `agentdog run`: the sampler service, and `agentdog events`, its store reader.
//!
//! Why: issue #8. Detection needs a resident process that tails the Claude Code logs,
//! re-checks agent config on a timer, and keeps what it finds in a bounded store, at an
//! idle cost below 0.5% of one core.
//! What: `run` takes the store's single-instance lock, then ticks every `--interval`
//! until SIGTERM or SIGINT (SIGHUP is ignored), or once with `--once`. A tick tails each
//! transcript under `<claude config>/projects` and each `--hook-log`, decodes the new
//! lines, evaluates every newly seen repository (`inventory::project`) before enrolling
//! it, and on a slow tick runs `inventory::config_check` over the home directory and the
//! enrolled repositories. All events go to the store in one append; cursors and the
//! enrolled list are saved only after that append is durable, so a crash replays lines
//! that dedup then drops.
//! Test: `parse_run_options`, and `tests/sampler.rs`.
// See #8

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Value, json};

use crate::claude_log::{self, LineRef, tail::Tailer};
use crate::event::{Event, Gap};
use crate::inventory;
use crate::state::{self, CURSORS_FILE, ENROLLED_FILE};
use crate::store::{self, Store, StoreError};
use crate::time::rfc3339;
use crate::watchdog;

/// Most transcript files tailed; more are a gap.
const MAX_LOG_FILES: usize = 10_000;
/// Most repositories enrolled for the config check.
const MAX_ENROLLED: usize = 256;

/// The `meta.json` field that holds `Sampler::compared_at`.
const COMPARED_AT: &str = "last_config_compared";

/// Set by the SIGTERM and SIGINT handler.
static STOP: AtomicBool = AtomicBool::new(false);

/// Parsed `run` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub once: bool,
    pub interval: Duration,
    /// Period of the config check.
    pub slow: Duration,
    pub state_dir: Option<PathBuf>,
    pub claude_config: Option<PathBuf>,
    pub hook_logs: Vec<PathBuf>,
    pub repos: Vec<PathBuf>,
    pub mcp_tools: Vec<PathBuf>,
    /// Watchdog config; default `<state dir>/watchdog.conf`.
    pub watchdog_config: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            once: false,
            interval: Duration::from_secs(2),
            slow: Duration::from_secs(60),
            state_dir: None,
            claude_config: None,
            hook_logs: Vec::new(),
            repos: Vec::new(),
            mcp_tools: Vec::new(),
            watchdog_config: None,
        }
    }
}

pub(crate) fn absolute(p: &str) -> PathBuf {
    let p = PathBuf::from(p);
    if p.is_absolute() {
        return p;
    }
    std::env::current_dir().map_or(p.clone(), |c| c.join(p))
}

/// Parses the words after `run`; `Err` means usage error.
pub fn parse(args: &[String]) -> Result<Options, ()> {
    let mut o = Options::default();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "--once" {
            o.once = true;
            continue;
        }
        let value = it.next().filter(|v| !v.is_empty()).ok_or(())?;
        match flag.as_str() {
            "--interval" => {
                let secs: u64 = value.parse().map_err(|_| ())?;
                if secs == 0 {
                    return Err(());
                }
                o.interval = Duration::from_secs(secs);
            }
            "--config-interval" => {
                let secs: u64 = value.parse().map_err(|_| ())?;
                o.slow = Duration::from_secs(secs.max(1));
            }
            "--state-dir" if o.state_dir.is_none() => o.state_dir = Some(absolute(value)),
            "--claude-config" if o.claude_config.is_none() => {
                o.claude_config = Some(absolute(value));
            }
            "--hook-log" => o.hook_logs.push(absolute(value)),
            "--repo-root" => o.repos.push(absolute(value)),
            "--mcp-tools" => o.mcp_tools.push(absolute(value)),
            "--watchdog-config" if o.watchdog_config.is_none() => {
                o.watchdog_config = Some(absolute(value));
            }
            _ => return Err(()),
        }
    }
    Ok(o)
}

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// Installs the stop handler for SIGTERM and SIGINT and ignores SIGHUP.
fn install_signals() {
    // SAFETY: a zeroed sigaction is valid; the handler only stores an atomic, which is
    // async-signal-safe; the pointers passed are to live locals.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
}

/// This host's name, for incident keys.
fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for its length; gethostname NUL-terminates on success.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    if rc == 0 {
        String::from_utf8_lossy(&buf[..end]).into_owned()
    } else {
        String::new()
    }
}

/// `*.jsonl` files directly in `dir`, sorted.
fn jsonl_in(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut found: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    found.sort();
    out.extend(found);
}

/// Subdirectories of `dir`, sorted, links not followed.
fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut d: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    d.sort();
    d
}

/// Transcripts: `projects/*/*.jsonl` and `projects/*/*/subagents/*.jsonl`.
fn transcripts(config: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for project in subdirs(&config.join("projects")) {
        jsonl_in(&project, &mut out);
        for session in subdirs(&project) {
            jsonl_in(&session.join("subagents"), &mut out);
        }
    }
    out
}

/// One tick's counts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tick {
    pub lines: usize,
    pub written: usize,
    pub duplicates: usize,
}

/// The sampler state between ticks.
pub struct Sampler<'a> {
    opts: Options,
    dir: PathBuf,
    claude: Option<PathBuf>,
    home: Option<PathBuf>,
    host: String,
    store: Store,
    tailer: Tailer,
    enrolled: BTreeSet<PathBuf>,
    /// #73: when config was last compared with a baseline; empty for never.
    compared_at: String,
    env: &'a dyn Fn(&str) -> Option<OsString>,
}

fn load_compared_at(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    v[COMPARED_AT].as_str().unwrap_or_default().to_string()
}

/// The enrolled repositories; the watchdog reads them as known owners.
pub(crate) fn load_enrolled(path: &Path) -> BTreeSet<PathBuf> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    v["repos"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(PathBuf::from)
        .collect()
}

impl<'a> Sampler<'a> {
    /// Opens the store (taking the lock) and loads cursors and the enrolled list.
    pub fn open(
        opts: Options,
        dir: PathBuf,
        env: &'a dyn Fn(&str) -> Option<OsString>,
    ) -> Result<Sampler<'a>, StoreError> {
        let store = Store::open(&dir, store::Limits::default())?;
        let home = env("HOME").map(PathBuf::from).filter(|p| p.is_absolute());
        let claude = opts
            .claude_config
            .clone()
            .or_else(|| env("CLAUDE_CONFIG_DIR").map(PathBuf::from))
            .or_else(|| home.as_ref().map(|h| h.join(".claude")));
        Ok(Sampler {
            tailer: Tailer::load(&dir.join(CURSORS_FILE)),
            enrolled: load_enrolled(&dir.join(ENROLLED_FILE)),
            compared_at: load_compared_at(&dir.join(state::META_FILE)),
            opts,
            dir,
            claude,
            home,
            host: hostname(),
            store,
            env,
        })
    }

    /// Every log to tail: (path, source kind, root the `path_ref` is relative to).
    fn logs(&self) -> (Vec<(PathBuf, &'static str, PathBuf)>, usize) {
        let mut out = Vec::new();
        if let Some(c) = &self.claude {
            for p in transcripts(c) {
                out.push((p, "claude-transcript", c.clone()));
            }
        }
        let over = out.len().saturating_sub(MAX_LOG_FILES);
        out.truncate(MAX_LOG_FILES);
        for p in &self.opts.hook_logs {
            let root = p.parent().unwrap_or(Path::new("/")).to_path_buf();
            out.push((p.clone(), "claude-hook-event", root));
        }
        (out, over)
    }

    /// One sampling pass; `slow` adds the config check. See the module doc.
    pub fn tick(&mut self, slow: bool) -> Result<Tick, StoreError> {
        let now = rfc3339(SystemTime::now());
        let mut stats = Tick::default();
        let mut events: Vec<Event> = Vec::new();
        let (logs, over) = self.logs();
        if over > 0 {
            events.push(Event::gap(
                now.clone(),
                Gap::new("log_file_cap", over as u64),
            ));
        }
        let live: Vec<PathBuf> = logs.iter().map(|(p, _, _)| p.clone()).collect();
        let mut tailer_gaps = self.tailer.forget_missing(&live);
        let mut commits = Vec::new();
        let mut cwds: BTreeSet<PathBuf> = BTreeSet::new();
        for (path, kind, root) in &logs {
            let chunk = self.tailer.read(path);
            tailer_gaps.extend(chunk.gaps);
            let rel = path.strip_prefix(root).unwrap_or(path).to_string_lossy();
            let path_ref = crate::redact::redact(&rel).0;
            for l in &chunk.lines {
                stats.lines += 1;
                let r = LineRef {
                    kind,
                    file_id: chunk.file_id.clone(),
                    path_ref: path_ref.clone(),
                    offset: l.offset,
                    line: l.line,
                };
                let d = if *kind == "claude-transcript" {
                    claude_log::transcript_line(&l.bytes, &r, &self.host, &now)
                } else {
                    claude_log::hook_line(&l.bytes, &r, &self.host, &now)
                };
                events.extend(d.events);
                cwds.extend(d.cwd);
            }
            if let Some(next) = chunk.next {
                commits.push((path.clone(), next));
            }
        }
        events.extend(tailer_gaps.into_iter().map(|g| Event::gap(now.clone(), g)));
        // #8 (gap 8): a repository seen for the first time is evaluated before enrolment.
        let mut fresh: Vec<PathBuf> = cwds
            .into_iter()
            .chain(self.opts.repos.iter().cloned())
            .filter(|r| !self.enrolled.contains(r) && Some(r) != self.home.as_ref())
            .filter(|r| r.is_dir())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let room = MAX_ENROLLED.saturating_sub(self.enrolled.len());
        if fresh.len() > room {
            let lost = (fresh.len() - room) as u64;
            events.push(Event::gap(now.clone(), Gap::new("enrolment_cap", lost)));
            fresh.truncate(room);
        }
        for repo in &fresh {
            for f in inventory::project::evaluate(repo, self.env) {
                events.push(Event::finding(now.clone(), &self.host, &f));
            }
        }
        // #8 (gap 1, gap 3): config integrity and MCP drift, reusing the inventory checks.
        let mut pending = None;
        let mut compared = false;
        if slow {
            let repos: Vec<PathBuf> = self.enrolled.iter().chain(&fresh).cloned().collect();
            match inventory::config_check(&self.dir, &repos, &self.opts.mcp_tools, self.env) {
                Ok(check) => {
                    let found = check.findings.iter();
                    events.extend(found.map(|f| Event::finding(now.clone(), &self.host, f)));
                    // #73: what the check could not read is a gap, once per path and reason.
                    // No comparison at all is one gap per episode: since the last one.
                    let gaps = check.gaps.iter();
                    events.extend(gaps.map(|((p, r), n)| {
                        Event::config_gap(now.clone(), &self.host, (p, r), *n, "")
                    }));
                    match &check.no_baseline {
                        Some((p, r)) => events.push(Event::config_gap(
                            now.clone(),
                            &self.host,
                            (p, r),
                            1,
                            &self.compared_at,
                        )),
                        None => compared = true,
                    }
                    pending = check.pending;
                }
                Err(why) => {
                    let mut g = Gap::new("config_check_unavailable", 1);
                    g.detail = Some(crate::redact::excerpt(&why).0);
                    events.push(Event::gap(now.clone(), g));
                }
            }
        }
        let appended = self.store.append(events)?;
        stats.written = appended.written;
        stats.duplicates = appended.duplicates;
        let changed = !commits.is_empty() || !fresh.is_empty();
        for (p, c) in commits {
            self.tailer.commit(&p, c);
        }
        if changed {
            self.tailer.save(&self.dir.join(CURSORS_FILE))?;
        }
        if !fresh.is_empty() {
            self.enrolled.extend(fresh);
            let repos: Vec<String> = self
                .enrolled
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let body = json!({"v": 1, "repos": repos}).to_string();
            state::write_atomic(&self.dir.join(ENROLLED_FILE), body.as_bytes())?;
        }
        // #8: the MCP baseline advances only after its findings are durable; a failed
        // write is a gap and leaves the old baseline, so the drift is reported again.
        if let Some(p) = pending
            && let Err(e) = p.commit()
        {
            let mut g = Gap::new("mcp_baseline_unsaved", 1);
            g.detail = Some(crate::redact::excerpt(&e.to_string()).0);
            self.store.append(vec![Event::gap(now.clone(), g)])?;
        }
        if slow {
            if compared {
                self.compared_at.clone_from(&now);
            }
            let compared_at = &self.compared_at;
            let status = json!({"last_config_check": now, COMPARED_AT: compared_at});
            self.store.write_meta(&status)?;
        }
        Ok(stats)
    }
}

/// Runs the sampler until stopped; `Err((exit code, message))` on a start failure.
pub fn run(opts: &Options, env: &dyn Fn(&str) -> Option<OsString>) -> Result<(), (u8, String)> {
    let dir = state::resolve_dir(opts.state_dir.as_deref())
        .ok_or((2, "no state directory: HOME is unset".to_string()))?;
    // The watchdog config is read before anything starts: `enforce` and any other bad
    // value stop `run` with exit 2.
    let wd_path = opts
        .watchdog_config
        .clone()
        .unwrap_or_else(|| dir.join(watchdog::service::CONFIG_FILE));
    let wd_config = watchdog::config::load(&wd_path).map_err(|e| (2, e))?;
    let mut sampler = match Sampler::open(opts.clone(), dir.clone(), env) {
        Ok(s) => s,
        Err(StoreError::Locked) => return Err((1, StoreError::Locked.to_string())),
        Err(e) => return Err((1, e.to_string())),
    };
    let mut wd = watchdog::Service::start(wd_config, &dir, opts.interval);
    install_signals();
    let mut last_slow: Option<Instant> = None;
    'run: loop {
        let slow = last_slow.is_none_or(|t| t.elapsed() >= opts.slow);
        if slow {
            last_slow = Some(Instant::now());
        }
        if let Err(e) = sampler.tick(slow) {
            // Degraded or I/O: cursors were not saved, so nothing is lost; retry next tick.
            // #92: a full log disk must not end the process.
            watchdog::log::say(&format!("agentdog run: {e}"));
        }
        if let Some(w) = wd.as_mut()
            && w.due()
        {
            w.tick();
        }
        if opts.once {
            break;
        }
        let start = Instant::now();
        while start.elapsed() < opts.interval {
            if STOP.load(Ordering::SeqCst) {
                break 'run;
            }
            std::thread::sleep(Duration::from_millis(200).min(opts.interval));
        }
        if STOP.load(Ordering::SeqCst) {
            break;
        }
    }
    // #91: alerts still queued are written now, or counted as lost.
    if let Some(w) = wd.as_mut() {
        w.stop(opts.once);
    }
    Ok(())
}

/// Parsed `events` options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EventsOptions {
    pub state_dir: Option<PathBuf>,
    pub since: Option<String>,
    pub limit: Option<usize>,
}

/// Parses the words after `events`.
pub fn parse_events(args: &[String]) -> Result<EventsOptions, ()> {
    let mut o = EventsOptions::default();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next().filter(|v| !v.is_empty()).ok_or(())?;
        match flag.as_str() {
            "--state-dir" => o.state_dir = Some(absolute(value)),
            "--since" => o.since = Some(value.clone()),
            "--limit" => o.limit = Some(value.parse().map_err(|_| ())?),
            _ => return Err(()),
        }
    }
    Ok(o)
}

/// Stored events as JSON lines, oldest first; reads without the lock.
pub fn events(o: &EventsOptions) -> Result<String, String> {
    let dir = state::resolve_dir(o.state_dir.as_deref()).ok_or("no state directory")?;
    let r = store::read_events(&dir, o.since.as_deref(), o.limit.unwrap_or(1000))
        .map_err(|e| format!("cannot read events: {e}"))?;
    let mut out = String::new();
    for v in r.events {
        out.push_str(&v.to_string());
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(s: &[&str]) -> Vec<String> {
        s.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn parse_run_options() {
        let o = parse(&words(&[
            "--once",
            "--interval",
            "5",
            "--state-dir",
            "/s",
            "--hook-log",
            "/h.jsonl",
            "--repo-root",
            "/r",
            "--mcp-tools",
            "/t/files.json",
        ]))
        .unwrap();
        assert!(o.once);
        assert_eq!(o.interval, Duration::from_secs(5));
        assert_eq!(o.state_dir, Some(PathBuf::from("/s")));
        assert_eq!(o.hook_logs, vec![PathBuf::from("/h.jsonl")]);
        assert_eq!(o.repos, vec![PathBuf::from("/r")]);
        assert_eq!(o.mcp_tools, vec![PathBuf::from("/t/files.json")]);
        for bad in [
            &["--interval", "0"][..],
            &["--interval"],
            &["--bogus", "x"],
            &["--state-dir", "/a", "--state-dir", "/b"],
        ] {
            assert_eq!(parse(&words(bad)), Err(()), "{bad:?}");
        }
        assert!(parse_events(&words(&["--limit", "x"])).is_err());
    }

    /// A temp home with a Claude config, a repository and a tools file.
    fn fixture(tag: &str) -> PathBuf {
        let t = std::env::temp_dir().join(format!("agentdog-smp-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let line = json!({"type": "assistant", "sessionId": "s1", "cwd": t.join("repo"),
            "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read", "input": {}}]}});
        std::fs::create_dir_all(t.join("home/.claude/projects/p")).unwrap();
        std::fs::create_dir_all(t.join("repo")).unwrap();
        std::fs::write(
            t.join("home/.claude/projects/p/s.jsonl"),
            format!("{line}\n"),
        )
        .unwrap();
        std::fs::write(t.join("tools.json"), r#"{"tools":[{"name":"a"}]}"#).unwrap();
        t
    }

    fn opts(t: &Path) -> Options {
        Options {
            once: true,
            claude_config: Some(t.join("home/.claude")),
            mcp_tools: vec![t.join("tools.json")],
            ..Options::default()
        }
    }

    /// #75 (T13): the inventory baseline would pass its size limit, which only a limit
    /// lowered here can cause. One gap event names the file and the reason, however many
    /// ticks repeat it; nothing is written; the next tick that can write records it.
    #[test]
    fn baseline_over_its_limit_is_one_gap_event() {
        let t = fixture("overlimit");
        let home = t.join("home");
        let env = move |k: &str| (k == "HOME").then(|| home.clone().into_os_string());
        let dir = t.join("state");
        let mut s = Sampler::open(opts(&t), dir.clone(), &env).unwrap();
        let file = dir.join(inventory::BASELINE_FILE_NAME);
        inventory::BASELINE_LIMIT_IN_TEST.set(Some(64));
        for _ in 0..3 {
            s.tick(true).unwrap();
            assert!(!file.exists());
        }
        inventory::BASELINE_LIMIT_IN_TEST.set(None);
        s.tick(true).unwrap();
        assert!(file.exists());
        let stored = crate::store::read_events(&dir, None, 1_000).unwrap().events;
        let gaps: Vec<&Value> = stored
            .iter()
            .map(|e| &e["gap"])
            .filter(|g| g["path"].is_string())
            .collect();
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert_eq!(gaps[0]["reason"], "baseline_over_limit");
        assert!(
            gaps[0]["path"]
                .as_str()
                .unwrap()
                .ends_with("inventory-baseline.json")
        );
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn append_failure_leaves_cursors_enrolment_and_mcp_baseline_unchanged() {
        let t = fixture("appendfail");
        let home = t.join("home");
        let env = move |k: &str| (k == "HOME").then(|| home.clone().into_os_string());
        let dir = t.join("state");
        let mut s = Sampler::open(opts(&t), dir.clone(), &env).unwrap();
        s.store.fail_after_bytes = Some(0);
        assert!(s.tick(true).is_err());
        for f in [CURSORS_FILE, ENROLLED_FILE, state::MCP_BASELINE_FILE] {
            assert!(!dir.join(f).exists(), "{f} written before the append");
        }
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn drift_is_reported_again_after_a_failed_append() {
        let t = fixture("redrift");
        let home = t.join("home");
        let env = move |k: &str| (k == "HOME").then(|| home.clone().into_os_string());
        let mut s = Sampler::open(opts(&t), t.join("state"), &env).unwrap();
        s.tick(true).unwrap();
        std::fs::write(
            t.join("tools.json"),
            r#"{"tools":[{"name":"a"},{"name":"b"}]}"#,
        )
        .unwrap();
        s.store.fail_after_bytes = Some(0);
        assert!(s.tick(true).is_err());
        s.store.fail_after_bytes = None;
        s.tick(true).unwrap();
        let stored = store::read_events(&t.join("state"), None, 10_000).unwrap();
        let added = stored
            .events
            .iter()
            .filter(|e| e["finding"]["rule"] == "mcp.tool_added")
            .count();
        assert_eq!(added, 1);
        let _ = std::fs::remove_dir_all(&t);
    }
}
