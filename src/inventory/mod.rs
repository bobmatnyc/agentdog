//! `agentdog inventory`: a bounded, read-only inventory of installed agent skills, global
//! npm packages and agent CLI launchers, with advisory and provenance findings.
//!
//! Why: issue #12. A malicious release or a swapped skill is only visible if something
//! records what is installed, at which version, and whether it changed. Nothing found is
//! ever executed or sourced; versions come from manifests only.
//! What: `parse` reads the subcommand options; `run` expands roots (defaults, or only the
//! explicit roots when any is given), scans them with `scan::Scanner`, compares skills to
//! the baseline in `--state-dir` by `SKILL.md` and by every other file in the skill
//! folder (`skill_files`, #70), matches packages against `catalog::ADVISORIES`, and
//! renders JSON or text. Each discovered harness with no log adapter is an adapter gap
//! (`adapters`, #18); any gap makes coverage `degraded`. Agent and MCP config files under
//! the config roots get their own baseline section and a hidden-character check
//! (`config`, #17); the MCP servers in them are listed with an unpinned-launch check and
//! an advisory match (`mcp`, #19). Exit 0 when at least one root was scanned, 1 when
//! none was.
//! Test: `parse_inventory_options`, `budgets_emit_gaps_not_silence`, `tests/inventory.rs`.
// See #12

mod adapters;
mod baseline;
// #76: files, bytes and directory entries per owner.
mod budget;
mod catalog;
mod config;
// #75: fixed-size names for paths the baseline could not read.
mod digest;
mod fsx;
// #76: the owners of the loaded baseline.
mod known;
mod manifest;
pub mod mcp;
#[cfg(test)]
mod owner_tests;
// #76: known owners first, each from its own share.
mod owner_scan;
// #8: project settings of a newly discovered repository (research gap 8).
pub mod project;
mod roots;
mod scan;
// #70: the files in a skill folder besides `SKILL.md`.
mod skill_files;
// #75: skill roots against the baseline: unread entries, deleted roots.
mod skill_roots;
// #76: skill roots listed before any `SKILL.md` is read.
mod skill_scan;

/// #8: the sampler shares the state directory and must not reuse this name.
#[cfg(test)]
pub use baseline::{FILE_NAME as BASELINE_FILE_NAME, LIMIT_IN_TEST as BASELINE_LIMIT_IN_TEST};
pub(crate) use manifest::printable;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::{Value, json};

use crate::time::rfc3339;
pub use roots::Kind;
use roots::Root;
pub use scan::Limits;
use scan::{Item, ItemKind, Scanner};
use skill_roots::SkillRoots;

/// Parsed `inventory` options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    pub text: bool,
    /// Explicit roots; when any is given the default table is not used at all.
    pub roots: Vec<(Kind, PathBuf)>,
    pub state_dir: Option<PathBuf>,
}

/// Parses the words after `inventory`; `Err` means usage error.
pub fn parse(args: &[String]) -> Result<Options, ()> {
    let mut opts = Options::default();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let kind = match flag.as_str() {
            "--json" => {
                opts.text = false;
                continue;
            }
            "--text" => {
                opts.text = true;
                continue;
            }
            "--skill-root" => Some(Kind::Skills),
            "--npm-root" => Some(Kind::Npm),
            "--bin-root" => Some(Kind::Bin),
            "--allow-root" => Some(Kind::Allow),
            "--deny-root" => Some(Kind::Deny),
            // #17: an enrolled repository; its agent and MCP config files are tracked.
            "--repo-root" => Some(Kind::Config),
            "--state-dir" => None,
            _ => return Err(()),
        };
        let value = it.next().filter(|v| !v.is_empty()).ok_or(())?;
        let path = absolute(Path::new(value));
        match kind {
            Some(k) => opts.roots.push((k, path)),
            None if opts.state_dir.is_none() => opts.state_dir = Some(path),
            None => return Err(()),
        }
    }
    Ok(opts)
}

/// Makes a relative path absolute against the working directory.
fn absolute(p: &Path) -> PathBuf {
    if p.is_absolute() {
        return p.to_path_buf();
    }
    std::env::current_dir().map_or_else(|_| p.to_path_buf(), |cwd| cwd.join(p))
}

/// #38: the default roots of the given kinds, for `first-run`'s launcher and package
/// signals. A row whose variable is unset is left out; `run` still refuses an unset
/// `HOME`.
pub fn default_roots(
    env: &dyn Fn(&str) -> Option<OsString>,
    kinds: &[Kind],
) -> Vec<(Kind, PathBuf)> {
    roots::defaults(env)
        .0
        .into_iter()
        .filter(|r| kinds.contains(&r.kind))
        .map(|r| (r.kind, r.path))
        .collect()
}

/// The state of one baseline section, for the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    NotConfigured,
    FirstRun(Result<(), fsx::Reason>),
    Loaded,
    Unreadable(fsx::Reason),
}

/// The baseline of this run: the file as loaded, empty when there was none, and the
/// state of each section.
struct Baseline {
    stored: baseline::Stored,
    skills: Section,
    config: Section,
    files: Section,
    /// #75: skills of this run that the baseline did not read, so they are not new.
    unread: BTreeSet<String>,
}

impl Baseline {
    fn all(section: Section) -> Baseline {
        Baseline {
            stored: baseline::Stored::default(),
            skills: section,
            config: section,
            files: section,
            unread: BTreeSet::new(),
        }
    }

    /// Takes the baseline as `loaded` before the scan (#76), and records what it lacks: all of it on a first run, or the
    /// sections an older build did not write (#17, #70).
    fn open(
        (dir, mut loaded): (&Path, baseline::Loaded),
        scanner: &mut Scanner,
        config: &config::ConfigScan,
        skill_files: &skill_files::SkillFiles,
        skill_roots: &SkillRoots,
        capped_skills: &[digest::Digest],
        at: String,
    ) -> Baseline {
        // `with_config` is false when the config section stays as an older build wrote it.
        let found = |scanner: &Scanner, with_config: bool| {
            let mut capped = capped_skills.to_vec();
            capped.extend(config.capped_ids().filter(|_| with_config));
            capped.sort_unstable();
            capped.dedup();
            let rest = capped.len() > MAX_CAPPED;
            capped.truncate(MAX_CAPPED);
            let mut new = baseline::Stored {
                created_at: Some(at.clone()),
                rest,
                capped,
                config: Some(config.recorded()),
                skills: skill_files::recorded(scanner.items.values(), skill_files),
                skill_files: true,
                ..Default::default()
            };
            skill_roots.record(scanner, &mut new);
            new
        };
        if loaded == baseline::Loaded::FirstRun {
            let new = found(scanner, true);
            match record(&mut scanner.gaps, dir, &new, None) {
                // #75: another process recorded the baseline first; compare with that one.
                Ok(baseline::Published::Overtaken) => loaded = baseline::load(dir),
                done => return Baseline::all(Section::FirstRun(done.map(|_| ()))),
            }
        }
        let (stored, stamp) = match loaded {
            baseline::Loaded::Present(stored, stamp) => (stored, stamp),
            baseline::Loaded::Unreadable(r) => {
                scanner.gap(dir.join(baseline::FILE_NAME), r);
                return Baseline::all(Section::Unreadable(r));
            }
            // Recorded by another process and removed again since.
            baseline::Loaded::FirstRun => {
                let r = fsx::Reason::ChangedDuringScan;
                scanner.gap(dir.join(baseline::FILE_NAME), r);
                return Baseline::all(Section::Unreadable(r));
            }
        };
        let mut out = Baseline::all(Section::Loaded);
        if stored.config.is_none() || !stored.skill_files {
            // The sections the file has are kept; each other one is a first run.
            let full = stored.completed(found(scanner, stored.config.is_none()));
            let written = match record(&mut scanner.gaps, dir, &full, Some(stamp)) {
                Ok(baseline::Published::Written) => Ok(()),
                Ok(baseline::Published::Overtaken) => Err(fsx::Reason::ChangedDuringScan),
                Err(r) => Err(r),
            };
            if stored.config.is_none() {
                out.config = Section::FirstRun(written);
            }
            if !stored.skill_files {
                out.files = Section::FirstRun(written);
            }
        }
        out.unread = skill_roots.unread_before(scanner, &stored);
        let file = dir.join(baseline::FILE_NAME);
        let lost = skill_roots.lost(scanner, &stored, &file);
        scanner.gaps.extend(lost);
        // A skill with a recorded folder and no hash; `skill_files::compare` names the rest.
        let half = out.unread.iter().filter(|k| stored.skills.contains_key(*k));
        let half = half.map(|k| scan::Gap::new(k.into(), fsx::Reason::NotInBaseline));
        scanner.gaps.extend(half);
        out.stored = stored;
        out
    }
}

/// Writes the baseline; a failed write is a gap on the baseline file.
fn record(
    gaps: &mut Vec<scan::Gap>,
    dir: &Path,
    stored: &baseline::Stored,
    loaded: Option<baseline::Stamp>,
) -> Result<baseline::Published, fsx::Reason> {
    let written = baseline::write(dir, stored, loaded);
    if let Err(r) = written {
        gaps.push(scan::Gap::new(dir.join(baseline::FILE_NAME), r));
    }
    written
}

/// #75: digests of roots past the root cap kept in a baseline; more set its `rest` flag.
const MAX_CAPPED: usize = 4_096;

/// The finished inventory, ready to render.
pub struct Report {
    scanner: Scanner,
    allow: Vec<Root>,
    baseline: Baseline,
    /// #17: config files found (path, class, hash).
    config: config::ConfigScan,
    /// #70: files read in each skill folder, and the comparison.
    skill_files: skill_files::SkillFiles,
    folders: BTreeMap<String, skill_files::Verdict>,
    findings: Vec<Value>,
    /// #18: discovered harnesses with no log adapter; kept apart from scanner gaps.
    adapter_gaps: Vec<adapters::AdapterGap>,
    collected_at: SystemTime,
    limits: Limits,
}

/// Runs the inventory. `env` looks up environment variables.
///
/// `Err` with a message when a required variable (`HOME`) is unset or not absolute: the
/// built-in deny rows hang off it, so the scan refuses to run rather than run without
/// them. This holds with explicit roots too. The caller exits 2.
pub fn run(
    opts: &Options,
    limits: Limits,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Report, String> {
    let collected_at = SystemTime::now();
    let explicit = !opts.roots.is_empty();
    let (defaults, skipped) = roots::defaults(env);
    // #12: never drop the deny rows silently; refuse instead.
    let unset: BTreeSet<&str> = skipped
        .iter()
        .filter(|u| u.gap == Some(fsx::Reason::UnsetEnv))
        .map(|u| u.variable)
        .collect();
    if !unset.is_empty() {
        return Err(format!(
            "agentdog inventory: {} is unset or not an absolute path ({}); the credential \
             deny list needs it",
            unset.into_iter().collect::<Vec<_>>().join(", "),
            fsx::Reason::UnsetEnv.as_str()
        ));
    }
    let all: Vec<Root> = if explicit {
        let class = |k: Kind| match k {
            Kind::Skills => "explicit_skills",
            Kind::Npm => "explicit_npm",
            Kind::Bin => "explicit_bin",
            Kind::Allow => "explicit_allow",
            Kind::Deny => "explicit_deny",
            Kind::Config => "explicit_repo",
        };
        let roots = opts.roots.iter().map(|(k, p)| Root {
            kind: *k,
            class: class(*k),
            path: p.clone(),
        });
        // The built-in deny list applies with explicit roots too.
        let deny = defaults.into_iter().filter(|r| r.kind == Kind::Deny);
        roots.chain(deny).collect()
    } else {
        defaults
    };
    // Deny roots never count against the root cap and are never dropped.
    let (deny, mut all): (Vec<Root>, Vec<Root>) =
        all.into_iter().partition(|r| r.kind == Kind::Deny);
    let dropped = all.split_off(all.len().min(limits.max_roots));
    // #73: the baseline records a config root past the cap as not read.
    let capped_skills = dropped.iter().filter(|r| r.kind == Kind::Skills);
    let capped_skills: Vec<PathBuf> = capped_skills.map(|r| r.path.clone()).collect();
    let capped = dropped.iter().filter(|r| r.kind == Kind::Config);
    let capped: Vec<PathBuf> = capped.map(|r| r.path.clone()).collect();
    // #17: config roots get a policy of their own; they never widen where a skill,
    // package or launcher link may lead.
    let (config_roots, all): (Vec<Root>, Vec<Root>) =
        all.into_iter().partition(|r| r.kind == Kind::Config);
    // Scan roots and allow roots are both allowed link destinations, in canonical form.
    // A deny root is matched both as given and resolved.
    let canonical = |r: &Root| fsx::resolve(&r.path).ok().map(|x| x.canonical);
    let denied: Vec<PathBuf> = deny
        .iter()
        .flat_map(|r| [Some(r.path.clone()), canonical(r)])
        .flatten()
        .collect();
    let config_policy = fsx::Policy::new(
        config_roots.iter().filter_map(canonical).collect(),
        denied.clone(),
    );
    let policy = fsx::Policy::new(all.iter().filter_map(canonical).collect(), denied);
    // #76: loaded before the scan, so that its owners get their shares first.
    let loaded = opts.state_dir.as_deref().map(baseline::load);
    let known = known::Known::new(loaded.as_ref().and_then(baseline::Loaded::stored));
    let mut scanner = Scanner::new(limits, policy);
    for r in dropped {
        scanner.gap(r.path, fsx::Reason::RootCap);
    }
    let (mut allow, scan_roots): (Vec<Root>, Vec<Root>) =
        all.into_iter().partition(|r| r.kind == Kind::Allow);
    allow.extend(deny);
    // #17: config roots come last in the report, after the skill, npm and bin roots.
    let roots = scan_roots.into_iter().chain(config_roots);
    let config = config::Scan::new(&config_policy, !explicit);
    let (config, skill_files) = owner_scan::run(
        &mut scanner,
        &known,
        roots.enumerate().collect(),
        &capped,
        config,
        !explicit,
    );
    let skill_roots = SkillRoots::new(&scanner);
    let capped_skills = skill_roots.capped_ids(&capped_skills);
    let baseline = match opts.state_dir.as_ref().zip(loaded) {
        None => Baseline::all(Section::NotConfigured),
        Some((dir, loaded)) => {
            let at = rfc3339(collected_at);
            Baseline::open(
                (dir, loaded),
                &mut scanner,
                &config,
                &skill_files,
                &skill_roots,
                &capped_skills,
                at,
            )
        }
    };
    let stored = &baseline.stored;
    let mut findings = findings(&scanner, &baseline);
    // #70: file findings name a skill and a file; never a hash or content.
    // #73: a skill the baseline could not record is a gap too, not a new skill.
    let recorded = |s: &str| {
        stored.skills.get(s).is_some_and(|b| b.hash.is_some()) || baseline.unread.contains(s)
    };
    let compared = match baseline.files {
        Section::Loaded => skill_files::compare(
            &skill_files,
            stored,
            &recorded,
            &|skill| skill_roots.looked_for(skill),
            &mut scanner.gaps,
        ),
        Section::FirstRun(_) => skill_files::first_run(&skill_files),
        _ => Default::default(),
    };
    findings.extend(compared.findings);
    // #17: config findings hold a path, kind, class and line; never a hash or a value.
    let recorded = (baseline.config == Section::Loaded).then_some(stored);
    findings.extend(config::findings(&config, recorded, &mut scanner.gaps));
    // #19: unpinned MCP launches and advisory matches name a server and a file only.
    findings.extend(mcp::findings(&config.mcp));
    // #18: a harness agentdog cannot read logs for is a named coverage gap.
    let adapter_gaps = adapters::gaps(&scanner);
    Ok(Report {
        scanner,
        allow,
        baseline,
        config,
        skill_files,
        folders: compared.verdicts,
        findings,
        adapter_gaps,
        collected_at,
        limits,
    })
}

/// What `config_check` found.
pub struct ConfigCheck {
    /// Finding objects with names, paths and rule ids only.
    pub findings: Vec<Value>,
    /// #73: config paths not read or not comparable: how many, by path and reason. A
    /// file in a listed directory counts under the directory.
    pub gaps: BTreeMap<(String, &'static str), u64>,
    /// #73: why nothing was compared: the baseline file and the reason.
    pub no_baseline: Option<(String, &'static str)>,
    /// The pending MCP baseline update.
    pub pending: Option<mcp::drift::Pending>,
}

/// #8: the sampler's config-integrity check (research gap 1) and MCP drift (gap 3).
///
/// Why: the sampler must re-run the inventory's config checks on a timer without a second
/// implementation of them, and without writing a baseline that would mislead a later
/// `agentdog inventory` run against the same state directory.
/// What: when `inventory-baseline.json` is absent, runs the full `run` once over the
/// default roots plus `repos`, which records skills and config together. Then scans the
/// home directory and `repos` as config roots with `config::scan`, compares them with
/// the baseline's config section (`config::findings`), adds `mcp::findings`, and adds
/// `mcp::drift::check` over the same servers, the enrolled lockfiles and `tool_files`.
/// `Err` when `HOME` is unset, as `run` does.
/// Test: `config_drift_reaches_the_event_store` and
/// `unlistable_config_directory_is_one_gap_event` in `tests/sampler.rs`.
pub fn config_check(
    state_dir: &Path,
    repos: &[PathBuf],
    tool_files: &[PathBuf],
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<ConfigCheck, String> {
    config_check_in(Limits::default(), state_dir, repos, tool_files, env)
}

/// `config_check` under `limits`, which tests shrink.
fn config_check_in(
    limits: Limits,
    state_dir: &Path,
    repos: &[PathBuf],
    tool_files: &[PathBuf],
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<ConfigCheck, String> {
    let home = env("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or("HOME is unset or not an absolute path")?;
    let file = state_dir.join(baseline::FILE_NAME);
    // #73: a baseline that cannot be written is named, not left out.
    let mut unwritten = None;
    if !file.exists() {
        let mut roots = default_roots(env, &[Kind::Skills, Kind::Npm, Kind::Bin, Kind::Allow]);
        roots.push((Kind::Config, home.clone()));
        roots.extend(repos.iter().map(|r| (Kind::Config, r.clone())));
        let opts = Options {
            text: false,
            roots,
            state_dir: Some(state_dir.to_path_buf()),
        };
        if let Section::FirstRun(Err(r)) = run(&opts, limits, env)?.baseline.skills {
            unwritten = Some(r);
        }
    }
    let config_roots: Vec<Root> = std::iter::once(home)
        .chain(repos.iter().cloned())
        .map(|path| Root {
            kind: Kind::Config,
            class: "sampler_config",
            path,
        })
        .collect();
    let allowed = config_roots
        .iter()
        .filter_map(|r| fsx::resolve(&r.path).ok().map(|x| x.canonical))
        .collect();
    let policy = fsx::Policy::new(allowed, project::deny_paths(env));
    // #76: repositories in the baseline are read before newly enrolled ones.
    let loaded = baseline::load(state_dir);
    let known = known::Known::new(loaded.stored());
    let mut scanner = Scanner::new(limits, fsx::Policy::default());
    let scan = owner_scan::config_only(&mut scanner, &known, config_roots, &policy);
    let (stored, failed) = match loaded {
        baseline::Loaded::Present(s, _) if s.config.is_some() => (Some(s), None),
        baseline::Loaded::Unreadable(r) => (None, Some(r)),
        // Not written, or written before config tracking.
        _ => (None, Some(unwritten.unwrap_or(fsx::Reason::NotInBaseline))),
    };
    // #75: in place and compared with, but a step after that failed.
    let unsynced = unwritten.filter(|_| stored.is_some());
    scanner
        .gaps
        .extend(unsynced.map(|r| scan::Gap::new(file.clone(), r)));
    let mut findings = config::findings(&scan, stored.as_ref(), &mut scanner.gaps);
    findings.extend(mcp::findings(&scan.mcp));
    // #8: the MCP baseline update is committed by the caller after a durable append.
    let drift = mcp::drift::check(state_dir, &scan.mcp, repos, tool_files, env);
    findings.extend(drift.findings);
    Ok(ConfigCheck {
        findings,
        gaps: scan.gap_counts(&scanner.gaps),
        no_baseline: failed.map(|r| (skill_files::skill_key(&file), r.as_str())),
        pending: drift.pending,
    })
}

/// The JSON status of a baseline section; `count` names the entry count when loaded.
fn state_json(state: Section, count: (&str, usize)) -> Value {
    match state {
        Section::NotConfigured => json!({"status": "not_configured"}),
        Section::FirstRun(w) => json!({"status": "first_run", "written": w.is_ok()}),
        Section::Loaded => {
            let mut v = json!({"status": "loaded"});
            v[count.0] = json!(count.1);
            v
        }
        Section::Unreadable(r) => json!({"status": "unreadable", "reason": r.as_str()}),
    }
}

/// One gap of the report; `count` only when it stands for paths it cannot name (#75).
fn gap_json(g: &scan::Gap) -> Value {
    let mut v = json!({"path": g.path.to_string_lossy(), "reason": g.reason.as_str()});
    if let Some(n) = g.count {
        v["count"] = json!(n);
    }
    v
}

/// A skill's `SKILL.md` provenance against the baseline.
fn provenance(item: &Item, baseline: &Baseline) -> &'static str {
    match baseline.skills {
        Section::NotConfigured => "unrecorded",
        Section::FirstRun(_) => "first_run",
        Section::Unreadable(_) => "unknown",
        Section::Loaded => {
            let stored = &baseline.stored;
            let key = skill_files::skill_key(&item.path);
            let old = stored.skills.get(&key);
            match (&item.content_hash, old.and_then(|s| s.hash.as_ref())) {
                (None, _) => "unknown",
                (Some(_), None) if baseline.unread.contains(&key) => "unknown",
                (Some(_), None) => "new_since_baseline",
                (Some(h), Some(b)) if h == b => "baseline",
                (Some(_), Some(_)) => "changed_since_baseline",
            }
        }
    }
}

/// #70: the provenance of a whole skill. A matching `SKILL.md` is `baseline` only when
/// every other file in the folder was read, now and in the baseline, and matches too.
fn skill_provenance(
    item: &Item,
    baseline: &Baseline,
    folder: Option<skill_files::Verdict>,
) -> &'static str {
    use skill_files::Verdict;
    match (provenance(item, baseline), folder) {
        ("baseline" | "unknown", Some(Verdict::Changed)) => "changed_since_baseline",
        ("baseline", Some(Verdict::Same)) => "baseline",
        ("baseline", Some(Verdict::FirstRun)) => "first_run",
        ("baseline", _) => "unknown",
        (manifest, _) => manifest,
    }
}

/// Advisory matches for packages, provenance findings for skills.
fn findings(scanner: &Scanner, baseline: &Baseline) -> Vec<Value> {
    let mut out = Vec::new();
    for item in scanner.items.values() {
        let path = item.path.to_string_lossy();
        match item.kind {
            ItemKind::NpmPackage => {
                let version = item.version.as_deref().unwrap_or_default();
                for a in catalog::advisories_for(&item.name, version) {
                    out.push(json!({
                        "rule": "package.advisory_match", "severity": "high",
                        "name": item.name, "version": version, "path": path,
                        "advisory": {"id": a.id, "kind": a.kind, "reference": a.reference},
                    }));
                }
            }
            ItemKind::Skill => {
                let rule = match provenance(item, baseline) {
                    "new_since_baseline" => "skill.unknown_provenance",
                    "changed_since_baseline" => "skill.changed_since_baseline",
                    _ => continue,
                };
                let old = baseline
                    .stored
                    .skills
                    .get(&skill_files::skill_key(&item.path));
                out.push(json!({
                    "rule": rule, "severity": "medium", "name": item.name, "path": path,
                    "content_hash": item.content_hash,
                    "baseline_hash": old.and_then(|s| s.hash.as_ref()),
                }));
            }
            ItemKind::CliLauncher => {}
        }
    }
    out
}

impl Report {
    /// #32: harness labels of the agent clients found, for `agentdog models`.
    pub fn harnesses(&self) -> BTreeSet<&'static str> {
        self.scanner
            .items
            .values()
            .filter_map(|i| i.harness)
            .collect()
    }

    /// #38: agent launchers and npm packages found, as `(signal, harness, entry path)`
    /// with signal `launcher` or `npm_package`. The entry path is the first directory
    /// entry that reached the item, not its resolved target.
    pub fn agent_entries(&self) -> Vec<(&'static str, &'static str, PathBuf)> {
        let signal = |k: ItemKind| match k {
            ItemKind::CliLauncher => Some("launcher"),
            ItemKind::NpmPackage => Some("npm_package"),
            ItemKind::Skill => None,
        };
        self.scanner
            .items
            .values()
            .filter_map(|i| {
                let path = i.aliases.first().map_or(&i.path, |a| &a.path);
                Some((signal(i.kind)?, i.harness?, path.clone()))
            })
            .collect()
    }

    /// #38: every coverage gap as `(path, reason)`, for `first-run`.
    pub fn gap_list(&self) -> Vec<(PathBuf, &'static str)> {
        let gaps = &self.scanner.gaps;
        gaps.iter()
            .map(|g| (g.path.clone(), g.reason.as_str()))
            .collect()
    }

    /// #48: launchers found but over the per-file size cap, so not hashed, as
    /// `(gap path, entry path, size in bytes)`. The gap path is the `over_size_cap` gap
    /// this launcher left in `gap_list`; the entry path is as in `agent_entries`.
    pub fn oversize_launchers(&self) -> Vec<(PathBuf, PathBuf, u64)> {
        let s = &self.scanner;
        let launchers = s.items.values().filter(|i| i.kind == ItemKind::CliLauncher);
        launchers
            .filter_map(|i| {
                let size = *s.oversize.get(&i.path)?;
                let entry = i.aliases.first().map_or(&i.path, |a| &a.path);
                Some((i.path.clone(), entry.clone(), size))
            })
            .collect()
    }

    /// 0 when at least one root was scanned, 1 when none was.
    pub fn exit_code(&self) -> u8 {
        u8::from(!self.scanner.roots.iter().any(|r| r.outcome == Ok(true)))
    }

    fn coverage(&self) -> &'static str {
        // #18: an installed harness with no adapter degrades coverage like a scanner gap.
        if self.scanner.gaps.is_empty() && self.adapter_gaps.is_empty() {
            "ok"
        } else {
            "degraded"
        }
    }

    fn baseline_json(&self) -> Value {
        let skills = self.baseline.stored.skills.values();
        let hashed = skills.filter(|s| s.hash.is_some()).count();
        state_json(self.baseline.skills, ("skills", hashed))
    }

    fn config_baseline_json(&self) -> Value {
        let config = self.baseline.stored.config.as_ref();
        let files = config.map_or(0, |c| c.files.len());
        state_json(self.baseline.config, ("files", files))
    }

    fn files_baseline_json(&self) -> Value {
        let skills = self.baseline.stored.skills.values();
        let recorded = skills.filter(|s| s.files.is_some()).count();
        state_json(self.baseline.files, ("skills", recorded))
    }

    fn item_json(&self, item: &Item) -> Value {
        let aliases: Vec<Value> = item
            .aliases
            .iter()
            .map(
                |a| json!({"path": a.path.to_string_lossy(), "linked": a.hops > 0, "hops": a.hops}),
            )
            .collect();
        let mut v = json!({
            "kind": item.kind.as_str(), "name": item.name, "version": item.version,
            "harness": item.harness, "location_class": item.location_class,
            "source": item.source, "path": item.path.to_string_lossy(),
            "aliases": aliases, "content_hash": item.content_hash,
        });
        match item.kind {
            ItemKind::Skill => {
                let key = skill_files::skill_key(&item.path);
                let verdict = self.folders.get(&key).copied();
                v["provenance"] = json!(skill_provenance(item, &self.baseline, verdict));
                if let Some(f) = self.skill_files.get(&key) {
                    v["files"] = json!({"hashed": f.files.len(), "complete": f.unread.is_empty()});
                }
            }
            ItemKind::NpmPackage => v["bins"] = json!(item.bins),
            ItemKind::CliLauncher => {}
        }
        v
    }

    fn value(&self) -> Value {
        let s = &self.scanner;
        let mut roots: Vec<Value> = s
            .roots
            .iter()
            .map(|r| {
                let mut v = json!({"kind": r.root.kind.as_str(), "class": r.root.class,
                    "path": r.root.path.to_string_lossy()});
                match r.outcome {
                    Ok(true) => v["status"] = json!("scanned"),
                    Ok(false) => v["status"] = json!("absent"),
                    Err(reason) => {
                        v["status"] = json!("gap");
                        v["reason"] = json!(reason.as_str());
                    }
                }
                v
            })
            .collect();
        roots.extend(self.allow.iter().map(|r| {
            json!({"kind": r.kind.as_str(), "class": r.class, "path": r.path.to_string_lossy(), "status": r.kind.as_str()})
        }));
        let unresolved: BTreeMap<&str, usize> = s
            .links
            .unresolved
            .iter()
            .map(|(r, n)| (r.as_str(), *n))
            .collect();
        let l = self.limits;
        let mut v = json!({
            "schema_version": 1,
            "agentdog_version": env!("CARGO_PKG_VERSION"),
            "collected_at": rfc3339(self.collected_at),
            "coverage": self.coverage(),
            "limits": {"max_files": l.max_files, "max_bytes": l.max_bytes,
                "max_file_bytes": l.max_file_bytes, "max_time_ms": l.max_time.as_millis() as u64,
                "max_dir_candidates": l.max_dir_candidates, "max_roots": l.max_roots},
            "usage": {"files": s.files, "bytes": s.bytes,
                "elapsed_ms": s.elapsed().as_millis() as u64},
            "baseline": self.baseline_json(),
            "roots": roots,
            "links": {"entries": s.links.entries, "resolved": s.links.resolved,
                "unresolved": unresolved},
            "items": s.items.values().map(|i| self.item_json(i)).collect::<Vec<_>>(),
            "findings": self.findings,
            "gaps": s.gaps.iter().map(gap_json).collect::<Vec<_>>(),
        });
        // #17: tracked config files (path and class) and the config baseline status.
        v["config"] = self.config.json(self.config_baseline_json());
        // #70: whether the skill folder files were compared, or recorded this run.
        v["skill_files"] = json!({"baseline": self.files_baseline_json()});
        // #19: each MCP server's harness, file, name, program, package and exact version.
        v["mcp_servers"] = mcp::json(&self.config.mcp);
        // #18: adapter gaps and the planned adapter order, beside `gaps`.
        v["adapter_gaps"] = adapters::json(&self.adapter_gaps);
        v["adapter_priority"] = json!(adapters::priority_names());
        v
    }

    /// The JSON document followed by a newline, with invisible characters escaped (#70).
    pub fn to_json(&self) -> String {
        format!("{}\n", manifest::json_escaped(&self.value().to_string()))
    }

    /// A human-readable summary: counts, items, findings and gaps. Names and paths are
    /// escaped with `manifest::printable`, since a directory name is attacker-chosen.
    pub fn to_text(&self) -> String {
        use manifest::printable as p;
        let s = &self.scanner;
        let mut out = String::new();
        let _ = writeln!(out, "agentdog inventory");
        let _ = writeln!(out, "coverage: {}", self.coverage());
        let _ = writeln!(
            out,
            "baseline: {}",
            self.baseline_json()["status"].as_str().unwrap_or("?")
        );
        // #17: config files tracked, and whether this run recorded their baseline.
        let config_baseline = self.config_baseline_json();
        let _ = writeln!(
            out,
            "config files: {}  config baseline: {}",
            self.config.files.len(),
            config_baseline["status"].as_str().unwrap_or("?")
        );
        // #70: says when the skill folder files were recorded, not compared.
        let files_baseline = self.files_baseline_json();
        let _ = writeln!(
            out,
            "skill files: {}  skill files baseline: {}",
            self.skill_files
                .values()
                .map(|f| f.files.len())
                .sum::<usize>(),
            files_baseline["status"].as_str().unwrap_or("?")
        );
        let _ = writeln!(out, "mcp servers: {}", self.config.mcp.len()); // #19
        let _ = writeln!(
            out,
            "items: {}  findings: {}  gaps: {}  links: {} ({} resolved)",
            s.items.len(),
            self.findings.len(),
            s.gaps.len(),
            s.links.entries,
            s.links.resolved
        );
        out.push('\n');
        for i in s.items.values() {
            let _ = writeln!(
                out,
                "{:<13} {:<32} {:<14} {:<26} aliases={} {}",
                i.kind.as_str(),
                p(&i.name),
                p(i.version.as_deref().unwrap_or("-")),
                i.location_class,
                i.aliases.len(),
                p(&i.path.to_string_lossy())
            );
        }
        mcp::text(&self.config.mcp, &mut out); // #19
        for f in &self.findings {
            // #17: a hidden-character finding names its first line, never the text.
            let line = f["line"].as_u64().map(|n| format!(":{n}"));
            let _ = writeln!(
                out,
                "FINDING {} {} {}{}",
                f["rule"].as_str().unwrap_or("?"),
                p(f["name"].as_str().unwrap_or("?")),
                p(f["path"].as_str().unwrap_or("?")),
                line.unwrap_or_default()
            );
        }
        for g in &s.gaps {
            let _ = writeln!(
                out,
                "GAP {} {}{}",
                g.reason.as_str(),
                p(&g.path.to_string_lossy()),
                g.count
                    .map_or_else(String::new, |n| format!(" ({n} paths)"))
            );
        }
        // #18: name each adapter gap, so a run with no finding never reads as clean.
        for g in &self.adapter_gaps {
            let found: Vec<String> = g.found.iter().map(|f| p(&f.to_string_lossy())).collect();
            let _ = writeln!(out, "GAP no_adapter {} ({})", g.text(), found.join(", "));
        }
        if !self.adapter_gaps.is_empty() {
            let order = adapters::priority_names().join(", ");
            let _ = writeln!(out, "adapter priority: {order}");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_inventory_options() {
        let o = parse(&words(&[
            "--text",
            "--skill-root",
            "/s",
            "--state-dir",
            "/st",
        ]))
        .unwrap();
        assert!(o.text);
        assert_eq!(o.roots, vec![(Kind::Skills, PathBuf::from("/s"))]);
        assert_eq!(o.state_dir, Some(PathBuf::from("/st")));
        for bad in [
            &["--skill-root"][..],
            &["--bogus"],
            &["--state-dir", "/a", "--state-dir", "/b"],
        ] {
            assert_eq!(parse(&words(bad)), Err(()), "{bad:?}");
        }
        assert_eq!(parse(&[]), Ok(Options::default()));
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("agentdog-inv-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Every budget overrun shows up as a gap with its reason, never as a silent drop.
    #[test]
    fn budgets_emit_gaps_not_silence() {
        let d = tmp("budget");
        let skills = d.join("skills");
        for name in ["a", "b", "c"] {
            std::fs::create_dir_all(skills.join(name)).unwrap();
            std::fs::write(skills.join(name).join("SKILL.md"), "---\nname: x\n---\n").unwrap();
        }
        let opts = Options {
            roots: vec![(Kind::Skills, skills.clone())],
            ..Options::default()
        };
        // A temp HOME: the deny rows expand under it, never under the real home.
        let home = d.clone().into_os_string();
        let temp_home = move |v: &str| (v == "HOME").then(|| home.clone());
        let reasons = |limits: Limits| -> Vec<&'static str> {
            let r = run(&opts, limits, &temp_home).unwrap();
            r.scanner.gaps.iter().map(|g| g.reason.as_str()).collect()
        };
        let base = Limits::default();
        assert_eq!(
            reasons(Limits {
                max_files: 2,
                ..base
            }),
            vec!["file_budget"]
        );
        assert_eq!(
            reasons(Limits {
                max_bytes: 30,
                ..base
            }),
            vec!["byte_budget"; 2]
        );
        assert_eq!(
            reasons(Limits {
                max_file_bytes: 4,
                ..base
            }),
            vec!["over_size_cap"; 3]
        );
        assert_eq!(
            reasons(Limits {
                max_dir_candidates: 1,
                ..base
            }),
            vec!["dir_entry_cap"; 2]
        );
        assert_eq!(
            reasons(Limits {
                max_time: Duration::ZERO,
                ..base
            }),
            vec!["time_budget"]
        );
        let two = Options {
            roots: vec![(Kind::Skills, skills.clone()); 2],
            ..Options::default()
        };
        let r = run(
            &two,
            Limits {
                max_roots: 1,
                ..base
            },
            &temp_home,
        )
        .unwrap();
        let got: Vec<_> = r.scanner.gaps.iter().map(|g| g.reason.as_str()).collect();
        assert_eq!(got, vec!["root_cap"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A skill and a repository in a temp directory, and a lookup for its `HOME`.
    fn small(tag: &str) -> (PathBuf, Options, impl Fn(&str) -> Option<OsString> + use<>) {
        let d = std::fs::canonicalize(tmp(tag)).unwrap();
        for p in ["home", "skills/one", "repo"] {
            std::fs::create_dir_all(d.join(p)).unwrap();
        }
        for f in ["skills/one/SKILL.md", "skills/one/run.sh", "repo/CLAUDE.md"] {
            std::fs::write(d.join(f), "x").unwrap();
        }
        let opts = Options {
            roots: vec![
                (Kind::Skills, d.join("skills")),
                (Kind::Config, d.join("repo")),
            ],
            state_dir: Some(d.join("state")),
            ..Options::default()
        };
        let home = d.join("home").into_os_string();
        (d, opts, move |v: &str| (v == "HOME").then(|| home.clone()))
    }

    /// #75 (T16): two runs load one v0.8.1 baseline. The first completes it, files are
    /// changed, and the second tries to publish what it scanned after the change.
    /// Expected verdict: the second publishes nothing, so a later run names the changes.
    #[test]
    fn a_change_between_two_overlapping_runs_is_reported() {
        let (d, opts, env) = small("overlap");
        let state = d.join("state");
        std::fs::create_dir(&state).unwrap();
        let old = r#"{"schema_version":1,"skills":{}}"#;
        std::fs::write(state.join(baseline::FILE_NAME), old).unwrap();
        let baseline::Loaded::Present(_, stamp) = baseline::load(&state) else {
            panic!("not loaded");
        };
        let first = run(&opts, Limits::default(), &env).unwrap();
        assert_eq!(first.baseline.config, Section::FirstRun(Ok(())));
        for f in ["skills/one/run.sh", "repo/CLAUDE.md"] {
            std::fs::write(d.join(f), "changed").unwrap();
        }
        // What a first run over the changed files records.
        let other = Options {
            state_dir: Some(d.join("other")),
            ..opts.clone()
        };
        run(&other, Limits::default(), &env).unwrap();
        let baseline::Loaded::Present(late, _) = baseline::load(&d.join("other")) else {
            panic!("not loaded");
        };
        let published = baseline::write(&state, &late, Some(stamp));
        assert_eq!(published, Ok(baseline::Published::Overtaken));
        let r = run(&opts, Limits::default(), &env).unwrap();
        let rules: Vec<_> = r.findings.iter().map(|f| f["rule"].clone()).collect();
        for rule in ["skill.file_changed", "config.changed"] {
            assert!(rules.contains(&json!(rule)), "{rules:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// #75: another process publishes just before this run does, on a first run and when
    /// a section is added to an older file.
    /// Expected verdict: a first run compares with the other baseline, so a difference is
    /// a finding; a run that adds a section says that it was not written. The other
    /// process's file stays in both.
    #[test]
    fn a_baseline_published_by_another_process_first_stays() {
        let (d, opts, env) = small("overtaken");
        run(&opts, Limits::default(), &env).unwrap();
        let file = d.join("state").join(baseline::FILE_NAME);
        let theirs = std::fs::read(&file).unwrap();
        let publish = |file: PathBuf, text: Vec<u8>| {
            let other = move || {
                let _ = std::fs::remove_file(&file);
                std::fs::write(&file, text).unwrap();
            };
            baseline::BEFORE_PUBLISH_IN_TEST.set(Some(Box::new(other)));
        };
        std::fs::write(d.join("repo/CLAUDE.md"), "changed").unwrap();
        std::fs::remove_file(&file).unwrap();
        publish(file.clone(), theirs.clone());
        let r = run(&opts, Limits::default(), &env).unwrap();
        let sections = [r.baseline.skills, r.baseline.config, r.baseline.files];
        assert_eq!(sections, [Section::Loaded; 3]);
        let rules: Vec<_> = r.findings.iter().map(|f| f["rule"].clone()).collect();
        assert_eq!(rules, [json!("config.changed")]);
        assert_eq!(std::fs::read(&file).unwrap(), theirs);

        std::fs::write(&file, r#"{"schema_version":1,"skills":{}}"#).unwrap();
        publish(file.clone(), theirs.clone());
        let r = run(&opts, Limits::default(), &env).unwrap();
        let unwritten = Section::FirstRun(Err(fsx::Reason::ChangedDuringScan));
        assert_eq!([r.baseline.config, r.baseline.files], [unwritten; 2]);
        assert_eq!(std::fs::read(&file).unwrap(), theirs);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// #75: the baseline is in place but its directory cannot be synced.
    /// Expected verdict: the inventory says it is not written; the sampler's check names
    /// it once and compares with the file from then on.
    #[test]
    fn an_unsynced_baseline_is_a_named_gap() {
        let (d, opts, env) = small("unsynced");
        let state = d.join("state");
        let file = state.join(baseline::FILE_NAME);
        baseline::DIR_SYNC_FAILS_IN_TEST.set(true);
        let r = run(&opts, Limits::default(), &env).unwrap();
        assert_eq!(r.baseline_json()["written"], false);
        assert_eq!(r.gap_list(), [(file.clone(), "io_error")]);
        std::fs::remove_file(&file).unwrap();
        let repos = [d.join("repo")];
        let gap = (file.to_string_lossy().into_owned(), "io_error");
        for want in [BTreeMap::from([(gap, 1)]), BTreeMap::new()] {
            let check = config_check(&state, &repos, &[], &env).unwrap();
            assert_eq!(check.gaps, want);
            assert_eq!(check.no_baseline, None);
        }
        baseline::DIR_SYNC_FAILS_IN_TEST.set(false);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// HOME unset or relative refuses to run in the default branch and the explicit one,
    /// before any root is touched.
    #[test]
    fn missing_home_refuses_in_both_branches() {
        let explicit = Options {
            roots: vec![(Kind::Skills, PathBuf::from("/nonexistent-agentdog-root"))],
            ..Options::default()
        };
        let relative = |v: &str| (v == "HOME").then(|| OsString::from("rel"));
        for opts in [Options::default(), explicit] {
            for env in [
                &(|_: &str| None) as &dyn Fn(&str) -> Option<OsString>,
                &relative,
            ] {
                let err = run(&opts, Limits::default(), env).err().unwrap();
                assert!(err.contains("HOME") && err.contains("unset_env"), "{err}");
            }
        }
    }
}
