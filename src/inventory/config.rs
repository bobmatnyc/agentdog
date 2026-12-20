//! Agent and MCP config files: a path-and-hash baseline section, and a hidden-character
//! check on rules files.
//!
//! Why: issue #17, gap 1 of `docs/research/agentic-attacks.md` (rows 3, 4, 9, 10, 11).
//! Harness settings, hook definitions, MCP config and approval-policy keys decide what
//! an agent runs without asking, and a changed entry takes effect with no new prompt.
//! Rules files steer the agent and can hide instructions in invisible code points.
//! Config values can be secrets, so nothing from a file's content leaves this module
//! except a hash (into the baseline only), the line numbers of hidden characters, and
//! the MCP server names and package pins `mcp` keeps (#19).
//! What: `Scan` opens the fixed paths of `CONFIG_FILES` under each config root (an
//! enrolled repository, or the home directory) through the scanner's bounded reader,
//! under a policy that allows only the config roots. No file or directory on the way is
//! followed as a link. Each file is hashed; a rules file is also checked for zero-width,
//! tag and bidirectional-control characters. `findings` compares the hashes with the
//! baseline's config section (added, changed, removed) and reports hidden characters
//! on every run.
//! Test: `hidden_lines_name_lines_and_classes`, `leading_bom_is_not_hidden_but_a_later_one_is`,
//! `class_for_maps_table_paths`, and the `config_*` fixtures in `tests/inventory.rs`.
// See #17

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::baseline::{self, ConfigRoot, Stored};
use super::digest::{self, Digest, Dirs, Tag, given};
use super::fsx::{self, EntryType, Policy, Reason};
use super::mcp;
use super::roots::Root;
use super::scan::{Gap, Scanner};
use super::skill_files::{join, key_path, skill_key};

/// What a config file configures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Harness settings, including approval-policy and sandbox keys.
    Settings,
    /// Hook definitions and hook scripts.
    Hooks,
    /// MCP server definitions.
    Mcp,
    /// Instruction files the agent reads as trusted context.
    Rules,
}

impl Class {
    /// The schema string for this class.
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Settings => "settings",
            Class::Hooks => "hooks",
            Class::Mcp => "mcp",
            Class::Rules => "rules",
        }
    }
}

/// One row of the config table: a file, or a directory whose files are all read.
struct Entry {
    rel: &'static str,
    class: Class,
    dir: bool,
}

const fn file(rel: &'static str, class: Class) -> Entry {
    Entry {
        rel,
        class,
        dir: false,
    }
}

const fn dir(rel: &'static str, class: Class) -> Entry {
    Entry {
        rel,
        class,
        dir: true,
    }
}

use Class::{Hooks, Mcp, Rules, Settings};

/// Every path read under a config root. The same table serves a repository and the home
/// directory; a path that does not exist is absent, not a gap.
const CONFIG_FILES: &[Entry] = &[
    // Harness settings. Approval-policy keys live here: Claude Code `permissions`,
    // VS Code `chat.tools.autoApprove`, Codex `approval_policy` and `sandbox_mode`.
    file(".claude/settings.json", Settings),
    file(".claude/settings.local.json", Settings),
    file(".gemini/settings.json", Settings),
    file(".codex/config.toml", Settings),
    file(".vscode/settings.json", Settings),
    file(".config/opencode/opencode.json", Settings),
    file(
        "Library/Application Support/Code/User/settings.json",
        Settings,
    ),
    file(".config/Code/User/settings.json", Settings),
    // Hook definitions (Claude Code hooks also sit in its settings files).
    file(".cursor/hooks.json", Hooks),
    dir(".claude/hooks", Hooks),
    // MCP server definitions.
    file(".mcp.json", Mcp),
    file(".cursor/mcp.json", Mcp),
    file(".vscode/mcp.json", Mcp),
    file(".codeium/windsurf/mcp_config.json", Mcp),
    file("Library/Application Support/Code/User/mcp.json", Mcp),
    file(".config/Code/User/mcp.json", Mcp),
    file(
        "Library/Application Support/Claude/claude_desktop_config.json",
        Mcp,
    ),
    // Rules files.
    file("CLAUDE.md", Rules),
    file("CLAUDE.local.md", Rules),
    file(".claude/CLAUDE.md", Rules),
    file("AGENTS.md", Rules),
    file(".codex/AGENTS.md", Rules),
    file("GEMINI.md", Rules),
    file(".gemini/GEMINI.md", Rules),
    file(".cursorrules", Rules),
    file(".windsurfrules", Rules),
    file(".github/copilot-instructions.md", Rules),
    dir(".cursor/rules", Rules),
    dir(".github/instructions", Rules),
];

/// Lines with a hidden character listed per rules file; `line_count` counts them all.
const MAX_HIDDEN_LINES: usize = 32;

/// A rules file with hidden characters: line numbers and character classes, never text.
pub struct Hidden {
    pub path: PathBuf,
    pub lines: Vec<usize>,
    pub line_count: usize,
    pub classes: BTreeSet<&'static str>,
}

/// The config scan: paths, classes and hashes only.
#[derive(Default)]
pub struct ConfigScan {
    /// Canonical path to class and `sha256:<hex>`.
    pub files: BTreeMap<PathBuf, (Class, String)>,
    pub hidden: Vec<Hidden>,
    /// #19: MCP servers listed from the MCP config files; names only, never a value.
    pub mcp: Vec<mcp::Server>,
    /// Canonical config roots scanned, each with its path as given.
    roots: Vec<(PathBuf, PathBuf)>,
    /// #75: the canonical paths of `roots`, for `root_of`.
    canonical: HashSet<PathBuf>,
    /// Table paths, files or directories, found missing.
    absent: BTreeSet<PathBuf>,
    /// Table directories listed in full.
    complete: BTreeSet<PathBuf>,
    /// #73: paths not read this run, files or directories; each is also a gap. Kept as
    /// sorted digests (#75), since a second copy of every path cost more than the scan.
    unread: Vec<Digest>,
    /// #75: the part of `unread` a baseline records, by canonical root.
    by_root: BTreeMap<PathBuf, Vec<Digest>>,
    /// #73: the config roots in `unread`: canonical, or as given if they do not resolve,
    /// each with its path as given.
    shut: Vec<(PathBuf, PathBuf)>,
    /// #75: the roots past the root cap, in the same form; also in `unread`.
    capped: Vec<(PathBuf, PathBuf)>,
    /// #75: config roots that do not exist, as `digest::given` writes them.
    gone: BTreeSet<PathBuf>,
}

/// A config file found in the listing and not read yet.
struct Job {
    path: PathBuf,
    class: Class,
    /// #19: set for a file whose MCP servers are listed.
    harness: Option<&'static str>,
    /// What reading it takes from a budget; `None` when it will be refused.
    size: Option<u64>,
}

/// One config root that is listed and not read yet (#76).
pub struct Listed(Vec<Job>);

impl Listed {
    /// The sizes of the files that use up budget, in read order.
    pub fn sizes(&self) -> Vec<u64> {
        self.0.iter().filter_map(|j| j.size).collect()
    }
}

/// The config scan of one run, in three steps: `list` roots, `read` each, `finish`.
// #76: what a root needs must be known before its share is, and so before any read.
pub struct Scan<'a> {
    policy: &'a Policy,
    missing_ok: bool,
    out: ConfigScan,
    refused: BTreeSet<PathBuf>,
    /// The gaps below the roots, and those of the roots themselves.
    gaps: Vec<Gap>,
    root_gaps: Vec<Gap>,
}

// #73: one directory has many spellings, so an unread root is kept by its canonical
// path. Its gap names it as given.
fn real(p: &Path) -> PathBuf {
    fsx::resolve(p).map_or_else(|_| given(p), |r| r.canonical)
}

impl<'a> Scan<'a> {
    pub fn new(policy: &'a Policy, missing_ok: bool) -> Scan<'a> {
        Scan {
            policy,
            missing_ok,
            out: ConfigScan::default(),
            refused: BTreeSet::new(),
            gaps: Vec::new(),
            root_gaps: Vec::new(),
        }
    }

    /// Lists the table paths of each root, which comes with its place among the roots of
    /// the run. Every root gets a status.
    pub fn list(&mut self, scanner: &mut Scanner, roots: Vec<(usize, Root)>) -> Vec<Listed> {
        let before = scanner.gaps.len();
        let mut listed = Vec::new();
        for (at, root) in roots {
            let mut jobs = Vec::new();
            let outcome = self.list_root(scanner, &root, &mut jobs);
            if let Err(reason) = outcome {
                if reason != Reason::Dangling {
                    let shut = (real(&root.path), root.path.clone());
                    self.out.shut.push(shut);
                }
                self.root_gaps.push(Gap::new(root.path.clone(), reason));
            }
            listed.push(Listed(jobs));
            scanner.place_root(at, root, outcome);
        }
        self.gaps.extend(scanner.gaps.drain(before..));
        listed
    }

    /// Reads the files of one root from the scanner's purse.
    pub fn read(&mut self, scanner: &mut Scanner, root: Listed) {
        let before = scanner.gaps.len();
        for job in root.0 {
            if scanner.out_of_time() {
                scanner.gap(job.path, Reason::TimeBudget);
            } else {
                read(scanner, &job, self.policy, &mut self.out);
            }
        }
        self.gaps.extend(scanner.gaps.drain(before..));
    }

    /// The finished scan, with a gap for every skipped path. `capped` are config roots
    /// the caller dropped at the root cap; they count as not read.
    pub fn finish(self, scanner: &mut Scanner, capped: &[PathBuf]) -> ConfigScan {
        let mut out = self.out;
        // A capped root that does not exist is absent, not unread.
        let capped = capped.iter().map(|p| (p, fsx::resolve(p)));
        let capped = capped.filter(|(_, r)| !matches!(r, Err(Reason::Dangling)));
        out.capped = capped.map(|(p, _)| (real(p), p.clone())).collect();
        // A root read under another spelling is not unread.
        for dropped in [&mut out.shut, &mut out.capped] {
            dropped.retain(|(p, _)| !out.canonical.contains(p));
        }
        // #73: a missing path is not unread, and a file can be hashed and still be a gap.
        let gaps = self.gaps.iter().filter(|g| g.reason != Reason::Dangling);
        let unread: Vec<&Path> = gaps.map(|g| g.path.as_path()).collect();
        out.keep_unread(&unread);
        scanner.gaps.extend(self.gaps);
        scanner.gaps.extend(self.root_gaps);
        out
    }

    fn list_root(
        &mut self,
        scanner: &mut Scanner,
        root: &Root,
        jobs: &mut Vec<Job>,
    ) -> Result<bool, Reason> {
        let Scan {
            policy,
            missing_ok,
            out,
            refused,
            ..
        } = self;
        if scanner.out_of_time() {
            return Err(Reason::TimeBudget);
        }
        let canonical = match fsx::resolve(&root.path) {
            // A root inside a credential location is never read.
            Ok(r) if policy.sensitive(&r.canonical) => return Err(Reason::SensitivePath),
            Ok(r) => r.canonical,
            Err(Reason::Dangling) => {
                out.gone.insert(given(&root.path));
                return if *missing_ok {
                    Ok(false)
                } else {
                    Err(Reason::Dangling)
                };
            }
            Err(e) => return Err(e),
        };
        // The root must be a directory. It is not listed; only table paths are opened.
        fsx::open_canonical(&canonical, true)?;
        let seen = !out.canonical.insert(canonical.clone());
        out.roots.push((canonical.clone(), root.path.clone()));
        if seen {
            return Ok(true);
        }
        for entry in CONFIG_FILES {
            let path = canonical.join(entry.rel);
            if scanner.out_of_time() {
                scanner.gap(path, Reason::TimeBudget);
                continue;
            }
            let rel = Path::new(entry.rel);
            let dirs = if entry.dir {
                rel
            } else {
                rel.parent().unwrap_or(Path::new(""))
            };
            match plain_dirs(&canonical, dirs, policy) {
                Ok(None) => {}
                Ok(Some(missing)) => {
                    out.absent.insert(missing);
                    continue;
                }
                Err((p, r)) => {
                    // `.claude` and its siblings are on several rows; one gap each.
                    if refused.insert(p.clone()) {
                        scanner.gap(p, r);
                    }
                    continue;
                }
            }
            if entry.dir {
                list(scanner, &path, entry.class, policy, out, jobs);
            } else {
                // #19: a file with MCP servers is parsed for the server inventory.
                let harness = mcp::harness_for(entry.rel);
                add(scanner, path, entry.class, harness, out, jobs);
            }
        }
        Ok(true)
    }
}

/// Adds a file of the table to `jobs`, or notes that it is missing.
fn add(
    scanner: &Scanner,
    path: PathBuf,
    class: Class,
    harness: Option<&'static str>,
    out: &mut ConfigScan,
    jobs: &mut Vec<Job>,
) {
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            out.absent.insert(path);
        }
        // Anything else is refused, or fails, when it is read.
        _ => jobs.push(Job {
            size: scanner.price(&path),
            path,
            class,
            harness,
        }),
    }
}

/// Walks `rel` under `root` with `lstat`: `Ok(None)` when every component is a plain
/// directory, `Ok(Some(p))` for the first missing one, `Err` for a link
/// (`sensitive_path` when it resolves into a denied location, else `linked_manifest`)
/// or a component that is not a directory. Shared with the project check (#73).
pub(super) fn plain_dirs(
    root: &Path,
    rel: &Path,
    policy: &Policy,
) -> Result<Option<PathBuf>, (PathBuf, Reason)> {
    let mut p = root.to_path_buf();
    for c in rel.components() {
        p.push(c);
        let reason = match std::fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => match fsx::resolve(&p) {
                Ok(r) if policy.sensitive(&r.canonical) => Reason::SensitivePath,
                _ => Reason::LinkedManifest,
            },
            Ok(m) if m.is_dir() => continue,
            Ok(_) => Reason::NotDirectory,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Some(p)),
            Err(e) => Reason::from_io(&e),
        };
        return Err((p, reason));
    }
    Ok(None)
}

/// Lists every non-dot file of a table directory, up to the per-directory caps.
fn list(
    scanner: &mut Scanner,
    dir: &Path,
    class: Class,
    policy: &Policy,
    out: &mut ConfigScan,
    jobs: &mut Vec<Job>,
) {
    let limits = scanner.limits();
    let listed = policy
        .check(dir)
        .and_then(|()| fsx::open_canonical(dir, true))
        .and_then(|f| fsx::list_dir(&f, limits.max_dir_raw));
    let (entries, truncated) = match listed {
        Ok(l) => l,
        Err(r) => return scanner.gap(dir.to_path_buf(), r),
    };
    if truncated {
        scanner.gap(dir.to_path_buf(), Reason::DirEntryCap);
    } else {
        out.complete.insert(dir.to_path_buf());
    }
    let mut taken = 0;
    for (name, ty) in entries {
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let path = dir.join(&name);
        match ty {
            Ok(EntryType::Dir) => continue,
            Ok(_) => {}
            Err(r) => {
                scanner.gap(path, r);
                continue;
            }
        }
        if taken == limits.max_dir_candidates {
            scanner.gap(path, Reason::DirEntryCap);
            continue;
        }
        taken += 1;
        add(scanner, path, class, None, out, jobs);
    }
}

/// Hashes one config file; a rules file is also checked for hidden characters, and a
/// file with a `harness` has its MCP servers listed (#19). The body is dropped before
/// return.
fn read(scanner: &mut Scanner, job: &Job, policy: &Policy, out: &mut ConfigScan) {
    let Job {
        path,
        class,
        harness,
        ..
    } = job;
    let (class, harness) = (*class, *harness);
    if out.files.contains_key(path) {
        return;
    }
    let dir = path.parent().unwrap_or(Path::new("/"));
    // #73: the name as the OS gave it; a lossy copy named a file that does not exist.
    let name = path.file_name().unwrap_or_default();
    let keep = match (class, harness) {
        (Class::Rules, _) | (_, Some(_)) => scanner.limits().max_manifest_bytes,
        _ => 0,
    };
    let (hash, body) = match scanner.read_config(dir, name, policy, keep) {
        Ok((Some(h), body)) => (h, body),
        // The read recorded its own gap.
        Ok((None, _)) => return,
        Err(Reason::Dangling) => {
            out.absent.insert(path.to_path_buf());
            return;
        }
        Err(r) => return scanner.gap(path.to_path_buf(), r),
    };
    // #19: servers keep names only; a body that is not a JSON object, or is larger than
    // the parse cap, is a gap, so a server list is never silently short.
    if let Some(h) = harness {
        match body.as_deref().map(|b| mcp::servers(h, path, b)) {
            Some(Some(servers)) => out.mcp.extend(servers),
            Some(None) => scanner.gap(path.to_path_buf(), Reason::InvalidManifest),
            None => scanner.gap(path.to_path_buf(), Reason::OverSizeCap),
        }
    }
    if class == Class::Rules {
        match body {
            Some(b) => out.hidden.extend(hidden(path, &b)),
            // Hashed, but larger than the rules-check cap.
            None => scanner.gap(path.to_path_buf(), Reason::OverSizeCap),
        }
    }
    out.files.insert(path.to_path_buf(), (class, hash));
}

/// The class of a hidden character: zero-width, Unicode tag, or bidirectional control.
fn hidden_class(c: char) -> Option<&'static str> {
    match c {
        '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{feff}' => Some("zero_width"),
        '\u{e0000}'..='\u{e007f}' => Some("tag"),
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => Some("bidi_control"),
        _ => None,
    }
}

/// The 1-based lines of `body` holding a hidden character, or `None` when there is none.
fn hidden(path: &Path, body: &[u8]) -> Option<Hidden> {
    let decoded = String::from_utf8_lossy(body);
    let text: &str = &decoded;
    // #17: a byte-order mark at the start of the file is an encoding marker, not hidden
    // text; U+FEFF anywhere else is still flagged.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut h = Hidden {
        path: path.to_path_buf(),
        lines: Vec::new(),
        line_count: 0,
        classes: BTreeSet::new(),
    };
    for (i, line) in text.split('\n').enumerate() {
        let mut found = false;
        for class in line.chars().filter_map(hidden_class) {
            found = true;
            h.classes.insert(class);
        }
        if !found {
            continue;
        }
        h.line_count += 1;
        if h.lines.len() < MAX_HIDDEN_LINES {
            h.lines.push(i + 1);
        }
    }
    (h.line_count > 0).then_some(h)
}

/// The class of a root-relative path in the table, if it is one.
fn class_for(rel: &Path) -> Option<Class> {
    CONFIG_FILES
        .iter()
        .find(|e| {
            if e.dir {
                rel.parent() == Some(Path::new(e.rel))
            } else {
                rel == Path::new(e.rel)
            }
        })
        .map(|e| e.class)
}

/// The config roots `path`, read from a table path, could belong to: itself, and each
/// directory above it under which it is a table path, a file of a table directory or a
/// directory above one. A schema 1 baseline does not name its roots (#75).
pub(super) fn possible_roots(path: &Path) -> impl Iterator<Item = &Path> {
    path.ancestors().filter(move |root| {
        path.strip_prefix(root).is_ok_and(|rel| {
            class_for(rel).is_some()
                || CONFIG_FILES
                    .iter()
                    .any(|e| Path::new(e.rel).starts_with(rel))
        })
    })
}

/// Every path of the table under `root`, the directories above them, and `root`.
fn table_paths(root: &Path) -> BTreeSet<PathBuf> {
    let rels = CONFIG_FILES
        .iter()
        .flat_map(|e| Path::new(e.rel).ancestors());
    rels.map(|rel| join(root, rel)).collect()
}

/// The table directories, and the other paths of the table with the directories above.
#[cfg(test)]
pub(super) fn table_size() -> (u64, u64) {
    let dirs = CONFIG_FILES.iter().filter(|e| e.dir).count();
    (
        dirs as u64,
        (table_paths(Path::new("/")).len() - dirs) as u64,
    )
}

/// #75: what a loaded baseline did not read, as far as this run's roots go.
struct Before {
    /// The digest of every path not read, sorted.
    unread: Vec<Digest>,
    /// The canonical roots of this run that were not read at all.
    whole: HashSet<PathBuf>,
}

impl Before {
    fn new(scan: &ConfigScan, stored: &Stored, old: &baseline::Config) -> Before {
        let roots = old.roots.as_deref().unwrap_or_default();
        let mut unread: Vec<Digest> = roots.iter().flat_map(|r| &r.unread).copied().collect();
        unread.sort_unstable();
        let listed: HashSet<&Digest> = roots.iter().flat_map(|r| &r.id).collect();
        let mut whole = scan.canonical.clone();
        whole.retain(|root| {
            let ids = scan.ids(root);
            let capped = ids.iter().any(|d| stored.capped.binary_search(d).is_ok());
            old.all_unread || (!ids.iter().any(|d| listed.contains(d)) && (capped || stored.rest))
        });
        Before { unread, whole }
    }

    /// True when the baseline did not read `path`: the path itself, a directory above it
    /// up to its config root, or that root as given, which is how a root that could not
    /// be resolved is recorded. An unread home directory does not hold a repository
    /// inside it.
    fn covers(&self, scan: &ConfigScan, path: &Path) -> bool {
        let Some(root) = scan.root_of(path) else {
            return false;
        };
        let mut paths = path.ancestors().take_while(|p| p.starts_with(root));
        let has = |p: &Path| {
            let d = digest::of(Tag::Config, p);
            self.unread.binary_search(&d).is_ok()
        };
        self.whole.contains(root) || paths.any(has) || scan.given(root).any(|g| has(&given(g)))
    }
}

impl ConfigScan {
    /// The canonical config root that holds `path`, the innermost if several do.
    fn root_of(&self, path: &Path) -> Option<&PathBuf> {
        path.ancestors().find_map(|a| self.canonical.get(a))
    }

    /// Gaps for the event store, with a count per directory and reason: the names in a
    /// scanned directory never add events (#73).
    pub(super) fn gap_counts(&self, gaps: &[Gap]) -> BTreeMap<(String, &'static str), u64> {
        let mut out = BTreeMap::new();
        for g in gaps {
            let dir = g.path.parent().filter(|_| self.in_table_dir(&g.path));
            let path = skill_key(dir.unwrap_or(&g.path));
            *out.entry((path, g.reason.as_str())).or_default() += g.count.unwrap_or(1);
        }
        out
    }

    /// `path` relative to the config root of this run that holds it, existing or not.
    fn relative<'a>(&self, path: &'a Path) -> Option<&'a Path> {
        let gone = || self.gone.iter().find(|r| path.starts_with(r));
        path.strip_prefix(self.root_of(path).or_else(gone)?).ok()
    }

    /// True for a file of a table directory, whether or not the directory exists now.
    fn in_table_dir(&self, path: &Path) -> bool {
        let dir = self.relative(path).and_then(Path::parent);
        dir.is_some_and(|d| CONFIG_FILES.iter().any(|e| e.dir && d == Path::new(e.rel)))
    }

    /// Fills `unread` and `by_root` from the paths not read below the roots. A path below
    /// a directory that was not read in full is left out of `by_root`: the directory
    /// holds it.
    fn keep_unread(&mut self, paths: &[&Path]) {
        let parent = |p: &'_ Path| p.parent().unwrap_or(Path::new("/")).to_path_buf();
        // Only a path outside the table directories can hold another one.
        let mut last = (PathBuf::new(), false);
        let mut above: HashSet<&Path> = HashSet::new();
        for path in paths {
            if path.parent() != Some(&last.0) {
                last = (parent(path), self.in_table_dir(path));
            }
            if !last.1 {
                above.insert(path);
            }
        }
        let mut dirs = Dirs::new(Tag::Config);
        // The root that records the entries of the last directory, if one does.
        let mut last: (PathBuf, Option<PathBuf>) = Default::default();
        for path in paths.iter().filter(|p| !self.files.contains_key(**p)) {
            let d = dirs.of(path);
            self.unread.push(d);
            if path.parent() != Some(&last.0) {
                let root = self.root_of(path).cloned();
                let mut dirs = path.ancestors().skip(1);
                let held = dirs
                    .any(|p| root.as_ref().is_some_and(|r| p.starts_with(r)) && above.contains(p));
                last = (parent(path), root.filter(|_| !held));
            }
            if let Some(root) = &last.1 {
                match self.by_root.get_mut(root) {
                    Some(all) => all.push(d),
                    None => drop(self.by_root.insert(root.clone(), vec![d])),
                }
            }
        }
        for (path, _) in &self.shut {
            let d = dirs.of(path);
            self.unread.push(d);
            self.by_root.entry(path.clone()).or_default().push(d);
        }
        self.unread
            .extend(self.capped.iter().map(|(p, _)| dirs.of(p)));
        for all in self.by_root.values_mut().chain([&mut self.unread]) {
            all.sort_unstable();
            all.dedup();
            all.shrink_to_fit();
        }
    }

    /// The paths `root` was given by, as given.
    fn given(&self, root: &Path) -> impl Iterator<Item = &PathBuf> {
        let roots = self.roots.iter().filter(move |(c, _)| c == root);
        roots.map(|(_, g)| g)
    }

    /// The identities of a root scanned: its canonical path, and each path as given.
    fn ids(&self, root: &Path) -> BTreeSet<Digest> {
        let given = self.given(root).map(|g| given(g));
        let paths = given.chain([root.to_path_buf()]);
        paths.map(|p| digest::of(Tag::ConfigRoot, &p)).collect()
    }

    /// The identities of the roots past the root cap (#75).
    pub(super) fn capped_ids(&self) -> impl Iterator<Item = Digest> {
        let ids = self.capped.iter().map(|(c, g)| [c.clone(), given(g)]);
        ids.flatten().map(|p| digest::of(Tag::ConfigRoot, &p))
    }

    /// The config section of a new baseline: the hashes, and each path not read under its
    /// root (#73).
    pub(super) fn recorded(&self) -> baseline::Config {
        let files = self
            .files
            .iter()
            .map(|(p, (_, h))| (skill_key(p), h.clone()));
        let mut roots: BTreeMap<&Path, ConfigRoot> = BTreeMap::new();
        for (path, as_given) in self.roots.iter().chain(&self.shut) {
            let root = roots.entry(path).or_default();
            for p in [path, &given(as_given)] {
                let id = digest::of(Tag::ConfigRoot, p);
                if !root.id.contains(&id) {
                    root.id.push(id);
                }
            }
        }
        for (path, unread) in &self.by_root {
            roots.entry(path).or_default().unread = unread.clone();
        }
        baseline::Config {
            files: files.collect(),
            roots: Some(roots.into_values().collect()),
            all_unread: false,
        }
    }

    fn has_unread(&self, path: &Path) -> bool {
        let d = digest::of(Tag::Config, path);
        self.unread.binary_search(&d).is_ok()
    }

    /// True when this run did not read `path`: the path, or a directory above it up to
    /// its config root. Its own gap names it.
    fn unread_now(&self, path: &Path) -> bool {
        let root = self.root_of(path);
        let mut above = path.ancestors().skip(1);
        self.has_unread(path)
            || above.any(|p| root.is_some_and(|r| p.starts_with(r)) && self.has_unread(p))
    }

    /// #75: the gaps for what the baseline did not read in this run's roots and this run
    /// did not find unread itself: a table path by name, and a count per root for the
    /// entries that match no path of this run. `missed` gets the named ones.
    fn lost(&self, old: &baseline::Config, missed: &mut BTreeSet<PathBuf>) -> Vec<Gap> {
        let id = |p: &Path| digest::of(Tag::ConfigRoot, p);
        let mut requested: HashMap<Digest, &Path> = HashMap::new();
        for (path, as_given) in self.roots.iter().chain(&self.shut).chain(&self.capped) {
            requested.insert(id(&given(as_given)), path);
            requested.insert(id(path), path);
        }
        requested.extend(self.gone.iter().map(|p| (id(p), p.as_path())));
        let mut counts: BTreeMap<&Path, u64> = BTreeMap::new();
        let mut dirs = Dirs::new(Tag::Config);
        let files: HashSet<Digest> = self.files.keys().map(|p| dirs.of(p)).collect();
        for entry in old.roots.iter().flatten().filter(|r| !r.unread.is_empty()) {
            let Some(root) = entry.id.iter().find_map(|d| requested.get(d).copied()) else {
                continue;
            };
            // The whole root is this run's own gap.
            if self.has_unread(root) {
                continue;
            }
            let mut named: HashMap<Digest, PathBuf> = table_paths(root)
                .into_iter()
                .map(|p| (dirs.of(&p), p))
                .collect();
            let as_given = self
                .given(root)
                .map(|g| (dirs.of(&given(g)), root.to_path_buf()));
            named.extend(as_given);
            for d in &entry.unread {
                if let Some(path) = named.get(d) {
                    missed.insert(path.clone());
                } else if !files.contains(d) && self.unread.binary_search(d).is_err() {
                    *counts.entry(root).or_default() += 1;
                }
            }
        }
        let gaps = counts.into_iter().map(|(root, n)| Gap {
            count: Some(n),
            ..Gap::new(root.to_path_buf(), Reason::NotInBaseline)
        });
        gaps.collect()
    }

    /// The `config` section of the JSON report: the baseline status and each tracked
    /// file's path and class. No hash, no content.
    pub fn json(&self, baseline: Value) -> Value {
        let files: Vec<Value> = self
            .files
            .iter()
            .map(|(p, (c, _))| json!({"path": skill_key(p), "class": c.as_str()}))
            .collect();
        json!({"baseline": baseline, "files": files})
    }

    /// The table class of a path under a scanned root.
    fn class_of(&self, path: &Path) -> Option<Class> {
        self.roots
            .iter()
            .filter_map(|(r, _)| path.strip_prefix(r).ok())
            .find_map(class_for)
    }
}

/// One added, changed or removed finding: rule, kind, class and path. Never a hash or a
/// value.
fn change(kind: &str, class: Option<Class>, path: &Path) -> Value {
    json!({
        "rule": format!("config.{kind}"), "severity": "medium", "kind": kind,
        "name": class.map_or("config", Class::as_str), "class": class.map(Class::as_str),
        "path": skill_key(path),
    })
}

/// Added, changed and removed findings against a loaded baseline, then a
/// hidden-character finding per rules file on every run. A path not read this run is
/// never reported removed. A path the baseline did not read (#73) is never reported
/// added: each file read now is a `not_in_baseline` gap, and so is what is left of the
/// baseline's unread entries, also when the path is gone (#75; see `ConfigScan::lost`).
pub(super) fn findings(
    scan: &ConfigScan,
    stored: Option<&Stored>,
    gaps: &mut Vec<Gap>,
) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some((stored, old)) = stored.and_then(|s| Some((s, s.config.as_ref()?))) {
        let recorded: BTreeMap<PathBuf, &String> =
            old.files.iter().map(|(k, h)| (key_path(k), h)).collect();
        let before = Before::new(scan, stored, old);
        let mut missed: BTreeSet<PathBuf> = before.whole.iter().cloned().collect();
        for (path, (class, hash)) in &scan.files {
            let kind = match recorded.get(path) {
                Some(h) if *h == hash => continue,
                Some(_) => "changed",
                None => {
                    // #73: a baseline with no unread list never read a name that is not
                    // UTF-8, and did not say so.
                    let unnamed = old.roots.is_none() && path.to_str().is_none();
                    if unnamed || before.covers(scan, path) {
                        missed.insert(path.clone());
                        continue;
                    }
                    "added"
                }
            };
            out.push(change(kind, Some(*class), path));
        }
        for path in recorded.keys() {
            if scan.files.contains_key(path) || scan.unread_now(path) {
                continue;
            }
            // #75: a lookup per directory level, not a pass over every absent path.
            let gone = path.ancestors().any(|a| scan.absent.contains(a))
                || path.parent().is_some_and(|d| scan.complete.contains(d));
            if gone {
                out.push(change("removed", scan.class_of(path), path));
            }
        }
        let counted = scan.lost(old, &mut missed);
        // Still unread now: this run's own gap already names it.
        missed.retain(|p| !scan.unread_now(p));
        let named = missed.into_iter();
        gaps.extend(named.map(|path| Gap::new(path, Reason::NotInBaseline)));
        gaps.extend(counted);
    }
    for h in &scan.hidden {
        out.push(json!({
            "rule": "config.hidden_character", "severity": "high", "kind": "hidden_character",
            "name": Class::Rules.as_str(), "class": Class::Rules.as_str(),
            "path": skill_key(&h.path), "line": h.lines.first(), "lines": h.lines,
            "line_count": h.line_count, "characters": h.classes,
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_lines_name_lines_and_classes() {
        let body = "ok\nzero\u{200b}width\nplain\nbidi\u{202e}x\u{2066}\ntag\u{e0041}\n\u{feff}";
        let h = hidden(Path::new("/r/.cursorrules"), body.as_bytes()).unwrap();
        assert_eq!(h.lines, vec![2, 4, 5, 6]);
        assert_eq!(h.line_count, 4);
        let classes: Vec<_> = h.classes.into_iter().collect();
        assert_eq!(classes, vec!["bidi_control", "tag", "zero_width"]);
        // Neighbours of each range are not flagged: U+200E (LRM), U+2065, U+E0080.
        let clean = "a\u{200e}b\u{2065}c\u{e0080}d\u{202f}";
        assert!(hidden(Path::new("/r/x"), clean.as_bytes()).is_none());
        let many = "\u{200b}\n".repeat(MAX_HIDDEN_LINES + 3);
        let h = hidden(Path::new("/r/x"), many.as_bytes()).unwrap();
        assert_eq!(
            (h.lines.len(), h.line_count),
            (MAX_HIDDEN_LINES, MAX_HIDDEN_LINES + 3)
        );
    }

    #[test]
    fn leading_bom_is_not_hidden_but_a_later_one_is() {
        let path = Path::new("/r/.cursorrules");
        assert!(hidden(path, "\u{feff}Use tabs.\nok\n".as_bytes()).is_none());
        let h = hidden(path, "\u{feff}a\u{feff}b\nok\n\u{feff}\n".as_bytes()).unwrap();
        assert_eq!(h.lines, vec![1, 3]);
        let classes: Vec<_> = h.classes.into_iter().collect();
        assert_eq!(classes, vec!["zero_width"]);
        // Only one leading mark is the encoding marker; a second one is still flagged.
        let h = hidden(path, "\u{feff}\u{feff}x\n".as_bytes()).unwrap();
        assert_eq!(h.lines, vec![1]);
    }

    #[test]
    fn class_for_maps_table_paths() {
        let cases = [
            (".mcp.json", Some(Class::Mcp)),
            (".cursor/rules/a.mdc", Some(Class::Rules)),
            (".claude/hooks/pre.sh", Some(Class::Hooks)),
            (".claude/settings.json", Some(Class::Settings)),
            ("src/main.rs", None),
            (".cursor/rules/sub/a.mdc", None),
        ];
        for (rel, want) in cases {
            assert_eq!(class_for(Path::new(rel)), want, "{rel}");
        }
        // #19: every MCP-class path has a harness, so its servers are listed.
        for e in CONFIG_FILES.iter().filter(|e| e.class == Class::Mcp) {
            assert!(mcp::harness_for(e.rel).is_some(), "{}", e.rel);
        }
    }

    /// The time runs out after a root was listed and before its files are read.
    /// Expected verdict: each file is a `time_budget` gap and counts as not read.
    #[test]
    fn files_listed_and_not_read_in_time_are_unread() {
        let dir = std::env::temp_dir().join(format!("agentdog-cfglate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".claude/hooks")).unwrap();
        let dir = std::fs::canonicalize(dir).unwrap();
        let files = [dir.join(".claude/hooks/pre.sh"), dir.join("CLAUDE.md")];
        for file in &files {
            std::fs::write(file, "x").unwrap();
        }
        let root = Root {
            kind: super::super::Kind::Config,
            class: "test",
            path: dir.clone(),
        };
        let policy = Policy::new(vec![dir.clone()], vec![]);
        let mut scan = Scan::new(&policy, true);
        let limits = super::super::Limits::default();
        let mut scanner = Scanner::new(limits, Policy::default());
        let listed = scan.list(&mut scanner, vec![(0, root)]);
        assert_eq!(listed[0].sizes(), [1, 1]);
        let late = super::super::Limits {
            max_time: std::time::Duration::ZERO,
            ..limits
        };
        let mut scanner = Scanner::new(late, Policy::default());
        for root in listed {
            scan.read(&mut scanner, root);
        }
        let out = scan.finish(&mut scanner, &[]);
        let want = files.clone().map(|p| Gap::new(p, Reason::TimeBudget));
        assert_eq!(scanner.gaps, want);
        assert!(out.files.is_empty() && files.iter().all(|f| out.unread_now(f)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
