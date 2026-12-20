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
//! What: `scan` opens the fixed paths of `CONFIG_FILES` under each config root (an
//! enrolled repository, or the home directory) through the scanner's bounded reader,
//! under a policy that allows only the config roots. No file or directory on the way is
//! followed as a link. Each file is hashed; a rules file is also checked for zero-width,
//! tag and bidirectional-control characters. `findings` compares the hashes with the
//! baseline's config section (added, changed, removed) and reports hidden characters
//! on every run.
//! Test: `hidden_lines_name_lines_and_classes`, `leading_bom_is_not_hidden_but_a_later_one_is`,
//! `class_for_maps_table_paths`, and the `config_*` fixtures in `tests/inventory.rs`.
// See #17

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::BaselineState;
use super::baseline;
use super::fit::{Form, Owner};
use super::fsx::{self, EntryType, Policy, Reason};
use super::mcp;
use super::roots::Root;
use super::scan::{Gap, RootStatus, Scanner};
use super::skill_files::{key_path, skill_key};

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
    /// #73: table directories listed, in full or up to the raw-entry cap.
    listed: BTreeSet<PathBuf>,
    /// #73: paths not read this run, files or directories; each is also a gap.
    unread: BTreeSet<PathBuf>,
    /// #73: the config roots in `unread`: canonical, or as given if they do not resolve.
    shut: BTreeSet<PathBuf>,
    /// #75: config roots that do not exist, as given.
    gone: BTreeSet<PathBuf>,
}

/// Scans each config root; every root gets a status, every skipped path a gap. `capped`
/// are config roots the caller dropped at the root cap; they count as not read.
pub fn scan(
    scanner: &mut Scanner,
    roots: Vec<Root>,
    capped: Vec<PathBuf>,
    policy: &Policy,
    missing_ok: bool,
) -> ConfigScan {
    let mut out = ConfigScan::default();
    let before = scanner.gaps.len();
    let mut refused = BTreeSet::new();
    // #73: one directory has many spellings, so an unread root is kept by its canonical
    // path. Its gap names it as given.
    let real = |p: &Path| fsx::resolve(p).map_or_else(|_| p.to_path_buf(), |r| r.canonical);
    // A capped root that does not exist is absent, not unread.
    let capped = capped.iter().map(|p| (p, fsx::resolve(p)));
    let capped = capped.filter(|(_, r)| !matches!(r, Err(Reason::Dangling)));
    let mut shut: BTreeSet<PathBuf> = capped.map(|(p, _)| real(p)).collect();
    let mut root_gaps = Vec::new();
    for root in roots {
        let outcome = scan_root(scanner, &root, policy, missing_ok, &mut out, &mut refused);
        if let Err(reason) = outcome {
            if reason != Reason::Dangling {
                shut.insert(real(&root.path));
            }
            root_gaps.push(Gap {
                path: root.path.clone(),
                reason,
            });
        }
        scanner.roots.push(RootStatus { root, outcome });
    }
    // #73: a missing path is not unread, and a file can be hashed and still be a gap.
    let gaps = scanner.gaps[before..].iter();
    let unread = gaps.filter(|g| g.reason != Reason::Dangling && !out.files.contains_key(&g.path));
    out.unread = unread.map(|g| g.path.clone()).collect();
    // A root read under another spelling is not unread.
    shut.retain(|p| !out.roots.iter().any(|(c, _)| c == p));
    out.unread.extend(shut.iter().cloned());
    out.shut = shut;
    scanner.gaps.extend(root_gaps);
    out
}

fn scan_root(
    scanner: &mut Scanner,
    root: &Root,
    policy: &Policy,
    missing_ok: bool,
    out: &mut ConfigScan,
    refused: &mut BTreeSet<PathBuf>,
) -> Result<bool, Reason> {
    if scanner.out_of_time() {
        return Err(Reason::TimeBudget);
    }
    let canonical = match fsx::resolve(&root.path) {
        // A root inside a credential location is never read.
        Ok(r) if policy.sensitive(&r.canonical) => return Err(Reason::SensitivePath),
        Ok(r) => r.canonical,
        Err(Reason::Dangling) if missing_ok => {
            out.gone.insert(root.path.clone());
            return Ok(false);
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
            list(scanner, &path, entry.class, policy, out);
        } else {
            // #19: a file with MCP servers is parsed for the server inventory.
            let harness = mcp::harness_for(entry.rel);
            read(scanner, &path, entry.class, harness, policy, out);
        }
    }
    Ok(true)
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

/// Reads every non-dot file of a table directory, up to the per-directory caps.
fn list(scanner: &mut Scanner, dir: &Path, class: Class, policy: &Policy, out: &mut ConfigScan) {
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
    out.listed.insert(dir.to_path_buf());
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
        if scanner.out_of_time() {
            scanner.gap(path, Reason::TimeBudget);
            continue;
        }
        read(scanner, &path, class, None, policy, out);
    }
}

/// Hashes one config file; a rules file is also checked for hidden characters, and a
/// file with a `harness` has its MCP servers listed (#19). The body is dropped before
/// return.
fn read(
    scanner: &mut Scanner,
    path: &Path,
    class: Class,
    harness: Option<&'static str>,
    policy: &Policy,
    out: &mut ConfigScan,
) {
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

/// One entry of a config root's form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Put<'a> {
    File(&'a Path, &'a str),
    Unread(&'a PathBuf),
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
            *out.entry((path, g.reason.as_str())).or_default() += 1;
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

    /// True when this run looked for `unread`, an entry of the baseline's unread list: a
    /// table path, a directory above one, a config root, or `baseline::REST`.
    fn looked_for(&self, unread: &Path) -> bool {
        if unread == Path::new(baseline::REST) {
            return !self.roots.is_empty();
        }
        let above = |rel| {
            CONFIG_FILES
                .iter()
                .any(|e| Path::new(e.rel).starts_with(rel))
        };
        self.relative(unread).is_some_and(above)
            || self.in_table_dir(unread)
            || self.roots.iter().any(|(_, given)| given == unread)
    }

    /// The listed table directory `path` is a file of.
    fn dir_of(&self, path: &Path) -> Option<&PathBuf> {
        path.parent().and_then(|d| self.listed.get(d))
    }

    /// Every config root for a new baseline (#73), in three forms: each table directory
    /// as not read; the hashes, with a directory not read in full as not read; and the
    /// hashes with each unread path. A directory cut off at the raw-entry cap is one
    /// unread path, since the names past the cap are not known.
    pub(super) fn owners(&self) -> Vec<Owner> {
        let mark = |p: &Path| ("config_unread", skill_key(p), Value::Null);
        let mut by_root: BTreeMap<&PathBuf, [BTreeSet<Put>; 3]> = BTreeMap::new();
        for root in self.roots.iter().map(|(c, _)| c) {
            by_root.entry(root).or_default();
        }
        for (path, (_, hash)) in &self.files {
            let Some(forms) = self.root_of(path).and_then(|r| by_root.get_mut(r)) else {
                continue;
            };
            let put = Put::File(path, hash);
            forms[0].insert(self.dir_of(path).map_or(put, Put::Unread));
            forms[1].insert(put);
            forms[2].insert(put);
        }
        for path in self.unread.difference(&self.shut) {
            let Some(forms) = self.root_of(path).and_then(|r| by_root.get_mut(r)) else {
                continue;
            };
            let dir = self.dir_of(path);
            let coarse = Put::Unread(dir.unwrap_or(path));
            forms[0].insert(coarse);
            forms[1].insert(coarse);
            let cut_off = dir.filter(|d| self.unread.contains(*d));
            forms[2].insert(Put::Unread(cut_off.unwrap_or(path)));
        }
        let read = by_root.into_iter().map(|(root, forms)| Owner {
            path: root.clone(),
            mark: Some(mark(root)),
            forms: forms
                .iter()
                .map(|form| Form {
                    puts: form
                        .iter()
                        .map(|p| match p {
                            Put::File(p, h) => ("config", skill_key(p), json!(h)),
                            Put::Unread(p) => mark(p),
                        })
                        .collect(),
                    // A path recorded in full but not in this form.
                    lost: form
                        .difference(&forms[2])
                        .filter_map(|p| match p {
                            Put::Unread(p) => Some(p.to_path_buf()),
                            Put::File(..) => None,
                        })
                        .collect(),
                })
                .collect(),
        });
        let shut = self.shut.iter().map(|p| Owner {
            path: p.clone(),
            mark: Some(mark(p)),
            forms: Vec::new(),
        });
        read.chain(shut).collect()
    }

    /// The entry of `unread` that holds `path`: the path, a directory above it up to its
    /// config root, or that root as given, which is how a root that could not be resolved
    /// is recorded. An unread home directory does not hold a repository inside it. The
    /// `baseline::REST` entry holds every path.
    fn covering<'a>(&self, unread: &'a BTreeSet<PathBuf>, path: &Path) -> Option<&'a PathBuf> {
        let root = self.root_of(path);
        let above = path.ancestors().skip(1);
        let above = above.take_while(|p| root.is_some_and(|r| p.starts_with(r)));
        let given = self.roots.iter().filter(|(c, _)| Some(c) == root);
        let given = given.map(|(_, g)| g.as_path());
        std::iter::once(path)
            .chain(above)
            .chain(given)
            .chain([Path::new(baseline::REST)])
            .find_map(|p| unread.get(p))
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

/// Added, changed and removed findings against a loaded config baseline, then a
/// hidden-character finding per rules file on every run. A path not read this run is
/// never reported removed. A path the baseline did not read (`unread`, #73) is never
/// reported added: it is a `not_in_baseline` gap, one per entry of `unread`, also when
/// the path is gone (#75).
pub(super) fn findings(
    scan: &ConfigScan,
    baseline: &BaselineState,
    unread: Option<&BTreeSet<String>>,
    gaps: &mut Vec<Gap>,
) -> Vec<Value> {
    let mut out = Vec::new();
    if let BaselineState::Present(recorded) = baseline {
        let recorded: BTreeMap<PathBuf, &String> =
            recorded.iter().map(|(k, h)| (key_path(k), h)).collect();
        let old: BTreeSet<PathBuf> = unread.into_iter().flatten().map(|k| key_path(k)).collect();
        let mut missed = BTreeSet::new();
        for (path, (class, hash)) in &scan.files {
            let kind = match recorded.get(path) {
                Some(h) if *h == hash => continue,
                Some(_) => "changed",
                None => {
                    // #73: a baseline with no unread list never read a name that is not
                    // UTF-8, and did not say so.
                    let unnamed = unread.is_none() && path.to_str().is_none();
                    if unnamed {
                        missed.insert(path.clone());
                    }
                    if unnamed || scan.covering(&old, path).is_some() {
                        continue;
                    }
                    "added"
                }
            };
            out.push(change(kind, Some(*class), path));
        }
        for path in recorded.keys() {
            if scan.files.contains_key(path) || scan.covering(&scan.unread, path).is_some() {
                continue;
            }
            // #75: a lookup per directory level, not a pass over every absent path.
            let gone = path.ancestors().any(|a| scan.absent.contains(a))
                || path.parent().is_some_and(|d| scan.complete.contains(d));
            if gone {
                out.push(change("removed", scan.class_of(path), path));
            }
        }
        // #75: whatever the baseline did not read, its loss cannot be told from its
        // removal, so it stays a gap.
        missed.extend(old.into_iter().filter(|p| scan.looked_for(p)));
        // Still unread now: this run's own gap already names it.
        missed.retain(|p| scan.covering(&scan.unread, p).is_none());
        gaps.extend(missed.into_iter().map(|path| Gap {
            path,
            reason: Reason::NotInBaseline,
        }));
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
}
