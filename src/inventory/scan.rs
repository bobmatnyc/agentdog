//! The bounded scan of skill, npm and bin roots into deduplicated items and gaps.
//!
//! Why: issue #12 needs an inventory that cannot run away (file, byte and time limits),
//! cannot be steered by a planted link, and never hides an entry it skipped.
//! What: `Scanner` lists each root once, treats links and directories as candidates
//! (links first, so a per-directory cap never hides a link), resolves every candidate
//! with `fsx`, and records one item per canonical target with every entry that reached it
//! as an alias. Every skipped candidate and every exhausted budget becomes a `Gap`.
//! Files are read only to stream a hash; the bytes kept are the `SKILL.md` front matter
//! prefix or the `package.json` body, and only the manifest fields leave this module.
//! Test: `budgets_emit_gaps_not_silence`, and the fixtures in `tests/inventory.rs`.
// See #12

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::catalog;
use super::fsx::{self, EntryType, Reason};
use super::roots::{Kind, Root};
use crate::sha256::Sha256;

/// Fixed scan limits. The CLI always uses `Limits::default()`; tests shrink them.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Files opened for hashing, across the scan.
    pub max_files: usize,
    /// Bytes hashed, across the scan.
    pub max_bytes: u64,
    /// Largest single file hashed.
    pub max_file_bytes: u64,
    /// Largest `package.json` parsed.
    pub max_manifest_bytes: u64,
    /// Wall time for the whole scan.
    pub max_time: Duration,
    /// Candidates (links and directories) processed per directory.
    pub max_dir_candidates: usize,
    /// Raw entries read from one directory listing.
    pub max_dir_raw: usize,
    /// Roots accepted, across scan and allow roots.
    pub max_roots: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_files: 2_000,
            max_bytes: 256 * 1024 * 1024,
            max_file_bytes: 64 * 1024 * 1024,
            max_manifest_bytes: 1024 * 1024,
            max_time: Duration::from_secs(10),
            max_dir_candidates: 256,
            max_dir_raw: 4_096,
            max_roots: 64,
        }
    }
}

/// Bytes of `SKILL.md` kept for front-matter parsing; the rest is hashed and dropped.
const FRONT_MATTER_BYTES: usize = 8 * 1024;
/// Longest manifest string reported.
const MAX_FIELD: usize = 128;

/// What an item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ItemKind {
    Skill,
    NpmPackage,
    CliLauncher,
}

impl ItemKind {
    /// The schema string for this kind.
    pub fn as_str(self) -> &'static str {
        match self {
            ItemKind::Skill => "skill",
            ItemKind::NpmPackage => "npm_package",
            ItemKind::CliLauncher => "cli_launcher",
        }
    }
}

/// One directory entry that reached an item: its own path and the links followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    pub path: PathBuf,
    pub hops: usize,
}

/// One inventoried skill, package or launcher, keyed by its canonical target.
#[derive(Debug, Clone)]
pub struct Item {
    pub kind: ItemKind,
    pub name: String,
    pub version: Option<String>,
    pub location_class: &'static str,
    pub source: &'static str,
    pub harness: Option<&'static str>,
    pub path: PathBuf,
    pub aliases: Vec<Alias>,
    /// `sha256:<hex>` of the manifest (skills, packages) or launcher file.
    pub content_hash: Option<String>,
    pub bins: Vec<String>,
}

/// A coverage gap: a path that was not inventoried, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub path: PathBuf,
    pub reason: Reason,
}

/// How link entries fared: total, resolved, and unresolved by reason.
#[derive(Debug, Clone, Default)]
pub struct LinkTally {
    pub entries: usize,
    pub resolved: usize,
    pub unresolved: BTreeMap<Reason, usize>,
}

/// The status of one configured root after the scan.
#[derive(Debug, Clone)]
pub struct RootStatus {
    pub root: Root,
    /// `Ok(true)` scanned, `Ok(false)` absent, `Err` a gap.
    pub outcome: Result<bool, Reason>,
}

/// Scan state: limits, usage counters, allowed roots and results.
pub struct Scanner {
    limits: Limits,
    start: Instant,
    pub files: usize,
    pub bytes: u64,
    allowed: Vec<PathBuf>,
    pub items: BTreeMap<(ItemKind, PathBuf), Item>,
    pub gaps: Vec<Gap>,
    pub links: LinkTally,
    pub roots: Vec<RootStatus>,
}

impl Scanner {
    /// Starts the clock. `allowed` must already hold canonical paths.
    pub fn new(limits: Limits, allowed: Vec<PathBuf>) -> Scanner {
        Scanner {
            limits,
            start: Instant::now(),
            files: 0,
            bytes: 0,
            allowed,
            items: BTreeMap::new(),
            gaps: Vec::new(),
            links: LinkTally::default(),
            roots: Vec::new(),
        }
    }

    /// Wall time used so far.
    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    fn gap(&mut self, path: PathBuf, reason: Reason) {
        self.gaps.push(Gap { path, reason });
    }

    fn out_of_time(&self) -> bool {
        self.start.elapsed() >= self.limits.max_time
    }

    /// Scans one root. `canonical` is the root's resolved path; `missing_ok` turns a
    /// missing root into "absent" instead of a gap (default roots).
    pub fn scan_root(&mut self, root: Root, missing_ok: bool) {
        let outcome = self.scan_root_inner(&root, missing_ok);
        if let Err(r) = outcome {
            self.gap(root.path.clone(), r);
        }
        self.roots.push(RootStatus { root, outcome });
    }

    fn scan_root_inner(&mut self, root: &Root, missing_ok: bool) -> Result<bool, Reason> {
        if self.out_of_time() {
            return Err(Reason::TimeBudget);
        }
        let dir = match fsx::resolve(&root.path) {
            Ok(r) => fsx::open_canonical(&r.canonical, true).map(|f| (f, r.canonical)),
            Err(e) => Err(e),
        };
        let (dir, canonical) = match dir {
            Ok(d) => d,
            Err(Reason::Dangling) if missing_ok => return Ok(false),
            Err(e) => return Err(e),
        };
        let candidates = self.candidates(&dir, &canonical, root.kind)?;
        for (path, is_link) in candidates {
            if self.out_of_time() {
                self.gap(path, Reason::TimeBudget);
                continue;
            }
            match root.kind {
                Kind::Skills => self.skill(&path, is_link, root.class),
                Kind::Npm => self.npm_entry(&path, is_link, root.class),
                Kind::Bin => self.launcher(&path, is_link, root.class),
                Kind::Allow => {}
            }
        }
        Ok(true)
    }

    /// Lists `dir` and returns its candidates (links first, then directories or files,
    /// each by name) up to the cap; every candidate past the cap becomes a gap.
    fn candidates(
        &mut self,
        dir: &File,
        canonical: &Path,
        kind: Kind,
    ) -> Result<Vec<(PathBuf, bool)>, Reason> {
        let (entries, truncated) = fsx::list_dir(dir, self.limits.max_dir_raw)?;
        if truncated {
            self.gap(canonical.to_path_buf(), Reason::DirEntryCap);
        }
        let mut links = Vec::new();
        let mut others = Vec::new();
        for (name, ty) in entries {
            if !is_candidate_name(&name, kind) {
                continue;
            }
            let path = canonical.join(&name);
            match ty {
                Ok(EntryType::Link) => links.push((path, true)),
                Ok(EntryType::Dir) if kind != Kind::Bin => others.push((path, false)),
                Ok(EntryType::File) if kind == Kind::Bin => others.push((path, false)),
                Ok(_) => {}
                Err(r) => self.gap(path, r),
            }
        }
        links.extend(others);
        let cap = self.limits.max_dir_candidates;
        if links.len() > cap {
            for (path, _) in links.split_off(cap) {
                self.gap(path, Reason::DirEntryCap);
            }
        }
        Ok(links)
    }

    /// Resolves a candidate under the allowed roots; tallies link outcomes.
    fn open_entry(&mut self, path: &Path, is_link: bool, want_dir: bool) -> Option<fsx::Resolved> {
        let result = fsx::open_checked(path, &self.allowed, want_dir);
        if is_link {
            self.links.entries += 1;
            match &result {
                Ok(_) => self.links.resolved += 1,
                Err(r) => *self.links.unresolved.entry(*r).or_default() += 1,
            }
        }
        match result {
            Ok((_, resolved)) => Some(resolved),
            Err(r) => {
                self.gap(path.to_path_buf(), r);
                None
            }
        }
    }

    /// Adds `alias` to an existing item for `key`; returns false if there is none yet.
    fn add_alias(&mut self, key: &(ItemKind, PathBuf), alias: &Alias) -> bool {
        match self.items.get_mut(key) {
            Some(item) => {
                item.aliases.push(alias.clone());
                true
            }
            None => false,
        }
    }

    fn skill(&mut self, path: &Path, is_link: bool, class: &'static str) {
        let Some(resolved) = self.open_entry(path, is_link, true) else {
            return;
        };
        let alias = Alias {
            path: path.to_path_buf(),
            hops: resolved.hops,
        };
        let key = (ItemKind::Skill, resolved.canonical.clone());
        if self.add_alias(&key, &alias) {
            return;
        }
        let manifest = resolved.canonical.join("SKILL.md");
        let (hash, prefix) = match self.read_checked(&manifest, FRONT_MATTER_BYTES as u64, false) {
            Ok(r) => r,
            Err(Reason::Dangling) => return self.gap(manifest, Reason::MissingManifest),
            Err(r) => return self.gap(manifest, r),
        };
        let (name, version) = front_matter(&prefix.unwrap_or_default());
        let fallback = || {
            field(
                &resolved
                    .canonical
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy(),
            )
        };
        self.items.insert(
            key,
            Item {
                kind: ItemKind::Skill,
                name: name.or_else(fallback).unwrap_or_else(|| "?".into()),
                version,
                location_class: class,
                source: "skill_manifest",
                harness: None,
                path: resolved.canonical,
                aliases: vec![alias],
                content_hash: hash,
                bins: Vec::new(),
            },
        );
    }

    /// A child of a global `node_modules`: a package, or an `@scope` directory of them.
    fn npm_entry(&mut self, path: &Path, is_link: bool, class: &'static str) {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if !name.starts_with('@') {
            return self.package(path, is_link, &name, class);
        }
        let Some(resolved) = self.open_entry(path, is_link, true) else {
            return;
        };
        let listed = fsx::open_canonical(&resolved.canonical, true)
            .and_then(|dir| self.candidates(&dir, &resolved.canonical, Kind::Npm));
        let children = match listed {
            Ok(c) => c,
            Err(r) => return self.gap(path.to_path_buf(), r),
        };
        for (child, child_link) in children {
            if self.out_of_time() {
                self.gap(child, Reason::TimeBudget);
                continue;
            }
            let leaf = child
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            // Report the alias under the path the scan reached, not the resolved scope.
            let alias_path = path.join(&leaf);
            self.package(&alias_path, child_link, &format!("{name}/{leaf}"), class);
        }
    }

    fn package(&mut self, path: &Path, is_link: bool, expected: &str, class: &'static str) {
        let Some(resolved) = self.open_entry(path, is_link, true) else {
            return;
        };
        let alias = Alias {
            path: path.to_path_buf(),
            hops: resolved.hops,
        };
        let key = (ItemKind::NpmPackage, resolved.canonical.clone());
        if self.add_alias(&key, &alias) {
            return;
        }
        let manifest = resolved.canonical.join("package.json");
        let cap = self.limits.max_manifest_bytes;
        let (hash, body) = match self.read_checked(&manifest, cap, true) {
            Ok((Some(h), Some(b))) => (Some(h), b),
            // The read already recorded its gap.
            Ok((None, _)) => return,
            Ok((Some(_), None)) => return self.gap(manifest, Reason::OverSizeCap),
            Err(Reason::Dangling) => return self.gap(manifest, Reason::MissingManifest),
            Err(r) => return self.gap(manifest, r),
        };
        let Ok(v) = serde_json::from_slice::<Value>(&body) else {
            return self.gap(manifest, Reason::InvalidManifest);
        };
        if v.get("name").and_then(Value::as_str) != Some(expected) {
            return self.gap(manifest, Reason::IdentityMismatch);
        }
        let Some(version) = v.get("version").and_then(Value::as_str).and_then(field) else {
            return self.gap(manifest, Reason::InvalidManifest);
        };
        self.items.insert(
            key,
            Item {
                kind: ItemKind::NpmPackage,
                name: expected.to_string(),
                version: Some(version),
                location_class: class,
                source: "package_json",
                harness: catalog::harness_for_package(expected),
                path: resolved.canonical,
                aliases: vec![alias],
                content_hash: hash,
                bins: bin_names(expected, v.get("bin")),
            },
        );
    }

    /// A launcher: stat and hash only. It is never executed.
    fn launcher(&mut self, path: &Path, is_link: bool, class: &'static str) {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let Some(resolved) = self.open_entry(path, is_link, false) else {
            return;
        };
        let alias = Alias {
            path: path.to_path_buf(),
            hops: resolved.hops,
        };
        let key = (ItemKind::CliLauncher, resolved.canonical.clone());
        if self.add_alias(&key, &alias) {
            return;
        }
        match std::fs::symlink_metadata(&resolved.canonical) {
            Ok(m) if m.permissions().mode() & 0o111 != 0 => {}
            // A non-executable file of that name is not a launcher.
            Ok(_) => return,
            Err(e) => return self.gap(path.to_path_buf(), Reason::from_io(&e)),
        }
        let hash = match self.read_checked(&resolved.canonical, 0, false) {
            Ok((h, _)) => h,
            Err(r) => return self.gap(path.to_path_buf(), r),
        };
        self.items.insert(
            key,
            Item {
                kind: ItemKind::CliLauncher,
                name: name.clone(),
                version: None,
                location_class: class,
                source: "stat",
                harness: catalog::harness_for_launcher(&name),
                path: resolved.canonical,
                aliases: vec![alias],
                content_hash: hash,
                bins: Vec::new(),
            },
        );
    }

    /// Opens a file under the allowed roots and streams it into SHA-256.
    ///
    /// Returns the hash and the first `keep` bytes. With `whole`, the kept bytes are
    /// `None` when the file is longer than `keep`. A per-file or byte-budget overrun
    /// before reading, or a time overrun while reading, yields `Ok((None, ..))` plus a
    /// gap, so the item is still reported without a hash. A file-budget overrun is an
    /// `Err`: the file is not opened.
    fn read_checked(
        &mut self,
        path: &Path,
        keep: u64,
        whole: bool,
    ) -> Result<(Option<String>, Option<Vec<u8>>), Reason> {
        if self.files >= self.limits.max_files {
            return Err(Reason::FileBudget);
        }
        let (mut file, _) = fsx::open_checked(path, &self.allowed, false)?;
        self.files += 1;
        let size = file.metadata().map_err(|e| Reason::from_io(&e))?.len();
        let over = if size > self.limits.max_file_bytes {
            Some(Reason::OverSizeCap)
        } else if size > self.limits.max_bytes.saturating_sub(self.bytes) {
            Some(Reason::ByteBudget)
        } else {
            None
        };
        if let Some(r) = over {
            self.gap(path.to_path_buf(), r);
            return Ok((None, None));
        }
        let mut hasher = Sha256::default();
        let mut kept = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut read_total: u64 = 0;
        loop {
            if self.out_of_time() {
                self.gap(path.to_path_buf(), Reason::TimeBudget);
                return Ok((None, None));
            }
            let n = file.read(&mut buf).map_err(|e| Reason::from_io(&e))?;
            if n == 0 {
                break;
            }
            read_total += n as u64;
            // A file that grows past its stat size while hashed is not trusted.
            if read_total > size {
                self.gap(path.to_path_buf(), Reason::ChangedDuringScan);
                return Ok((None, None));
            }
            self.bytes += n as u64;
            hasher.update(&buf[..n]);
            let room = (keep as usize).saturating_sub(kept.len()).min(n);
            kept.extend_from_slice(&buf[..room]);
        }
        let kept = (!whole || read_total <= keep).then_some(kept);
        Ok((Some(format!("sha256:{}", hasher.finish())), kept))
    }
}

/// Whether a directory entry name is a candidate for a root of `kind`.
fn is_candidate_name(name: &OsStr, kind: Kind) -> bool {
    let s = name.to_string_lossy();
    match kind {
        Kind::Bin => catalog::harness_for_launcher(&s).is_some(),
        _ => !s.starts_with('.'),
    }
}

/// Validates one manifest string: trimmed, unquoted, 1..=128 chars, no control or
/// invisible formatting characters. Anything else is dropped, not reported.
pub fn field(raw: &str) -> Option<String> {
    let t = raw.trim();
    let t = t
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(t)
        .trim();
    let invisible = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    let ok = !t.is_empty() && t.chars().count() <= MAX_FIELD && !t.chars().any(invisible);
    ok.then(|| t.to_string())
}

/// Reads `name` and `version` from YAML front matter (top level, or `version` under a
/// top-level `metadata:` block). Every other key is ignored.
pub fn front_matter(prefix: &[u8]) -> (Option<String>, Option<String>) {
    let text = String::from_utf8_lossy(prefix);
    let mut lines = text.lines();
    if lines.next().map(str::trim_end) != Some("---") {
        return (None, None);
    }
    let (mut name, mut version) = (None, None);
    let mut in_metadata = false;
    for line in lines {
        if line.trim_end() == "---" {
            break;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        let Some((key, value)) = line.trim().split_once(':') else {
            continue;
        };
        match (indented, key.trim()) {
            (false, "name") => name = field(value),
            (false, "version") => version = field(value),
            (false, "metadata") => in_metadata = true,
            (false, _) => in_metadata = false,
            (true, "version") if in_metadata && version.is_none() => version = field(value),
            _ => {}
        }
    }
    (name, version)
}

/// Executable names from a `package.json` `bin` field (string or object).
fn bin_names(package: &str, bin: Option<&Value>) -> Vec<String> {
    match bin {
        Some(Value::String(_)) => field(package.rsplit('/').next().unwrap_or(package))
            .into_iter()
            .collect(),
        Some(Value::Object(map)) => map.keys().take(16).filter_map(|k| field(k)).collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn front_matter_reads_only_name_and_version() {
        let md =
            b"---\nname: demo\ndescription: ignore me\nmetadata:\n  version: \"1.2\"\n---\nbody";
        assert_eq!(front_matter(md), (Some("demo".into()), Some("1.2".into())));
        assert_eq!(front_matter(b"name: x\n"), (None, None));
        let hidden = "---\nname: de\u{202e}mo\n---\n";
        assert_eq!(front_matter(hidden.as_bytes()).0, None);
    }

    #[test]
    fn bin_names_handle_string_and_object() {
        let s = Value::String("cli.js".into());
        assert_eq!(bin_names("@openai/codex", Some(&s)), vec!["codex"]);
        let o: Value = serde_json::from_str(r#"{"a":"x","b":"y"}"#).unwrap();
        assert_eq!(bin_names("p", Some(&o)), vec!["a", "b"]);
    }
}
