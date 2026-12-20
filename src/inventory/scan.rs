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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::budget::Purse;
use super::catalog;
use super::fsx::{self, EntryType, Policy, Reason};
use super::known::Known;
use super::manifest::{bin_names, field};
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
            // #76: 250 skills of 8 files beside one of 41 need 2,041. The baseline size test
            // bounds it from above.
            max_files: 2_560,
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

/// Bytes of path looked up, over the run, to see which links lead to a known skill before
/// the known skills are read.
// #76: an ordinary link takes under 1,000, so this is enough for more than 4,000 links.
// At 20 bytes or more a path, all of it is at most some 200,000 `lstat` calls.
// #80: the text of each target counts too. A link that names a known skill directly needs
// none of this (`Scanner::known_link`).
pub(super) const LINK_WORK: u64 = 4 * 1024 * 1024;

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
    /// #75: set when the gap stands for this many paths below `path` that the baseline
    /// cannot name; `None` for the path itself.
    pub count: Option<u64>,
}

impl Gap {
    /// The gap of one path.
    pub fn new(path: PathBuf, reason: Reason) -> Gap {
        Gap {
            path,
            reason,
            count: None,
        }
    }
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

/// Scan state: limits, usage counters, the open policy and results.
pub struct Scanner {
    limits: Limits,
    start: Instant,
    pub files: usize,
    pub bytes: u64,
    /// #76: what the owner being read may still use. Nobody's at first: all of it.
    purse: Purse,
    /// #76: what is left of `LINK_WORK`.
    pub(super) link_work: u64,
    /// #80: the known skills that a link named, and whether each is a plain folder under
    /// the policy. Each is checked once, so a flood of links to one costs no more.
    pub(super) named_folders: HashMap<PathBuf, bool>,
    policy: Policy,
    pub items: BTreeMap<(ItemKind, PathBuf), Item>,
    pub gaps: Vec<Gap>,
    /// #48: the size of each file refused as `over_size_cap`, by the gap's path, so
    /// first-run can list an oversize launcher with its size.
    pub oversize: BTreeMap<PathBuf, u64>,
    pub links: LinkTally,
    pub roots: Vec<RootStatus>,
    /// The place of each of `roots` among the roots of the run.
    placed: Vec<usize>,
    /// #75: entries of a skill root that were not read and gave no skill or no hash, the
    /// `SKILL.md` each such link led to, and
    /// skill roots listed only in part; each is also a gap. An entry that led nowhere, or
    /// had no `SKILL.md`, was read.
    pub skill_unread: BTreeSet<PathBuf>,
}

impl Scanner {
    /// Starts the clock. `policy` roots must already be canonical.
    pub fn new(limits: Limits, policy: Policy) -> Scanner {
        Scanner {
            limits,
            purse: Purse::whole(&limits),
            link_work: LINK_WORK,
            named_folders: HashMap::new(),
            start: Instant::now(),
            files: 0,
            bytes: 0,
            policy,
            items: BTreeMap::new(),
            gaps: Vec::new(),
            oversize: BTreeMap::new(),
            links: LinkTally::default(),
            roots: Vec::new(),
            placed: Vec::new(),
            skill_unread: BTreeSet::new(),
        }
    }

    /// Wall time used so far.
    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    // #17: `gap`, `out_of_time` and `limits` are shared with the config scan.
    pub(super) fn gap(&mut self, path: PathBuf, reason: Reason) {
        self.gaps.push(Gap::new(path, reason));
    }

    pub(super) fn out_of_time(&self) -> bool {
        self.start.elapsed() >= self.limits.max_time
    }

    /// #76: runs `read` with `purse` as the only budget, and leaves what was not used.
    pub(super) fn paid_by<T>(
        &mut self,
        purse: &mut Purse,
        read: impl FnOnce(&mut Scanner) -> T,
    ) -> T {
        std::mem::swap(&mut self.purse, purse);
        let out = read(self);
        std::mem::swap(&mut self.purse, purse);
        out
    }

    /// What reading the plain file `path` takes from a purse: its size, 0 when it is over
    /// the per-file cap, and `None` when it will be refused before it is counted.
    // #80: also when its permissions refuse it, or an unreadable file costs another owner.
    pub(super) fn price(&self, path: &Path) -> Option<u64> {
        let m = std::fs::symlink_metadata(path).ok()?;
        let size = if m.len() > self.limits.max_file_bytes {
            0
        } else {
            m.len()
        };
        (m.is_file() && m.nlink() == 1 && !fsx::unreadable(path)).then_some(size)
    }

    /// The limits this scan runs under.
    pub(super) fn limits(&self) -> Limits {
        self.limits
    }

    /// #70: the open policy, shared with the skill folder scan.
    pub(super) fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Scans one npm or bin root, the `at`th root of the run, from the current purse.
    /// `missing_ok` turns a missing root into "absent" instead of a gap (default roots).
    pub fn scan_root(&mut self, at: usize, root: Root, missing_ok: bool) {
        let outcome = self.scan_root_inner(&root, missing_ok);
        self.root_done(at, root, outcome);
    }

    /// Records how the `at`th root of the run went.
    // #76: known owners are read first, so roots end in another order than given.
    pub(super) fn root_done(&mut self, at: usize, root: Root, outcome: Result<bool, Reason>) {
        if let Err(r) = outcome {
            self.gap(root.path.clone(), r);
        }
        self.place_root(at, root, outcome);
    }

    /// Keeps `roots` in the order the roots were given in.
    pub(super) fn place_root(&mut self, at: usize, root: Root, outcome: Result<bool, Reason>) {
        let i = self.placed.partition_point(|p| *p <= at);
        self.placed.insert(i, at);
        self.roots.insert(i, RootStatus { root, outcome });
    }

    /// Opens a root to list it, with its canonical path; `None` when it is absent.
    pub(super) fn open_root(
        &self,
        root: &Root,
        missing_ok: bool,
    ) -> Result<Option<(File, PathBuf)>, Reason> {
        if self.out_of_time() {
            return Err(Reason::TimeBudget);
        }
        let dir = match fsx::resolve(&root.path) {
            // A root inside a credential location is never listed.
            Ok(r) if self.policy.sensitive(&r.canonical) => Err(Reason::SensitivePath),
            Ok(r) => fsx::open_canonical(&r.canonical, true).map(|f| (f, r.canonical)),
            Err(e) => Err(e),
        };
        match dir {
            Ok(d) => Ok(Some(d)),
            Err(Reason::Dangling) if missing_ok => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn scan_root_inner(&mut self, root: &Root, missing_ok: bool) -> Result<bool, Reason> {
        let Some((dir, canonical)) = self.open_root(root, missing_ok)? else {
            return Ok(false);
        };
        for (path, is_link) in self.candidates(&dir, &canonical, root.kind, None)? {
            if self.out_of_time() {
                self.gap(path, Reason::TimeBudget);
                continue;
            }
            match root.kind {
                Kind::Npm => self.npm_entry(&path, is_link, root.class),
                Kind::Bin => self.launcher(&path, is_link, root.class),
                // Skill roots: `skill_scan`. Config roots: `config`.
                Kind::Skills | Kind::Allow | Kind::Deny | Kind::Config => {}
            }
        }
        Ok(true)
    }

    /// Lists `dir` and returns its candidates (links first, then directories or files,
    /// each by name) up to the cap; every candidate past the cap becomes a gap. Over the
    /// cap, the skills that `known` has go before new ones (#76), as far as `link_work` tells.
    pub(super) fn candidates(
        &mut self,
        dir: &File,
        canonical: &Path,
        kind: Kind,
        known: Option<&Known>,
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
            if let Some(known) = known {
                links.sort_by_cached_key(|(path, is_link)| {
                    !(known.skill(path) || *is_link && self.leads_to_known(path, known))
                });
            }
            for (path, _) in links.split_off(cap) {
                self.gap(path, Reason::DirEntryCap);
            }
        }
        Ok(links)
    }

    /// Resolves a candidate under the allowed roots; tallies link outcomes.
    fn open_entry(&mut self, path: &Path, is_link: bool, want_dir: bool) -> Option<fsx::Resolved> {
        let result = self.resolve_entry(path, want_dir);
        self.entry(path, is_link, result)
    }

    /// Resolves a candidate and opens it once to check it; nothing stays open.
    pub(super) fn resolve_entry(
        &self,
        path: &Path,
        want_dir: bool,
    ) -> Result<fsx::Resolved, Reason> {
        fsx::open_checked(path, &self.policy, want_dir).map(|(_, resolved)| resolved)
    }

    /// Records how a candidate resolved: a gap when it did not, and the link tally. Once
    /// per candidate, or its link counts twice.
    pub(super) fn entry(
        &mut self,
        path: &Path,
        is_link: bool,
        result: Result<fsx::Resolved, Reason>,
    ) -> Option<fsx::Resolved> {
        if is_link {
            self.links.entries += 1;
            match &result {
                Ok(_) => self.links.resolved += 1,
                Err(r) => *self.links.unresolved.entry(*r).or_default() += 1,
            }
        }
        match result {
            Ok(resolved) => Some(resolved),
            Err(r) => {
                self.gap(path.to_path_buf(), r);
                None
            }
        }
    }

    /// Adds `alias` to an existing item for `key`; returns false if there is none yet.
    pub(super) fn add_alias(&mut self, key: &(ItemKind, PathBuf), alias: &Alias) -> bool {
        match self.items.get_mut(key) {
            Some(item) => {
                item.aliases.push(alias.clone());
                true
            }
            None => false,
        }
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
            .and_then(|dir| self.candidates(&dir, &resolved.canonical, Kind::Npm, None));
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
        let (hash, body) = match self.read_checked(&manifest, cap, true, true) {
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
        let hash = match self.read_checked(&resolved.canonical, 0, false, false) {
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

    /// Opens a file under the policy and streams it into SHA-256. With `manifest`, the
    /// file must not itself be a link (`fsx::open_manifest`).
    ///
    /// Returns the hash and the first `keep` bytes. With `whole`, the kept bytes are
    /// `None` when the file is longer than `keep`. A per-file or byte-budget overrun
    /// before reading, or a time overrun while reading, yields `Ok((None, ..))` plus a
    /// gap, so the item is still reported without a hash. A file-budget overrun is an
    /// `Err`: the file is not read. A file with more than one hard link is an `Err`
    /// (`HardLinked`): it is opened and `fstat`ed, never read.
    pub(super) fn read_checked(
        &mut self,
        path: &Path,
        keep: u64,
        whole: bool,
        manifest: bool,
    ) -> Result<(Option<String>, Option<Vec<u8>>), Reason> {
        let file = if manifest {
            let name = path.file_name().unwrap_or_default();
            let dir = path.parent().unwrap_or(Path::new("/"));
            fsx::open_manifest(dir, name, &self.policy)?
        } else {
            fsx::open_checked(path, &self.policy, false)?.0
        };
        self.read_open(file, path, keep, whole)
    }

    /// #17: opens the config file `name` in `dir` under the config scan's own `policy`,
    /// never through a link (`fsx::open_manifest`), and hashes it as `read_checked` does,
    /// keeping the whole body when it is at most `keep` bytes.
    pub(super) fn read_config(
        &mut self,
        dir: &Path,
        name: &OsStr,
        policy: &Policy,
        keep: u64,
    ) -> Result<(Option<String>, Option<Vec<u8>>), Reason> {
        let file = fsx::open_manifest(dir, name, policy)?;
        self.read_open(file, &dir.join(name), keep, true)
    }

    /// The budgeted read behind `read_checked`, `read_config` and the skill folder scan
    /// (#70): hard-link refusal, the
    /// per-file and byte caps, then a streamed hash that keeps at most `keep` bytes.
    pub(super) fn read_open(
        &mut self,
        mut file: File,
        path: &Path,
        keep: u64,
        whole: bool,
    ) -> Result<(Option<String>, Option<Vec<u8>>), Reason> {
        let meta = file.metadata().map_err(|e| Reason::from_io(&e))?;
        // #13: refuse a hard-linked file by the fstat of the open descriptor, so the file
        // checked is the file read; it is neither counted, read nor hashed.
        if meta.nlink() > 1 {
            return Err(Reason::HardLinked);
        }
        // #76: checked here, so a path that costs nothing keeps its own reason.
        if self.purse.files == 0 {
            return Err(Reason::FileBudget);
        }
        self.purse.files -= 1;
        self.files += 1;
        let size = meta.len();
        let over = if size > self.limits.max_file_bytes {
            Some(Reason::OverSizeCap)
        } else if size > self.purse.bytes {
            Some(Reason::ByteBudget)
        } else {
            None
        };
        if let Some(r) = over {
            // #48: keep the size from the metadata already read; the file is not read.
            if r == Reason::OverSizeCap {
                self.oversize.insert(path.to_path_buf(), size);
            }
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
            self.purse.bytes -= n as u64;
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
