//! The files in a skill's directory besides its root `SKILL.md`: a bounded walk, a hash
//! per file, and the comparison with the baseline's `skill_files` section.
//!
//! Why: issue #70. Skills run scripts, so a hash of `SKILL.md` alone misses a tampered
//! script. A skill folder is untrusted and can be huge, linked or partly unreadable, and
//! none of that may read as "unchanged".
//! What: `scan` runs after the skill, npm, bin and config roots, so a skill folder can
//! never use budget they need. It lists every skill folder breadth-first, then hashes
//! plain files with the folder of the smallest demand first, then linked files. Nothing
//! is skipped by name: an entry is hashed, entered, or a gap. `compare` names each file
//! changed, added or removed, and turns what the baseline never read into gaps.
//! Test: `skills_with_undecodable_names_stay_apart`, `shared_budget_serves_small_skills_first`, `keys_are_unique_and_printable`,
//! `covered_matches_whole_components`, and the `skill_*` fixtures in `tests/inventory.rs`.
// See #70

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Bound;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::baseline::{Hashes, Skill, Stored};
use super::digest::{self, Digest, Dirs, Tag};
use super::fsx::{self, EntryType, Reason};
use super::scan::{Gap, Item, ItemKind, Scanner};

/// Directory levels entered below a skill folder; a deeper directory is a gap.
const MAX_DEPTH: usize = 8;
/// Raw entries listed over all skill folders, in units of `Limits::max_dir_raw` (which
/// bounds each folder), so a wide skill root cannot exhaust memory.
pub(super) const MAX_FULL_FOLDERS: usize = 16;

/// #70: skill path key to the files in its folder.
pub type SkillFiles = BTreeMap<String, Folder>;

/// #70: the files of one skill folder: what was hashed, and what was not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Folder {
    /// Path relative to the skill folder to `sha256:<hex>`; no root `SKILL.md`.
    pub files: Hashes,
    /// Relative paths not read, files or directories; `""` is the whole folder.
    pub unread: BTreeSet<String>,
}

/// A file to hash, with the fields that order the reads.
struct Job {
    linked: bool,
    /// The folder's share of the file or byte limit, whichever is larger.
    demand: u128,
    skill: usize,
    depth: usize,
    rel: PathBuf,
}

/// Walks and hashes every inventoried skill's folder, keyed by canonical skill path.
pub fn scan(scanner: &mut Scanner) -> SkillFiles {
    let limits = scanner.limits();
    let roots: Vec<PathBuf> = scanner
        .items
        .values()
        .filter(|i| i.kind == ItemKind::Skill)
        .map(|i| i.path.clone())
        .collect();
    let mut folders = vec![Folder::default(); roots.len()];
    let mut jobs = Vec::new();
    let mut room = limits.max_dir_raw.saturating_mul(MAX_FULL_FOLDERS);
    for (skill, root) in roots.iter().enumerate() {
        let (found, bytes) = walk(scanner, root, &mut folders[skill], &mut room);
        // Compare files/max_files with bytes/max_bytes without dividing.
        let demand = (found.len() as u128 * u128::from(limits.max_bytes))
            .max(u128::from(bytes) * limits.max_files as u128);
        jobs.extend(found.into_iter().map(|(linked, depth, rel)| Job {
            linked,
            demand,
            skill,
            depth,
            rel,
        }));
    }
    // Smallest folder first, so one very large skill only ever runs itself out of budget.
    // Links go last: a link's own size says nothing about what it costs to read.
    jobs.sort_by(|a, b| {
        (a.linked, a.demand, a.skill, a.depth, &a.rel)
            .cmp(&(b.linked, b.demand, b.skill, b.depth, &b.rel))
    });
    for job in jobs {
        let (root, folder) = (&roots[job.skill], &mut folders[job.skill]);
        match read(scanner, &root.join(&job.rel), job.linked) {
            Ok(Some(hash)) => {
                folder.files.insert(key(&job.rel), hash);
            }
            // The read recorded its own gap.
            Ok(None) => {
                folder.unread.insert(key(&job.rel));
            }
            Err(r) => miss(scanner, root, &job.rel, r, folder),
        }
    }
    roots.iter().map(|r| skill_key(r)).zip(folders).collect()
}

/// True for a skill the baseline lacks because its directory was not read in full.
pub(super) fn unrecorded(stored: &Stored, path: &Path) -> bool {
    !stored.skills.contains_key(&skill_key(path))
        && (stored.skills_unread
            || path.ancestors().any(|p| {
                let d = digest::of(Tag::Skill, p);
                stored.skill_unread.binary_search(&d).is_ok()
            }))
}

/// The identities of a skill root: its path as given, and its canonical path if it
/// resolves (#75).
pub(super) fn root_ids(as_given: &Path) -> Vec<Digest> {
    let canonical = fsx::resolve(as_given).ok().map(|r| r.canonical);
    let paths = [Some(digest::given(as_given)), canonical];
    let mut ids: Vec<Digest> = paths
        .iter()
        .flatten()
        .map(|p| digest::of(Tag::SkillRoot, p))
        .collect();
    ids.dedup();
    ids
}

/// The skills of a new baseline: each `SKILL.md` hash, each file's hash, and a digest per
/// path not read (#75).
pub(super) fn recorded<'a>(
    items: impl Iterator<Item = &'a Item>,
    folders: &SkillFiles,
) -> BTreeMap<String, Skill> {
    let skills = items.filter(|i| i.kind == ItemKind::Skill).map(|item| {
        let key = skill_key(&item.path);
        let folder = folders.get(&key);
        let mut dirs = Dirs::new(Tag::Skill);
        let unread = folder.iter().flat_map(|f| &f.unread);
        let unread = unread.map(|rel| dirs.of(&join(&item.path, &unescape(rel))));
        let mut unread: Vec<Digest> = unread.collect();
        unread.sort_unstable();
        let skill = Skill {
            hash: item.content_hash.clone(),
            files: folder.map(|f| f.files.clone()),
            unread,
            roots: None,
        };
        (key, skill)
    });
    skills.collect()
}

/// Records a path that was not read: a gap in the report, and an unread entry that keeps
/// it out of the changed, added and removed findings.
fn miss(scanner: &mut Scanner, root: &Path, rel: &Path, reason: Reason, folder: &mut Folder) {
    scanner.gap(join(root, rel), reason);
    folder.unread.insert(key(rel));
}

/// Lists one skill folder breadth-first and returns its files and links as
/// `(linked, depth, relative path)`, with the total size of the plain files. `room` is
/// the raw-entry allowance left for all folders. Links are returned, never entered.
fn walk(
    scanner: &mut Scanner,
    root: &Path,
    folder: &mut Folder,
    room: &mut usize,
) -> (Vec<(bool, usize, PathBuf)>, u64) {
    let limits = scanner.limits();
    let mut own_room = limits.max_dir_raw;
    let mut found = Vec::new();
    let mut bytes = 0u64;
    let mut queue = VecDeque::from([(PathBuf::new(), 0usize)]);
    while let Some((rel, depth)) = queue.pop_front() {
        if scanner.out_of_time() {
            miss(scanner, root, &rel, Reason::TimeBudget, folder);
            continue;
        }
        let dir = root.join(&rel);
        let allowance = own_room.min(*room);
        let listed = scanner
            .policy()
            .check(&dir)
            .and_then(|()| fsx::open_canonical(&dir, true))
            .and_then(|f| fsx::list_dir(&f, allowance));
        let (entries, truncated) = match listed {
            Ok(l) => l,
            Err(r) => {
                miss(scanner, root, &rel, vanished(r), folder);
                continue;
            }
        };
        own_room -= entries.len();
        *room -= entries.len();
        if truncated {
            miss(scanner, root, &rel, Reason::DirEntryCap, folder);
        }
        let mut taken = 0;
        for (name, ty) in entries {
            // The manifest is already hashed as the skill's own `content_hash`.
            if depth == 0 && name == "SKILL.md" {
                continue;
            }
            let path = rel.join(&name);
            let reason = match ty {
                _ if taken == limits.max_dir_candidates => Reason::DirEntryCap,
                Ok(EntryType::Dir) if depth == MAX_DEPTH => Reason::TooDeep,
                Ok(EntryType::Dir) => {
                    taken += 1;
                    queue.push_back((path, depth + 1));
                    continue;
                }
                Ok(t @ (EntryType::File | EntryType::Link)) => {
                    taken += 1;
                    let linked = t == EntryType::Link;
                    if !linked {
                        // For the read order only; the read takes its own fstat size.
                        let size = std::fs::symlink_metadata(root.join(&path));
                        bytes = bytes.saturating_add(size.map_or(0, |m| m.len()));
                    }
                    found.push((linked, depth, path));
                    continue;
                }
                Ok(EntryType::Other) => Reason::NotRegularFile,
                Err(r) => vanished(r),
            };
            miss(scanner, root, &path, reason, folder);
        }
    }
    (found, bytes)
}

/// An entry that was listed and is now missing changed during the scan.
fn vanished(r: Reason) -> Reason {
    match r {
        Reason::Dangling => Reason::ChangedDuringScan,
        r => r,
    }
}

/// Hashes one file under the scan policy and the shared budgets. A link is resolved and
/// its target checked like any link candidate; a link to a directory is not followed.
/// `Ok(None)` means the read recorded its own gap.
fn read(scanner: &mut Scanner, path: &Path, linked: bool) -> Result<Option<String>, Reason> {
    if scanner.files >= scanner.limits().max_files {
        return Err(Reason::FileBudget);
    }
    if scanner.out_of_time() {
        return Err(Reason::TimeBudget);
    }
    let canonical = if linked {
        fsx::resolve(path)?.canonical
    } else {
        path.to_path_buf()
    };
    scanner.policy().check(&canonical)?;
    if linked && std::fs::symlink_metadata(&canonical).is_ok_and(|m| m.is_dir()) {
        return Err(Reason::LinkedManifest);
    }
    let file = fsx::open_canonical(&canonical, false).map_err(vanished)?;
    Ok(scanner.read_open(file, path, 0, false)?.0)
}

/// A canonical skill or config file path (#73) as a unique baseline key. A UTF-8 path is its own key, as in
/// every baseline so far. Any other path is its `key` behind a second `/`, which no
/// canonical path starts with, so the two forms never meet.
// #70: a lossy conversion gave `\xfe` and `\xff` one key and lost one skill's results.
pub(super) fn skill_key(path: &Path) -> String {
    path.to_str()
        .map_or_else(|| format!("/{}", key(path)), str::to_string)
}

/// The path a `skill_key` was made from.
// #73: config paths are compared as paths, since a key and its parent's key can differ
// in form.
pub(super) fn key_path(key: &str) -> PathBuf {
    let Some(escaped) = key.strip_prefix('/').filter(|k| k.starts_with('/')) else {
        return PathBuf::from(key);
    };
    unescape(escaped)
}

/// The path `key` was made from.
pub(super) fn unescape(key: &str) -> PathBuf {
    let mut out = Vec::new();
    let mut rest = key;
    while let Some(i) = rest.find('\\') {
        out.extend_from_slice(&rest.as_bytes()[..i]);
        rest = &rest[i + 1..];
        let hex = rest.strip_prefix('x').and_then(|h| h.get(..2));
        match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(b) => {
                out.push(b);
                rest = &rest[3..];
            }
            None => {
                out.push(b'\\');
                rest = rest.strip_prefix('\\').unwrap_or(rest);
            }
        }
    }
    out.extend_from_slice(rest.as_bytes());
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// A relative path as a unique UTF-8 key: `\` doubles and a byte that is not UTF-8
/// becomes `\xNN`, so two different names never share a key.
fn key(rel: &Path) -> String {
    let mut out = String::new();
    for chunk in rel.as_os_str().as_bytes().utf8_chunks() {
        out.push_str(&chunk.valid().replace('\\', "\\\\"));
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

/// True when `unread` holds `key` or a directory above it; `""` is the whole folder.
fn covered(unread: &BTreeSet<String>, key: &str) -> bool {
    unread.contains("")
        || unread.contains(key)
        || key
            .match_indices('/')
            .any(|(i, _)| unread.contains(&key[..i]))
}

/// A skill folder against the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The folder's files were recorded for the first time this run.
    FirstRun,
    /// At least one file was changed, added or removed.
    Changed,
    /// No difference found, but part of the folder was not read now or in the baseline.
    Unknown,
    /// Every file was read in both and all match.
    Same,
}

/// The comparison of every skill folder with the baseline.
#[derive(Default)]
pub struct Comparison {
    pub findings: Vec<Value>,
    pub verdicts: BTreeMap<String, Verdict>,
}

impl Comparison {
    /// Compares one folder with its recorded files: findings for what changed, gaps for
    /// what the baseline did not read.
    fn folder(&mut self, skill: &str, now: &Folder, old: &Skill, gaps: &mut Vec<Gap>) -> Verdict {
        let root = key_path(skill);
        let none = Hashes::new();
        let files = old.files.as_ref().unwrap_or(&none);
        let before = self.findings.len();
        let mut missed = BTreeSet::new();
        for (file, hash) in &now.files {
            let kind = match files.get(file) {
                Some(h) if h == hash => continue,
                Some(_) => "changed",
                None if unread_at(&old.unread, &root, file) => {
                    missed.insert(file.as_str());
                    continue;
                }
                None => "added",
            };
            self.findings.push(finding(kind, skill, file));
        }
        for file in files.keys() {
            if !now.files.contains_key(file) && !covered(&now.unread, file) {
                self.findings.push(finding("removed", skill, file));
            }
        }
        // A folder not read at all now is its own gap, and hides what it holds.
        if !old.unread.is_empty() && !now.unread.contains("") {
            let lost = lost(&root, now, &old.unread, &mut missed);
            gaps.extend(missed.into_iter().map(|f| gap(shown(skill, f), None)));
            gaps.extend((lost > 0).then(|| gap(skill.into(), Some(lost))));
        }
        if self.findings.len() > before {
            Verdict::Changed
        } else if now.unread.is_empty() && old.unread.is_empty() {
            Verdict::Same
        } else {
            Verdict::Unknown
        }
    }
}

/// The verdicts of a run that records the folders.
pub(super) fn first_run(now: &SkillFiles) -> Comparison {
    Comparison {
        verdicts: now.keys().map(|s| (s.clone(), Verdict::FirstRun)).collect(),
        ..Comparison::default()
    }
}

/// True when the baseline's `unread` holds `file` of the skill at `root`, or a directory
/// above it up to the skill folder.
fn unread_at(unread: &[Digest], root: &Path, file: &str) -> bool {
    let path = root.join(unescape(file));
    let mut paths = path.ancestors().take_while(|p| p.starts_with(root));
    !unread.is_empty()
        && paths.any(|p| {
            let d = digest::of(Tag::Skill, p);
            unread.binary_search(&d).is_ok()
        })
}

/// How many entries of `unread` match no path of this run. An entry that is a directory
/// of this run goes to `missed`; one that is unread again is its own gap.
fn lost<'a>(
    root: &Path,
    now: &'a Folder,
    unread: &[Digest],
    missed: &mut BTreeSet<&'a str>,
) -> u64 {
    let mut dirs = Dirs::new(Tag::Skill);
    let mut present = BTreeMap::from([(digest::of(Tag::Skill, root), "")]);
    for rel in now.files.keys().chain(&now.unread) {
        for (i, _) in rel.match_indices('/') {
            let dir = &rel[..i];
            present.insert(dirs.of(&root.join(unescape(dir))), dir);
        }
        present.insert(dirs.of(&root.join(unescape(rel))), rel);
    }
    let mut lost = 0;
    for d in unread {
        match present.get(d) {
            Some(rel) if now.unread.contains(*rel) => {}
            Some(rel) => {
                missed.insert(rel);
            }
            None => lost += 1,
        }
    }
    lost
}

fn gap(path: PathBuf, count: Option<u64>) -> Gap {
    Gap {
        count,
        ..Gap::new(path, Reason::NotInBaseline)
    }
}

/// Compares the folders with a loaded baseline: one finding per file changed, added or
/// removed, and a `not_in_baseline` gap for what the baseline did not read. A path not
/// read now or then is never a finding. `known` says whether the skill is in the
/// baseline's skill section; an unknown skill already has its own finding. `roots` are the
/// canonical skill roots scanned: what the baseline did not read in them stays a gap when
/// the skill is deleted (#75).
pub(super) fn compare(
    now: &SkillFiles,
    stored: &Stored,
    known: &dyn Fn(&str) -> bool,
    roots: &BTreeSet<PathBuf>,
    gaps: &mut Vec<Gap>,
) -> Comparison {
    let mut out = Comparison::default();
    for (skill, folder) in now {
        let old = stored.skills.get(skill).filter(|s| s.files.is_some());
        let verdict = match old {
            Some(old) => out.folder(skill, folder, old, gaps),
            None => {
                if known(skill) {
                    gaps.push(gap(skill.into(), None));
                }
                Verdict::Unknown
            }
        };
        out.verdicts.insert(skill.clone(), verdict);
    }
    // #75: one ordered set, not a pass over every gap per deleted skill.
    let named: BTreeSet<PathBuf> = gaps.iter().map(|g| g.path.clone()).collect();
    let gone = stored.skills.iter().filter(|(k, _)| !now.contains_key(*k));
    for (skill, old) in gone.filter(|(_, s)| !s.unread.is_empty()) {
        let path = key_path(skill);
        let scanned = path.parent().is_some_and(|r| roots.contains(r));
        // Present but not readable: this run's own gap names it.
        if scanned && !holds_below(&named, &path) {
            gaps.push(gap(skill.into(), Some(old.unread.len() as u64)));
        }
    }
    out
}

/// True when `paths` holds `dir` or a path below it. Paths order by component, so the
/// first one from `dir` on is below it if any is.
fn holds_below(paths: &BTreeSet<PathBuf>, dir: &Path) -> bool {
    let from = (Bound::Included(dir), Bound::Unbounded);
    let next = paths.range::<Path, _>(from).next();
    next.is_some_and(|p| p.starts_with(dir))
}

/// `rel` below `root`; `root` itself when `rel` is empty.
pub(super) fn join(root: &Path, rel: &Path) -> PathBuf {
    if rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    }
}

/// The path of a skill file as findings and gaps show it.
fn shown(skill: &str, file: &str) -> PathBuf {
    if file.is_empty() {
        PathBuf::from(skill)
    } else {
        Path::new(skill).join(file)
    }
}

/// One file finding: the skill's directory name, the file and its path, never a hash.
fn finding(kind: &str, skill: &str, file: &str) -> Value {
    let name = Path::new(skill).file_name().unwrap_or_default();
    json!({
        "rule": format!("skill.file_{kind}"), "severity": "medium", "kind": kind,
        "name": name.to_string_lossy(), "skill_path": skill, "file": file,
        "path": shown(skill, file).to_string_lossy(),
    })
}

#[cfg(test)]
mod tests {
    use super::super::{Kind, Limits, Options, run};
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn keys_are_unique_and_printable() {
        let k = |b: &[u8]| key(Path::new(OsStr::from_bytes(b)));
        assert_eq!(k(b"scripts/run.sh"), "scripts/run.sh");
        assert_eq!(k(b"a\xffb"), "a\\xffb");
        assert_eq!(k(b"a\\xffb"), "a\\\\xffb");
        assert_ne!(k(b"a\xff"), k(b"a\xfe"));
        // #73: a key leads back to its path, whichever form it has.
        for b in [
            &b"/r/a\\xff"[..],
            b"/r/a\xff",
            b"/r\xfe/\\x41\\\xff\\/b",
            b"/r/\xc3\xa9",
        ] {
            let path = Path::new(OsStr::from_bytes(b));
            assert_eq!(key_path(&skill_key(path)).as_os_str(), path.as_os_str());
        }
    }

    /// #70: sibling skills whose names are not UTF-8 keep a folder and a key each, apart
    /// from a skill whose name spells the escape. The paths need not exist: macOS
    /// refuses such names, and a folder that cannot be listed still has its own entry.
    #[test]
    fn skills_with_undecodable_names_stay_apart() {
        let mut scanner = Scanner::new(Limits::default(), fsx::Policy::default());
        for name in [&b"\xfe"[..], b"\xff", b"\\xff", b"plain"] {
            let path = Path::new("/nonexistent-agentdog").join(OsStr::from_bytes(name));
            let item = Item {
                kind: ItemKind::Skill,
                name: "x".into(),
                version: None,
                location_class: "explicit_skills",
                source: "skill_manifest",
                harness: None,
                path: path.clone(),
                aliases: Vec::new(),
                content_hash: Some("sha256:00".into()),
                bins: Vec::new(),
            };
            scanner.items.insert((ItemKind::Skill, path), item);
        }
        let folders = scan(&mut scanner);
        assert_eq!(folders.len(), 4, "{:?}", folders.keys());
        assert!(folders.contains_key("/nonexistent-agentdog/plain"));
        let skills = recorded(scanner.items.values(), &folders);
        assert!(skills.keys().eq(folders.keys()), "{:?}", skills.keys());
    }

    /// #75: names that sort between a directory and its children do not hide them.
    #[test]
    fn holds_below_matches_whole_components() {
        let set = |p: &[&str]| p.iter().map(PathBuf::from).collect::<BTreeSet<_>>();
        let paths = set(&["/a/b!", "/a/b-c/x", "/a/b/c", "/z"]);
        for (dir, want) in [("/a/b", true), ("/a/b/c", true), ("/a/b-", false)] {
            assert_eq!(holds_below(&paths, Path::new(dir)), want, "{dir}");
        }
        assert!(!holds_below(&set(&[]), Path::new("/a")));
    }

    /// #75 (T10): 1,900 recorded skills with an unread file are deleted beside 112,000
    /// gaps. A pass over every gap per skill takes over 10 s; a lookup well under one.
    #[test]
    fn deleted_skills_beside_many_gaps_stay_linear() {
        let old = Skill {
            unread: vec![[1; 16]],
            ..Skill::default()
        };
        let stored = (0..1_900).map(|i| (format!("/var/tmp/host/work/tree/s/{i:04}"), old.clone()));
        let stored = Stored {
            skills: stored.collect(),
            ..Stored::default()
        };
        let mut gaps: Vec<Gap> = (0..112_000)
            .map(|i| {
                let repo = i / 11_200;
                let path = format!("/var/tmp/host/work/tree/r{repo:02}/.claude/hooks/{i:06}");
                Gap::new(path.into(), Reason::DirEntryCap)
            })
            .collect();
        let roots = BTreeSet::from([PathBuf::from("/var/tmp/host/work/tree/s")]);
        let start = std::time::Instant::now();
        compare(&SkillFiles::new(), &stored, &|_| true, &roots, &mut gaps);
        assert_eq!(gaps.len(), 112_000 + 1_900);
        assert!(start.elapsed().as_secs() < 4, "{:?}", start.elapsed());
    }

    #[test]
    fn covered_matches_whole_components() {
        let unread = BTreeSet::from(["a/b".to_string()]);
        assert!(covered(&unread, "a/b") && covered(&unread, "a/b/c/d"));
        assert!(!covered(&unread, "a/bc") && !covered(&unread, "a"));
        assert!(covered(&BTreeSet::from([String::new()]), "x"));
    }

    /// Each limit, hit inside one large skill: the gaps name the reason, no file finding
    /// is raised, the large skill is not `baseline`, and the small skill beside it, later
    /// in path order, is still read in full. A repository config file is still hashed.
    #[test]
    fn shared_budget_serves_small_skills_first() {
        let d = std::env::temp_dir().join(format!("agentdog-skillfiles-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (big, small, repo) = (d.join("s/big"), d.join("s/small"), d.join("repo"));
        for p in [&big, &small, &repo] {
            std::fs::create_dir_all(p).unwrap();
        }
        for s in [&big, &small] {
            std::fs::write(s.join("SKILL.md"), "x").unwrap();
        }
        for i in 0..20 {
            std::fs::write(big.join(format!("f{i:02}")), [b'x'; 100]).unwrap();
        }
        std::fs::write(small.join("run.sh"), "y").unwrap();
        std::fs::write(repo.join(".mcp.json"), "{}").unwrap();
        let opts = Options {
            roots: vec![(Kind::Skills, d.join("s")), (Kind::Config, repo.clone())],
            state_dir: Some(d.join("state")),
            ..Options::default()
        };
        let home = d.clone().into_os_string();
        let env = move |v: &str| (v == "HOME").then(|| home.clone());
        let base = Limits::default();
        assert_eq!(run(&opts, base, &env).unwrap().value()["gaps"], json!([]));
        let cases = [
            (
                "file_budget",
                Limits {
                    max_files: 10,
                    ..base
                },
            ),
            (
                "byte_budget",
                Limits {
                    max_bytes: 500,
                    ..base
                },
            ),
            (
                "over_size_cap",
                Limits {
                    max_file_bytes: 50,
                    ..base
                },
            ),
            (
                "dir_entry_cap",
                Limits {
                    max_dir_candidates: 5,
                    ..base
                },
            ),
            (
                "dir_entry_cap",
                Limits {
                    max_dir_raw: 5,
                    ..base
                },
            ),
        ];
        for (reason, limits) in cases {
            let v = run(&opts, limits, &env).unwrap().value();
            assert_eq!(v["findings"], json!([]), "{reason}");
            let gaps = v["gaps"].as_array().unwrap();
            assert!(!gaps.is_empty(), "{reason}");
            for g in gaps {
                assert_eq!(g["reason"], reason);
                assert!(g["path"].as_str().unwrap().contains("/big"), "{g}");
            }
            let of = |n: &str| {
                let items = v["items"].as_array().unwrap();
                let found = items.iter().find(|i| i["name"] == n);
                found.unwrap()["provenance"].clone()
            };
            assert_eq!(
                (of("big"), of("small")),
                (json!("unknown"), json!("baseline"))
            );
            assert_eq!(v["config"]["files"].as_array().unwrap().len(), 1);
        }
        // Time: the walk and each read stop with a gap once the clock has run out.
        let policy = fsx::Policy::new(vec![std::fs::canonicalize(&d).unwrap()], vec![]);
        let late = Limits {
            max_time: std::time::Duration::ZERO,
            ..base
        };
        let mut scanner = Scanner::new(late, policy);
        let mut folder = Folder::default();
        let root = std::fs::canonicalize(&big).unwrap();
        assert!(walk(&mut scanner, &root, &mut folder, &mut 99).0.is_empty());
        assert_eq!(scanner.gaps[0].reason, Reason::TimeBudget);
        assert!(covered(&folder.unread, "f00"));
        let late_read = read(&mut scanner, &root.join("f00"), false);
        assert_eq!(late_read, Err(Reason::TimeBudget));
        let _ = std::fs::remove_dir_all(&d);
    }
}
