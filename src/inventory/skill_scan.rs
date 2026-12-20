//! The skill roots: each is listed and its entries resolved before any file is read, then
//! the `SKILL.md` of each skill is read.
//!
//! Why: issue #76. Which skills the baseline knows must be settled before a new one is
//! read, or a flood of new skills uses the budget of the known ones.
//! What: `list_skills` lists every skill root and resolves its entries, those that the
//! baseline holds by their own path first, and links up to a fixed amount of work, so a
//! flood cannot use the time they need. A link that names a known skill directly needs
//! none of that work (#80). `resolve_late` does the rest after the known
//! skills are read. It keeps paths only, no open file. `read_skill` then records one entry, and reads its
//! `SKILL.md` from the purse the caller chose.
//! Test: `tests/owner_budget.rs`, `owner_tests.rs`, and the skill fixtures in
//! `tests/inventory.rs`.
// See #76

use std::path::{Path, PathBuf};

use super::fsx::{self, Reason, Resolved};
use super::known::Known;
use super::manifest::{field, front_matter};
use super::roots::{Kind, Root};
use super::scan::{Alias, Item, ItemKind, Scanner};

/// Bytes of `SKILL.md` kept for front-matter parsing; the rest is hashed and dropped.
const FRONT_MATTER_BYTES: usize = 8 * 1024;

/// One entry of a skill root, resolved but not read.
pub struct Entry {
    path: PathBuf,
    is_link: bool,
    class: &'static str,
    /// Where it leads; `None` when the time or `LINK_WORK` ran out first.
    found: Option<Result<Resolved, Reason>>,
}

impl Entry {
    /// True when it is known where the entry leads.
    pub fn resolved(&self) -> bool {
        self.found.is_some()
    }

    /// The canonical folder it leads to.
    pub fn folder(&self) -> Option<&Path> {
        match &self.found {
            Some(Ok(r)) => Some(&r.canonical),
            _ => None,
        }
    }
}

impl Scanner {
    /// Lists the skill roots, each with its place among the roots of the run, and
    /// resolves every candidate. Entries keep the order of the roots.
    pub fn list_skills(
        &mut self,
        roots: Vec<(usize, Root)>,
        missing_ok: bool,
        known: &Known,
    ) -> Vec<Entry> {
        let mut entries = Vec::new();
        for (at, root) in roots {
            let listed = self.list_root(&root, missing_ok, known);
            let outcome = listed.as_ref().map(Option::is_some).map_err(|r| *r);
            for (path, is_link) in listed.ok().flatten().unwrap_or_default() {
                entries.push(Entry {
                    path,
                    is_link,
                    class: root.class,
                    found: None,
                });
            }
            self.root_done(at, root, outcome);
        }
        // By the path as given first: telling where a link leads takes time.
        for first in [true, false] {
            for e in entries.iter_mut().filter(|e| known.skill(&e.path) == first) {
                if self.out_of_time() {
                    continue;
                }
                // #76: the known skills are not read yet, so links get a fixed amount of
                // work. One past it counts as new.
                e.found = if !e.is_link {
                    Some(self.resolve_entry(&e.path, true))
                } else if let Some(r) = self.known_link(&e.path, known) {
                    Some(Ok(r))
                } else {
                    let link = fsx::resolve_within(&e.path, &mut self.link_work);
                    link.map(|r| r.and_then(|r| self.check_entry(r)))
                };
            }
        }
        entries
    }

    /// Where the link `path` leads, when its text names a known skill and that path is a
    /// plain folder, with no link on the way, under the policy. `None` is no verdict: the
    /// link must then be followed.
    ///
    /// Beside `link_work` it takes one `readlink` per link, and one check per known skill
    /// that a link names: an open and a look at the deny list, for at most 33 path parts.
    // #80: crafted links can use up `link_work`, and a known skill behind a link then
    // counted as new. The open refuses every link in the path, so a known path that now
    // leads elsewhere gives its place to nobody.
    fn known_link(&mut self, path: &Path, known: &Known) -> Option<Resolved> {
        let canonical = known.named_by(path)?;
        let named = Resolved { canonical, hops: 1 };
        let plain = match self.named_folders.get(&named.canonical) {
            Some(plain) => *plain,
            None => {
                let plain = fsx::open_resolved(&named, self.policy(), true).is_ok();
                self.named_folders.insert(named.canonical.clone(), plain);
                plain
            }
        };
        plain.then_some(named)
    }

    /// True when the link `path` leads to a known skill, as far as `link_work` tells.
    pub(super) fn leads_to_known(&mut self, path: &Path, known: &Known) -> bool {
        self.known_link(path, known).is_some()
            || matches!(fsx::resolve_within(path, &mut self.link_work),
                Some(Ok(r)) if known.skill(&r.canonical))
    }

    /// Opens what a link led to once, to check it.
    fn check_entry(&self, resolved: Resolved) -> Result<Resolved, Reason> {
        fsx::open_resolved(&resolved, self.policy(), true).map(|_| resolved)
    }

    /// Resolves the entries that `list_skills` did not get to.
    pub fn resolve_late(&self, entries: &mut [Entry]) {
        for e in entries.iter_mut().filter(|e| e.found.is_none()) {
            if !self.out_of_time() {
                e.found = Some(self.resolve_entry(&e.path, true));
            }
        }
    }

    /// The candidates of one root; `None` when it is absent. What a cap cut off is unread.
    fn list_root(
        &mut self,
        root: &Root,
        missing_ok: bool,
        known: &Known,
    ) -> Result<Option<Vec<(PathBuf, bool)>>, Reason> {
        let Some((dir, canonical)) = self.open_root(root, missing_ok)? else {
            return Ok(None);
        };
        let before = self.gaps.len();
        let listed = self.candidates(&dir, &canonical, Kind::Skills, Some(known))?;
        let cut = self.gaps[before..].iter().map(|g| g.path.clone());
        self.skill_unread.extend(cut);
        Ok(Some(listed))
    }

    /// Records one entry, and reads its `SKILL.md` unless another entry led to it.
    pub fn read_skill(&mut self, entry: Entry) {
        let before = self.gaps.len();
        let path = entry.path;
        match entry.found.filter(|_| !self.out_of_time()) {
            None => self.gap(path.clone(), Reason::TimeBudget),
            Some(found) => {
                if let Some(resolved) = self.entry(&path, entry.is_link, found) {
                    self.skill(&path, resolved, entry.class);
                }
            }
        }
        let read = [Reason::Dangling, Reason::MissingManifest];
        if self.gaps[before..]
            .iter()
            .any(|g| !read.contains(&g.reason))
        {
            self.skill_unread.insert(path);
        }
    }

    fn skill(&mut self, path: &Path, resolved: Resolved, class: &'static str) {
        let alias = Alias {
            path: path.to_path_buf(),
            hops: resolved.hops,
        };
        let key = (ItemKind::Skill, resolved.canonical.clone());
        if self.add_alias(&key, &alias) {
            return;
        }
        let manifest = resolved.canonical.join("SKILL.md");
        let read = self.read_checked(&manifest, FRONT_MATTER_BYTES as u64, false, true);
        // #75: another link can lead here later, so a linked skill is known by its file too.
        let unread = !matches!(read, Ok((Some(_), _)) | Err(Reason::Dangling));
        if unread && resolved.canonical != path {
            self.skill_unread.insert(manifest.clone());
        }
        let (hash, prefix) = match read {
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
}

#[cfg(test)]
mod tests {
    use super::super::fsx::Policy;
    use super::super::scan::{Gap, Limits};
    use super::*;

    /// The listing pass runs out of time: before a root is listed, and after it.
    /// Expected verdict: the first is the outcome of the root. In the second the root was
    /// listed, and each entry is a `time_budget` gap and unread, with no link counted.
    #[test]
    fn a_late_listing_pass_keeps_the_outcome_of_each_root() {
        let dir = std::env::temp_dir().join(format!("agentdog-late-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("skill")).unwrap();
        let dir = std::fs::canonicalize(dir).unwrap();
        std::os::unix::fs::symlink(dir.join("skill"), dir.join("link")).unwrap();
        let root = |path: PathBuf| Root {
            kind: Kind::Skills,
            class: "test",
            path,
        };
        let roots = || vec![(0, root(dir.clone())), (1, root(dir.join("absent")))];
        let known = Known::new(None);
        let late = Limits {
            max_time: std::time::Duration::ZERO,
            ..Limits::default()
        };
        for (limits, want) in [
            (late, [Err(Reason::TimeBudget), Err(Reason::TimeBudget)]),
            (Limits::default(), [Ok(true), Ok(false)]),
        ] {
            let mut s = Scanner::new(limits, Policy::new(vec![dir.clone()], vec![]));
            let entries = s.list_skills(roots(), true, &known);
            let outcomes: Vec<_> = s.roots.iter().map(|r| r.outcome).collect();
            assert_eq!(outcomes, want);
            for mut entry in entries {
                assert!(entry.found.is_some());
                entry.found = None;
                let path = entry.path.clone();
                s.read_skill(entry);
                assert_eq!(
                    s.gaps.pop(),
                    Some(Gap::new(path.clone(), Reason::TimeBudget))
                );
                assert!(s.skill_unread.contains(&path));
            }
            assert_eq!(s.links.entries, 0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #80: what the text of a link says is checked against the folders. `kept/good` and
    /// `kept/moved` are in the baseline, and `kept/moved` is now a link to a new folder.
    /// Expected verdict: only a link that names the plain folder `kept/good` gets its
    /// place. The work left is 0, so each other link has no verdict here.
    #[test]
    fn only_a_plain_known_folder_is_told_from_the_text() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("agentdog-text-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for folder in ["r", "kept/good", "new", "shut/denied"] {
            std::fs::create_dir_all(dir.join(folder)).unwrap();
        }
        let dir = std::fs::canonicalize(dir).unwrap();
        symlink("../new", dir.join("kept/moved")).unwrap();
        symlink("kept", dir.join("by")).unwrap();
        let known = [
            "kept/good",
            "kept/moved",
            "kept/gone",
            "shut/denied",
            "r/loop",
        ];
        let stored = super::super::baseline::Stored {
            skills: known
                .map(|p| super::super::skill_files::skill_key(&dir.join(p)))
                .map(|k| (k, Default::default()))
                .into(),
            ..Default::default()
        };
        let known = Known::new(Some(&stored));
        let policy = Policy::new(vec![dir.clone()], vec![dir.join("shut")]);
        let mut s = Scanner::new(Limits::default(), policy);
        s.link_work = 0;
        let absolute = dir.join("kept/good");
        let above = format!("{}{}", "../".repeat(100), &absolute.to_str().unwrap()[1..]);
        for (name, target, told) in [
            ("absolute", absolute.to_str().unwrap(), true),
            ("relative", ".././../kept//good/", false),
            ("plain", "../kept/./good/", true),
            ("moved", "../kept/moved", false),
            ("by", "../by/good", false),
            ("back", "../by/../kept/good", false),
            ("gone", "../kept/gone", false),
            ("denied", "../shut/denied", false),
            ("loop", "loop", false),
            ("above", above.as_str(), false),
            ("new", "../new", false),
        ] {
            let link = dir.join("r").join(name);
            symlink(target, &link).unwrap();
            let got = s.known_link(&link, &known).map(|r| (r.canonical, r.hops));
            assert_eq!(got, told.then(|| (absolute.clone(), 1)), "{name}");
            assert_eq!(s.leads_to_known(&link, &known), told, "{name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #80: 20 links, each to another folder, with no work left to follow a link. The
    /// cases are: no known owner, folders that are known, and known ones over 32 deep.
    /// Expected verdict: without a known owner, and for deep folders, no link is checked
    /// or found, so the listing costs what it does without links. A known folder is
    /// checked once, also when a second link names it.
    #[test]
    fn links_that_take_no_work_have_a_fixed_cost() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("agentdog-fixed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for root in ["none", "links", "deep", "shut"] {
            std::fs::create_dir_all(dir.join(root)).unwrap();
        }
        let dir = std::fs::canonicalize(dir).unwrap();
        let deep = format!("{}t", "a/".repeat(32));
        let mut skills = std::collections::BTreeMap::new();
        for i in 0..20 {
            for (root, folder) in [("links", format!("t{i}")), ("deep", format!("{deep}{i}"))] {
                let folder = dir.join(folder);
                std::fs::create_dir_all(&folder).unwrap();
                symlink(&folder, dir.join(root).join(format!("l{i}"))).unwrap();
                let key = super::super::skill_files::skill_key(&folder);
                skills.insert(key, Default::default());
            }
        }
        let stored = super::super::baseline::Stored {
            skills,
            ..Default::default()
        };
        // The path parts checked and the links found while `root` is listed.
        let list = |root: &str, known: &Known| {
            let policy = Policy::new(vec![dir.clone()], vec![dir.join("shut")]);
            let mut s = Scanner::new(Limits::default(), policy);
            s.link_work = 0;
            let root = Root {
                kind: Kind::Skills,
                class: "test",
                path: dir.join(root),
            };
            let before = fsx::CHECKED_IN_TEST.get();
            let entries = s.list_skills(vec![(0, root)], true, known);
            let found = entries.iter().filter(|e| e.resolved()).count();
            (fsx::CHECKED_IN_TEST.get() - before, found)
        };
        let nobody = Known::new(None);
        let known = Known::new(Some(&stored));
        let (bare, _) = list("none", &nobody);
        // Root names of other lengths cost the same: parts are counted, not bytes.
        assert_eq!(list("links", &nobody), (bare, 0));
        assert_eq!(list("deep", &nobody), (bare, 0));
        assert_eq!(list("deep", &known), (bare, 0));
        let (once, found) = list("links", &known);
        assert_eq!(found, 20);
        let parts = dir.components().count() as u64 + 1;
        assert!(once > bare && once - bare <= 20 * 2 * parts, "{once}");
        for i in 0..20 {
            let again = dir.join(format!("links/m{i}"));
            symlink(dir.join(format!("t{i}")), again).unwrap();
        }
        assert_eq!(list("links", &known), (once, 40));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Bytes that resolving took from its work on this thread while `f` ran.
    fn looked_up<T>(f: impl FnOnce() -> T) -> (u64, T) {
        let before = fsx::LOOKED_UP_IN_TEST.get();
        let out = f();
        (fsx::LOOKED_UP_IN_TEST.get() - before, out)
    }

    /// B3: three roots of 300 new links, each a chain of 7 with long targets, beside a
    /// known skill and a link to another one.
    /// Expected verdict: before the known skills are read, following links takes at most
    /// `LINK_WORK`, for all roots together. The known skill in its root is found, and so
    /// is the one that a link names directly (#80). A link past that work is followed later.
    #[test]
    fn slow_links_take_a_fixed_amount_of_work() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("agentdog-slow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("x/a")).unwrap();
        let dir = std::fs::canonicalize(dir).unwrap();
        let (plain, linked) = (dir.join("z/plain"), dir.join("kept/linked"));
        for folder in [&plain, &linked, &dir.join("target")] {
            std::fs::create_dir_all(folder).unwrap();
        }
        symlink(&linked, dir.join("z/link")).unwrap();
        for i in 0..7 {
            let next = match i {
                6 => "../target".to_string(),
                _ => format!("c{}", i + 1),
            };
            let target = format!("{}{next}", "a/../".repeat(150));
            symlink(target, dir.join(format!("x/c{i}"))).unwrap();
        }
        let mut roots = vec![dir.join("z")];
        for r in 0..3 {
            let root = dir.join(format!("r{r}"));
            std::fs::create_dir(&root).unwrap();
            for i in 0..300 {
                symlink("../x/c0", root.join(format!("a{i:03}"))).unwrap();
            }
            roots.push(root);
        }
        let stored = super::super::baseline::Stored {
            skills: [&plain, &linked]
                .map(|p| (super::super::skill_files::skill_key(p), Default::default()))
                .into(),
            ..Default::default()
        };
        let known = Known::new(Some(&stored));
        let limits = Limits {
            max_time: std::time::Duration::from_secs(3_600),
            ..Limits::default()
        };
        let mut s = Scanner::new(limits, Policy::new(vec![dir.clone()], vec![]));
        let list = || {
            let root = |path| Root {
                kind: Kind::Skills,
                class: "test",
                path,
            };
            let roots = roots.into_iter().map(root).enumerate().collect();
            s.list_skills(roots, true, &known)
        };
        let (work, mut entries) = looked_up(list);
        // The roots themselves and the known folder cost a few hundred bytes.
        let limit = 4 * 1024 * 1024 + 8 * 1024;
        assert!(work <= limit, "{work} bytes looked up");
        let found: Vec<_> = entries.iter().filter_map(Entry::folder).collect();
        assert!(found.contains(&plain.as_path()));
        assert!(found.contains(&linked.as_path()));
        assert_eq!(entries.len(), 2 + 3 * 256);
        assert!(found.len() < entries.len());
        s.resolve_late(&mut entries);
        assert!(entries.iter().all(Entry::resolved));
        assert!(entries.iter().any(|e| e.folder() == Some(&linked)));
        assert_eq!(s.links.entries, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
