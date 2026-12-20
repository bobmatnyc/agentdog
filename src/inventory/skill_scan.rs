//! The skill roots: each is listed and its entries resolved before any file is read, then
//! the `SKILL.md` of each skill is read.
//!
//! Why: issue #76. Which skills the baseline knows must be settled before a new one is
//! read, or a flood of new skills uses the budget of the known ones.
//! What: `list_skills` lists every skill root and resolves its entries, those that the
//! baseline holds by their own path first, so a flood cannot use the time they need. It
//! keeps paths only, no open file. `read_skill` then records one entry, and reads its
//! `SKILL.md` from the purse the caller chose.
//! Test: `tests/owner_budget.rs`, `owner_tests.rs`, and the skill fixtures in
//! `tests/inventory.rs`.
// See #76

use std::path::{Path, PathBuf};

use super::fsx::{Reason, Resolved};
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
    /// Where it leads; `None` when the time ran out first.
    found: Option<Result<Resolved, Reason>>,
}

impl Entry {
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
                if !self.out_of_time() {
                    e.found = Some(self.resolve_entry(&e.path, true));
                }
            }
        }
        entries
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
}
