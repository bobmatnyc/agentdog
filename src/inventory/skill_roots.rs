//! What the skill roots of a run say about the baseline: which skills and roots an
//! earlier run did not read, and which recorded ones this run looked for.
//!
//! Why: issue #75. A skill whose `SKILL.md` could not be read when the baseline was
//! recorded is not a new skill later, and what the baseline did not read must stay a gap
//! when the skill, its link or its whole root is deleted.
//! What: `SkillRoots::new` collects the roots asked for and the entries in them that gave
//! no skill. `record` adds both to a new baseline. `unread_before` names the skills of
//! this run that the baseline could not read, `lost` the gaps for entries that are gone,
//! and `looked_for` whether a recorded skill would have been found.
//! Test: `skills_unread_at_baseline_are_gaps_not_new`, `deleted_roots_and_links_keep_their_gaps`,
//! `deleted_roots_match_however_they_are_given` and
//! `an_absent_root_past_the_cap_is_not_unread` in `tests/baseline.rs`.
// See #75

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use super::baseline::{Skill, Stored};
use super::digest::{self, Digest, Tag, given};
use super::fsx::{self, Reason};
use super::roots::Kind;
use super::scan::{Gap, Item, ItemKind, Scanner};
use super::skill_files::skill_key;

/// The identities of a skill root: its path as given, and its canonical path if it
/// resolves.
pub(super) fn ids(as_given: &Path) -> Vec<Digest> {
    let canonical = fsx::resolve(as_given).ok().map(|r| r.canonical);
    let paths = [Some(given(as_given)), canonical];
    let mut out: Vec<Digest> = paths
        .iter()
        .flatten()
        .map(|p| digest::of(Tag::SkillRoot, p))
        .collect();
    out.dedup();
    out
}

/// The skill roots of one run.
pub(super) struct SkillRoots {
    /// Canonical path of each root listed, with its identities.
    listed: BTreeMap<PathBuf, Vec<Digest>>,
    /// The identities of the roots listed or missing, so that a skill recorded in one was
    /// looked for. A root that could not be read is this run's own gap.
    looked: HashSet<Digest>,
    /// Entries that were not read and gave no skill, and roots that were not listed in
    /// full, as digests.
    unread: BTreeSet<Digest>,
}

impl SkillRoots {
    pub(super) fn new(scanner: &Scanner) -> SkillRoots {
        let mut out = SkillRoots {
            listed: BTreeMap::new(),
            looked: HashSet::new(),
            unread: BTreeSet::new(),
        };
        let mut shut = Vec::new();
        for r in scanner.roots.iter().filter(|r| r.root.kind == Kind::Skills) {
            let ids = ids(&r.root.path);
            let canonical = fsx::resolve(&r.root.path).map(|x| x.canonical);
            match (r.outcome, canonical) {
                (Ok(true), Ok(path)) => {
                    out.looked.extend(&ids);
                    out.listed.entry(path).or_default().extend(ids);
                }
                (Ok(_) | Err(Reason::Dangling), _) => out.looked.extend(ids),
                (Err(_), Ok(path)) => shut.push(path),
                // Known only by its path as given, which must not pass for an entry.
                (Err(_), Err(_)) => {
                    let path = given(&r.root.path);
                    out.unread.insert(digest::of(Tag::SkillRoot, &path));
                }
            }
        }
        // A root read under another spelling is not unread.
        shut.retain(|p| !out.listed.contains_key(p));
        out.unread
            .extend(shut.iter().map(|p| digest::of(Tag::Skill, p)));
        let entries = scanner.skill_unread.iter();
        // A directory cut off holds its entries.
        let entries = entries.filter(|p| {
            let dir = p.parent();
            !dir.is_some_and(|d| scanner.skill_unread.contains(d))
        });
        out.unread
            .extend(entries.map(|p| digest::of(Tag::Skill, p)));
        out
    }

    /// The identities of the roots `past_cap`, without each one listed under another
    /// spelling, which was read, and each one that does not exist (#76), which is absent.
    pub(super) fn capped_ids(&self, past_cap: &[PathBuf]) -> Vec<Digest> {
        let unread = past_cap.iter().filter(|p| match fsx::resolve(p) {
            Ok(r) => !self.listed.contains_key(&r.canonical),
            Err(reason) => reason != Reason::Dangling,
        });
        unread.flat_map(|p| ids(p)).collect()
    }

    /// The canonical roots that led to `item`, each by the parent of an entry.
    fn of_item(item: &Item) -> impl Iterator<Item = &Path> {
        item.aliases.iter().filter_map(|a| a.path.parent())
    }

    /// Adds to a new baseline the roots that led to each skill and the entries not read.
    pub(super) fn record(&self, scanner: &Scanner, stored: &mut Stored) {
        for item in scanner.items.values().filter(|i| i.kind == ItemKind::Skill) {
            if let Some(skill) = stored.skills.get_mut(&skill_key(&item.path)) {
                let roots: BTreeSet<Digest> = Self::of_item(item)
                    .filter_map(|r| self.listed.get(r))
                    .flatten()
                    .copied()
                    .collect();
                skill.roots = Some(roots.into_iter().collect());
            }
        }
        stored.skill_unread = self.unread.iter().copied().collect();
    }

    /// The listed roots that the baseline did not read at all: past the root cap, or not
    /// known to a baseline that could not record every root or every skill.
    fn whole<'a>(&'a self, stored: &'a Stored) -> impl Iterator<Item = &'a PathBuf> {
        let recorded = stored
            .skills
            .values()
            .flat_map(|s| s.roots.iter().flatten());
        let recorded: HashSet<&Digest> = recorded.collect();
        let whole = self.listed.iter().filter(move |(_, ids)| {
            let known = ids.iter().any(|d| recorded.contains(d));
            let capped = ids.iter().any(|d| stored.capped.binary_search(d).is_ok());
            stored.skills_unread || (!known && (stored.rest || capped))
        });
        whole.map(|(path, _)| path)
    }

    /// The keys of the skills read now that the baseline lacks because it did not read
    /// them: the entry that leads to one, the skill itself under another entry, its root,
    /// or the directory that holds it, which is how schema 1 marked it.
    pub(super) fn unread_before(&self, scanner: &Scanner, stored: &Stored) -> BTreeSet<String> {
        let whole: HashSet<&Path> = self.whole(stored).map(PathBuf::as_path).collect();
        let stored_unread = |d: &Digest| stored.skill_unread.binary_search(d).is_ok();
        let has = |p: &Path| stored_unread(&digest::of(Tag::Skill, p));
        // Roots that did not resolve then, by a path given now.
        let shut = |root: &Path| {
            let ids = self.listed.get(root);
            ids.is_some_and(|ids| ids.iter().any(stored_unread))
        };
        let items = scanner.items.values();
        let unread = items.filter(|i| i.kind == ItemKind::Skill).filter(|item| {
            let entries = item.aliases.iter().map(|a| a.path.as_path());
            let dirs = Self::of_item(item).chain(item.path.parent());
            entries.chain(dirs).any(has)
                || has(&item.path)
                || has(&item.path.join("SKILL.md"))
                || Self::of_item(item).any(|r| whole.contains(r) || shut(r))
        });
        unread
            .map(|i| skill_key(&i.path))
            .filter(|k| stored.skills.get(k).is_none_or(|s| s.hash.is_none()))
            .collect()
    }

    /// True when this run would have found `skill`. A schema 1 baseline does not say
    /// which root led to a skill, so any run over a skill root looked for it. The same
    /// holds for an empty list, from a root that vanished while it was recorded.
    pub(super) fn looked_for(&self, skill: &Skill) -> bool {
        match &skill.roots {
            Some(roots) if !roots.is_empty() => roots.iter().any(|d| self.looked.contains(d)),
            _ => !self.looked.is_empty(),
        }
    }

    /// The gaps for roots and entries the baseline did not read: each such root by name,
    /// and one count for the entries that are neither read nor unread now. The baseline
    /// does not say which root held an entry, so `file`, the baseline itself, stands for
    /// them.
    pub(super) fn lost(&self, scanner: &Scanner, stored: &Stored, file: &Path) -> Vec<Gap> {
        let mut gaps: BTreeSet<&Path> = self.whole(stored).map(PathBuf::as_path).collect();
        let items = scanner.items.values();
        let items = items.filter(|i| i.kind == ItemKind::Skill);
        let entries = items.flat_map(|i| {
            let own = [i.path.clone(), i.path.join("SKILL.md")];
            i.aliases.iter().map(|a| a.path.clone()).chain(own)
        });
        let read: HashSet<Digest> = entries.map(|p| digest::of(Tag::Skill, &p)).collect();
        let roots = self.listed.iter().flat_map(|(p, ids)| {
            let ids = ids.iter().copied().chain([digest::of(Tag::Skill, p)]);
            ids.map(move |d| (d, p))
        });
        let roots: BTreeMap<Digest, &PathBuf> = roots.collect();
        let mut gone = 0;
        for d in &stored.skill_unread {
            match roots.get(d) {
                _ if self.unread.contains(d) => {}
                Some(root) => drop(gaps.insert(root)),
                None => gone += u64::from(!read.contains(d)),
            }
        }
        let gaps = gaps.into_iter();
        let mut gaps: Vec<Gap> = gaps
            .map(|p| Gap::new(p.to_path_buf(), Reason::NotInBaseline))
            .collect();
        if gone > 0 && !self.looked.is_empty() {
            gaps.push(Gap {
                count: Some(gone),
                ..Gap::new(file.to_path_buf(), Reason::NotInBaseline)
            });
        }
        gaps
    }
}

#[cfg(test)]
mod tests {
    use super::super::roots::Root;
    use super::super::scan::RootStatus;
    use super::super::{Limits, fsx::Policy};
    use super::*;

    /// One root given twice, read once and out of time once, in either order.
    /// Expected verdict: it was read, so nothing is recorded as not read.
    #[test]
    fn a_root_read_once_is_not_unread() {
        let dir = std::env::temp_dir();
        let mut outcomes = [Ok(true), Err(Reason::TimeBudget)];
        for _ in 0..2 {
            let mut scanner = Scanner::new(Limits::default(), Policy::default());
            scanner.roots = outcomes
                .map(|outcome| RootStatus {
                    root: Root {
                        kind: Kind::Skills,
                        class: "test",
                        path: dir.clone(),
                    },
                    outcome,
                })
                .into();
            let roots = SkillRoots::new(&scanner);
            assert_eq!((roots.listed.len(), roots.unread.len()), (1, 0));
            outcomes.reverse();
        }
    }
}
