//! Which owners the loaded baseline knows, and so which claim their budget first.
//!
//! Why: issue #76. A flood of new skills or repositories must not lower what the owners
//! in the baseline get, so those are counted and given their shares before anything new
//! is read.
//! What: `Known` answers from the baseline loaded before the scan. A skill is known by
//! its canonical path, a config root by its identity. When the baseline holds no owner at all (none was recorded, or it
//! cannot be read), every owner counts as known: the run that records a baseline then
//! gives the same shares as the next run, which knows them all.
//! Test: `tests/owner_budget.rs` and `owner_tests.rs`.
// See #76

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use super::baseline::Stored;
use super::config::possible_roots;
use super::digest::{self, Digest, Tag, given};
use super::fsx;
use super::skill_files::{key_path, skill_key};

/// Most parts, `/` included, of a known path that a link may name without paying for it.
// #80: the check of one path looks up each folder above it, so its cost grows with the
// square of the depth. Deeper ones are followed within the fixed work for links.
const MAX_NAMED_PARTS: usize = 33;

/// The owners of a loaded baseline.
pub struct Known<'a> {
    /// `None` when the baseline holds no owner.
    stored: Option<&'a Stored>,
    /// The identities of the config roots it names.
    roots: HashSet<&'a Digest>,
    /// The config roots its files can belong to: a schema 1 file names no root.
    above_files: HashSet<PathBuf>,
}

impl<'a> Known<'a> {
    /// `stored` is the baseline, or `None` when there is none to compare with.
    pub fn new(stored: Option<&'a Stored>) -> Known<'a> {
        let config = stored.and_then(|s| s.config.as_ref());
        let roots = config.iter().flat_map(|c| c.roots.iter().flatten());
        let roots: HashSet<&Digest> = roots.flat_map(|r| &r.id).collect();
        let mut above_files = HashSet::new();
        for file in config.iter().flat_map(|c| c.files.keys()) {
            above_files.extend(possible_roots(&key_path(file)).map(Path::to_path_buf));
        }
        let holds_owner =
            |s: &&Stored| !s.skills.is_empty() || !roots.is_empty() || !above_files.is_empty();
        Known {
            stored: stored.filter(holds_owner),
            roots,
            above_files,
        }
    }

    /// True when the skill at `path` claims its budget before new owners.
    // A skill of an older baseline counts too, also while its files are first recorded.
    pub fn skill(&self, path: &Path) -> bool {
        self.stored
            .is_none_or(|s| s.skills.contains_key(&skill_key(path)))
    }

    /// The known skill that the text of the link `path` names, when the target is some
    /// `..` and then plain names. The folder of `path` must be canonical. `None` when the
    /// baseline names no owner, or the skill is deeper than `MAX_NAMED_PARTS`.
    ///
    /// This is what the text says, not where the link leads: a part of the target can be
    /// a link itself. `Scanner::known_link` checks that.
    // #80: told from one `readlink`, so it needs none of the fixed work for links.
    pub fn named_by(&self, path: &Path) -> Option<PathBuf> {
        // Not `skill`: without an owner it is true for every path, and each link could
        // name another folder to check.
        let skills = &self.stored?.skills;
        let target = std::fs::read_link(path).ok()?;
        let mut at = path.parent()?.to_path_buf();
        let mut down = false;
        for c in target.components() {
            match c {
                Component::RootDir => at = PathBuf::from("/"),
                // Above `/`, or back out of a name that can be a link: not told here.
                Component::ParentDir => {
                    if down || !at.pop() {
                        return None;
                    }
                }
                Component::Normal(n) => {
                    down = true;
                    at.push(n);
                }
                _ => {}
            }
        }
        let shallow = at.components().count() <= MAX_NAMED_PARTS;
        (shallow && skills.contains_key(&skill_key(&at))).then_some(at)
    }

    /// True when the config root given as `path` claims its budget before new owners. It
    /// is known by that path or by its canonical one.
    pub fn config(&self, path: &Path) -> bool {
        let has = |p: &Path| self.roots.contains(&digest::of(Tag::ConfigRoot, p));
        self.stored.is_none()
            || has(&given(path))
            || fsx::resolve(path)
                .is_ok_and(|r| has(&r.canonical) || self.above_files.contains(&r.canonical))
    }
}

#[cfg(test)]
mod tests {
    use super::super::baseline::{Config, ConfigRoot, Skill};
    use super::*;

    /// A config root is known by its path as given, by its canonical path, and in a
    /// schema 1 baseline, which names no root, by a file in it.
    #[test]
    fn a_config_root_is_known_by_each_identity() {
        let dir = std::env::temp_dir().join(format!("agentdog-known-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("repo")).unwrap();
        let dir = std::fs::canonicalize(dir).unwrap();
        let (repo, link) = (dir.join("repo"), dir.join("link"));
        std::os::unix::fs::symlink(&repo, &link).unwrap();
        let id = |p: &Path| digest::of(Tag::ConfigRoot, p);
        let named = |p: &Path| Config {
            roots: Some(vec![ConfigRoot {
                id: vec![id(p)],
                unread: Vec::new(),
            }]),
            ..Config::default()
        };
        let file = skill_key(&repo.join(".claude/settings.json"));
        let by_file = Config {
            files: [(file, "sha256:00".to_string())].into(),
            ..Config::default()
        };
        let other = dir.join("other");
        for (config, want) in [
            (named(&link), [false, true, false]),
            (named(&repo), [true, true, false]),
            (by_file, [true, true, false]),
        ] {
            let stored = Stored {
                config: Some(config),
                ..Stored::default()
            };
            let known = Known::new(Some(&stored));
            assert_eq!([&repo, &link, &other].map(|p| known.config(p)), want);
            assert!(!known.skill(&repo));
        }
        // Nobody is known: no baseline, or one that names no owner.
        for stored in [None, Some(&Stored::default())] {
            let known = Known::new(stored);
            assert!(known.config(&other) && known.skill(&other));
        }
        let skills = Stored {
            skills: [(skill_key(&repo), Skill::default())].into(),
            ..Stored::default()
        };
        let known = Known::new(Some(&skills));
        assert!(known.skill(&repo) && !known.skill(&other) && !known.config(&repo));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
