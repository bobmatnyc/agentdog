//! The order of a run over its owners, and the purse each one reads from.
//!
//! Why: issue #76. Every owner of the baseline gets a share that depends on those owners
//! only, so nothing added later can leave a known skill or repository unread.
//! What: `run` lists the skill roots, then the folders of the known skills and the files
//! of the known config roots, and splits `Purse::claimable` over them. Each known owner
//! is read from its own share. Everything new shares the pool, which is all that the
//! shares leave of the run's limits: first one manifest per new skill, the npm packages
//! and the launchers in the order found, then equal parts for the new config roots and
//! the files in new skill folders.
//! Test: `tests/owner_budget.rs`, `owner_tests.rs`.
// See #76

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::budget::{Purse, Room, shares};
use super::config::{self, ConfigScan};
use super::fsx::Policy;
use super::known::Known;
use super::roots::{Kind, Root};
use super::scan::{ItemKind, Scanner};
use super::skill_files::{self, Listed, SkillFiles};

/// A known skill: its folder, listed unless it has no `SKILL.md` to read, and its share.
struct Claim {
    listed: Option<Listed>,
    purse: Purse,
}

/// Scans the skill, npm, bin and config `roots`, each with its place among the roots of
/// the run, under the run's own budgets. `capped` are the config roots past the root cap.
pub fn run(
    scanner: &mut Scanner,
    known: &Known,
    roots: Vec<(usize, Root)>,
    capped: &[PathBuf],
    mut config: config::Scan,
    missing_ok: bool,
) -> (ConfigScan, SkillFiles) {
    let mut skills = Vec::new();
    let mut others = Vec::new();
    let mut repos = (Vec::new(), Vec::new());
    for (at, root) in roots {
        match root.kind {
            Kind::Skills => skills.push((at, root)),
            Kind::Config if known.config(&root.path) => repos.0.push((at, root)),
            Kind::Config => repos.1.push((at, root)),
            _ => others.push((at, root)),
        }
    }
    let entries = scanner.list_skills(skills, missing_ok, known);
    let (mut entries, mut late): (Vec<_>, Vec<_>) = entries.into_iter().partition(|e| e.resolved());
    let folders = entries.iter().filter_map(|e| e.folder());
    let folders: BTreeSet<PathBuf> = folders
        .filter(|f| known.skill(f))
        .map(|f| f.to_path_buf())
        .collect();
    let mut room = Room::new(&scanner.limits());
    let repos_listed = config.list(scanner, repos.0);
    let (mut claims, repo_purses) = claim(scanner, folders, &repos_listed, &mut room);
    let claimed = claims.values().map(|c| c.purse).chain(repo_purses.clone());
    let mut pool = claimed.fold(Purse::whole(&scanner.limits()), Purse::without);
    // Known skills first, so a new one cannot use the time they need.
    entries.sort_by_key(|e| !e.folder().is_some_and(|f| claims.contains_key(f)));
    for entry in entries {
        let claim = entry.folder().and_then(|f| claims.get_mut(f));
        let purse = claim.map_or(&mut pool, |c| &mut c.purse);
        scanner.paid_by(purse, |s| s.read_skill(entry));
    }
    scanner.paid_by(&mut pool, |s| {
        for (at, root) in others {
            s.scan_root(at, root, missing_ok);
        }
    });
    for (root, mut purse) in repos_listed.into_iter().zip(repo_purses) {
        scanner.paid_by(&mut purse, |s| config.read(s, root));
        pool = pool.with(purse);
    }
    let before = scanner.gaps.len();
    let mut files = SkillFiles::new();
    for (root, mut claim) in claims {
        let is_skill = scanner.items.contains_key(&(ItemKind::Skill, root));
        if let Some(listed) = claim.listed.filter(|_| is_skill) {
            let read = scanner.paid_by(&mut claim.purse, |s| skill_files::read_listed(s, listed));
            files.extend([read]);
        }
        // What was counted and not read, such as a file that was refused.
        pool = pool.with(claim.purse);
    }
    // Links that take too long to follow are new, and wait for the known owners.
    scanner.resolve_late(&mut late);
    for entry in late {
        scanner.paid_by(&mut pool, |s| s.read_skill(entry));
    }
    let new = scanner.items.keys().filter(|(kind, path)| {
        *kind == ItemKind::Skill && !files.contains_key(&skill_files::skill_key(path))
    });
    let new: Vec<PathBuf> = new.map(|(_, path)| path.clone()).collect();
    let new: Vec<&Path> = new.iter().map(PathBuf::as_path).collect();
    let new = skill_files::list(scanner, &new, &mut room);
    let repos = config.list(scanner, repos.1);
    let mut sizes: Vec<Vec<u64>> = new.iter().map(|l| l.sizes().collect()).collect();
    sizes.extend(repos.iter().map(config::Listed::sizes));
    let mut purses = shares(pool, &sizes).into_iter();
    let folders: Vec<(Listed, Purse)> = new.into_iter().zip(purses.by_ref()).collect();
    for (root, mut purse) in repos.into_iter().zip(purses) {
        scanner.paid_by(&mut purse, |s| config.read(s, root));
    }
    for (listed, mut purse) in folders {
        files.extend([scanner.paid_by(&mut purse, |s| skill_files::read_listed(s, listed))]);
    }
    // The report names config gaps before those in skill folders.
    let in_folders = scanner.gaps.split_off(before);
    let config = config.finish(scanner, capped);
    scanner.gaps.extend(in_folders);
    (config, files)
}

/// Lists the known skill `folders` and gives each, and each of the known `repos`, its
/// share.
fn claim(
    scanner: &mut Scanner,
    folders: BTreeSet<PathBuf>,
    repos: &[config::Listed],
    room: &mut Room,
) -> (BTreeMap<PathBuf, Claim>, Vec<Purse>) {
    // A folder whose `SKILL.md` will not be read gives no skill, and needs nothing.
    let manifests: Vec<Option<u64>> = folders
        .iter()
        .map(|f| scanner.price(&f.join("SKILL.md")))
        .collect();
    let skills = folders.iter().zip(&manifests).filter(|(_, m)| m.is_some());
    let skills: Vec<&Path> = skills.map(|(f, _)| f.as_path()).collect();
    let mut listed = skill_files::list(scanner, &skills, room).into_iter();
    let mut claims = BTreeMap::new();
    let mut sizes: Vec<Vec<u64>> = Vec::new();
    for (root, manifest) in folders.into_iter().zip(manifests) {
        let listed = manifest.and_then(|_| listed.next());
        let files = listed.iter().flat_map(Listed::sizes);
        sizes.push(manifest.into_iter().chain(files).collect());
        let purse = Purse::default();
        claims.insert(root, Claim { listed, purse });
    }
    sizes.extend(repos.iter().map(config::Listed::sizes));
    let mut purses = shares(Purse::claimable(&scanner.limits()), &sizes);
    let repos = purses.split_off(claims.len());
    for (claim, purse) in claims.values_mut().zip(purses) {
        claim.purse = purse;
    }
    (claims, repos)
}

/// Scans config `roots` alone, as the sampler does.
pub fn config_only(
    scanner: &mut Scanner,
    known: &Known,
    roots: Vec<Root>,
    policy: &Policy,
) -> ConfigScan {
    let roots = roots.into_iter().enumerate().collect();
    let config = config::Scan::new(policy, true);
    run(scanner, known, roots, &[], config, true).0
}
