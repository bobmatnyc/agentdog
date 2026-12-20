//! The inventory baseline: canonical skill path to content hash, config file path to
//! content hash, and a hash per file in each skill folder, kept in a caller-supplied
//! state directory.
//!
//! Why: issue #12 raises a provenance finding for a skill that is new or changed since a
//! recorded baseline; issue #17 does the same for agent and MCP config files. The first
//! scan has nothing to compare against, so it records the baseline and says so instead
//! of flagging every entry. Config files can hold secrets, so the baseline keeps a path
//! and a hash per file and never a value. Names and counts in a scanned folder are
//! untrusted, so a path that was not read is kept as a digest of fixed size, and nothing
//! found can stop the baseline from being written (#75).
//! What: one JSON object, `schema_version` 2. `load` reads `inventory-baseline.json`
//! (bounded, no link following); a missing file is `FirstRun`. Schema 1 files are
//! converted in memory (`schema1`). `write` (`writer`) stores a new file, or replaces the
//! one that was loaded to add a section that an older build did not record. Delete the
//! file to accept the current state.
//! Test: `baseline_round_trips_and_rejects_garbage`, `every_cut_of_a_baseline_is_refused`,
//! `the_scan_limits_cannot_reach_the_size_limit`, and the tests of the modules below.
// See #12

mod reader;
mod schema1;
mod writer;

use std::collections::BTreeMap;
use std::fs::Metadata;
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;

use serde_json::Value;

use super::digest::Digest;
use super::fsx::{self, Reason};
#[cfg(test)]
pub use writer::{BEFORE_PUBLISH_IN_TEST, DIR_SYNC_FAILS_IN_TEST, LIMIT_IN_TEST};
pub use writer::{Published, write};

/// File name inside the state directory.
pub const FILE_NAME: &str = "inventory-baseline.json";
/// #75: largest baseline written or read. `the_scan_limits_cannot_reach_the_size_limit`
/// computes what a scan can need at most.
pub const MAX_BYTES: u64 = 96 * 1024 * 1024;
/// The version written.
const SCHEMA_VERSION: u8 = 2;

/// Relative or absolute path key to `sha256:<hex>`.
pub type Hashes = BTreeMap<String, String>;

/// #75: one config root: who it is, and what in it was not read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigRoot {
    /// Its canonical path and its path as given. From a schema 1 file, every root the
    /// paths in `unread` could belong to.
    pub id: Vec<Digest>,
    /// Paths not read, files or directories, sorted.
    pub unread: Vec<Digest>,
}

/// #17: the config section: paths and hashes, no value from a file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    /// Config file path to hash.
    pub files: Hashes,
    /// #73: `None` for a baseline written before unread paths were recorded.
    pub roots: Option<Vec<ConfigRoot>>,
    /// A schema 1 file said that any path it lacks was not read.
    pub all_unread: bool,
}

/// One skill. `hash` or `files` is `None` when an older build did not record it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Skill {
    /// The hash of its `SKILL.md`.
    pub hash: Option<String>,
    /// #70: path relative to the skill folder to hash; no root `SKILL.md`.
    pub files: Option<Hashes>,
    /// Paths in the folder that were not read, sorted; the folder itself is all of it.
    pub unread: Vec<Digest>,
    /// The skill roots that reached it, canonical and as given, sorted; `None` when not
    /// recorded.
    pub roots: Option<Vec<Digest>>,
}

/// A parsed baseline file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stored {
    pub created_at: Option<String>,
    /// More roots were past the root cap than `capped` holds.
    pub rest: bool,
    /// Roots past the root cap, as given and canonical, sorted.
    pub capped: Vec<Digest>,
    /// `None` for a baseline written before config tracking.
    pub config: Option<Config>,
    /// Canonical skill path to skill.
    pub skills: BTreeMap<String, Skill>,
    /// #70: false for a baseline written before skill folders were hashed.
    pub skill_files: bool,
    /// Entries of a skill root that were not read and gave no skill, sorted.
    pub skill_unread: Vec<Digest>,
    /// A schema 1 file said that any skill it lacks was not recorded.
    pub skills_unread: bool,
}

impl Stored {
    /// This baseline with each section it lacks taken from `found`. The sections it has
    /// are kept, with the date they were recorded.
    pub fn completed(&self, found: Stored) -> Stored {
        let mut out = self.clone();
        out.created_at = self.created_at.clone().or(found.created_at);
        if out.config.is_none() {
            out.config = found.config;
        }
        out.rest |= found.rest;
        out.capped.extend(found.capped);
        out.capped.sort_unstable();
        out.capped.dedup();
        if !out.skill_files {
            out.skill_files = true;
            out.skill_unread = found.skill_unread;
            for (key, new) in found.skills {
                let skill = out.skills.entry(key).or_default();
                let hash = skill.hash.take();
                *skill = Skill { hash, ..new };
            }
        }
        out
    }
}

/// #75: which file was loaded, so that a rewrite never replaces another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    dev: u64,
    ino: u64,
    modified: (i64, i64),
    len: u64,
}

impl Stamp {
    fn of(m: &Metadata) -> Stamp {
        Stamp {
            dev: m.dev(),
            ino: m.ino(),
            modified: (m.mtime(), m.mtime_nsec()),
            len: m.len(),
        }
    }
}

/// The outcome of loading the baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loaded {
    /// No baseline file existed.
    FirstRun,
    /// The baseline parsed.
    Present(Stored, Stamp),
    /// The file exists but could not be read or parsed.
    Unreadable(Reason),
}

impl Loaded {
    /// The baseline, if one was read.
    pub fn stored(&self) -> Option<&Stored> {
        match self {
            Loaded::Present(stored, _) => Some(stored),
            _ => None,
        }
    }
}

/// Loads the baseline from `state_dir`, creating the directory (0700) if it is absent.
pub fn load(state_dir: &Path) -> Loaded {
    if let Err(e) = std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(state_dir)
    {
        return Loaded::Unreadable(Reason::from_io(&e));
    }
    let path = state_dir.join(FILE_NAME);
    // The file itself must not be a link: a planted link could point the read anywhere.
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() => return Loaded::Unreadable(Reason::NotRegularFile),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Loaded::FirstRun,
        Err(e) => return Loaded::Unreadable(Reason::from_io(&e)),
    }
    match read(&path) {
        Ok((stored, stamp)) => Loaded::Present(stored, stamp),
        Err(r) => Loaded::Unreadable(r),
    }
}

/// Reads and parses the file. Up to the schema 1 limit it is parsed as JSON text first,
/// to learn the schema; a larger file must start as `write` starts it.
fn read(path: &Path) -> Result<(Stored, Stamp), Reason> {
    let resolved = fsx::resolve(path)?;
    let mut file = fsx::open_canonical(&resolved.canonical, false)?;
    let meta = file.metadata().map_err(|e| Reason::from_io(&e))?;
    if meta.len() > MAX_BYTES {
        return Err(Reason::OverSizeCap);
    }
    let stamp = Stamp::of(&meta);
    let mut start = Vec::new();
    let mut head = file.by_ref().take(schema1::MAX_BYTES + 1);
    head.read_to_end(&mut start)
        .map_err(|e| Reason::from_io(&e))?;
    let stored = if start.len() as u64 > schema1::MAX_BYTES {
        if !start.starts_with(writer::START.as_bytes()) {
            return Err(Reason::OverSizeCap);
        }
        // A file that grows past the limit while it is read is cut short and refused.
        reader::read(start.chain(file.take(MAX_BYTES - schema1::MAX_BYTES)))
    } else if start.starts_with(writer::START.as_bytes()) {
        reader::read(start.as_slice())
    } else {
        parse_small(&start)
    };
    Ok((stored.ok_or(Reason::InvalidManifest)?, stamp))
}

/// Parses a file that does not start as `write` starts it; `None` if the shape is wrong.
fn parse_small(text: &[u8]) -> Option<Stored> {
    let v: Value = serde_json::from_slice(text).ok()?;
    match v.get("schema_version")?.as_u64()? {
        1 => schema1::convert(&v),
        2 => reader::read(text),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
