//! Converts a schema 1 baseline, which kept unread paths as text, to the form in memory.
//!
//! Why: issue #75. A user's baseline is the only record of the state they accepted, so
//! every earlier one must still load: v0.8.1 (`skills` only), the builds that added
//! `config` and `skill_files`, and the one that added `config_unread`.
//! What: `convert` maps each section and turns an unread path into its digest. A schema 1
//! file does not name the roots it scanned. A config path gets the digest of every root
//! it could belong to; a skill's `roots` stay `None`. The marks for what did not fit
//! become an unread skill directory (`dir/`) or the flag for everything (`/`).
//! Test: `marks_of_schema_1_are_kept`, and `old_baselines_load_without_false_findings` in
//! `tests/inventory.rs`.
// See #75

use std::collections::BTreeMap;

use serde_json::Value;

use super::{Config, ConfigRoot, Hashes, Skill, Stored};
use crate::inventory::config;
use crate::inventory::digest::{Digest, Tag, of};
use crate::inventory::skill_files::{join, key_path, unescape};

/// Largest schema 1 file an older build wrote or read.
pub(super) const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// The key that stood for every path too large to record.
const REST: &str = "/";

fn hashes(v: &Value) -> Option<Hashes> {
    let entries = v.as_object()?.iter();
    entries
        .map(|(k, h)| Some((k.clone(), h.as_str()?.to_string())))
        .collect()
}

/// The strings of a list.
fn strings(v: &Value) -> Option<Vec<&str>> {
    v.as_array()?.iter().map(Value::as_str).collect()
}

/// The stored form of a schema 1 file; `None` if the shape is wrong.
pub(super) fn convert(v: &Value) -> Option<Stored> {
    let mut out = Stored {
        created_at: v
            .get("created_at")
            .and_then(Value::as_str)
            .map(str::to_string),
        ..Stored::default()
    };
    for (path, hash) in hashes(v.get("skills")?)? {
        let skill: &mut Skill = out.skills.entry(path).or_default();
        skill.hash = Some(hash);
    }
    // #17: an absent section is a pre-#17 baseline; a malformed one is garbage.
    if let Some(files) = v.get("config") {
        let mut config = Config {
            files: hashes(files)?,
            ..Config::default()
        };
        // #73: absent in a baseline that did not record what it could not read.
        if let Some(unread) = v.get("config_unread") {
            let unread = strings(unread)?;
            config.all_unread = unread.contains(&REST);
            config.roots = Some(config_roots(&unread));
        }
        out.config = Some(config);
    }
    // #70: likewise for the skill folder section.
    if let Some(folders) = v.get("skill_files") {
        out.skill_files = true;
        for (key, folder) in folders.as_object()? {
            let files = hashes(folder.get("files")?)?;
            let unread = strings(folder.get("unread")?)?;
            if key == REST {
                out.skills_unread = true;
                continue;
            }
            if let Some(dir) = key.strip_suffix('/') {
                out.skill_unread.push(of(Tag::Skill, &key_path(dir)));
                continue;
            }
            let path = key_path(key);
            let unread = unread.iter().map(|rel| join(&path, &unescape(rel)));
            let mut unread: Vec<Digest> = unread.map(|p| of(Tag::Skill, &p)).collect();
            unread.sort_unstable();
            let skill = out.skills.entry(key.clone()).or_default();
            skill.files = Some(files);
            skill.unread = unread;
        }
        out.skill_unread.sort_unstable();
    }
    Some(out)
}

/// The unread config paths, grouped by the roots they could belong to.
fn config_roots(unread: &[&str]) -> Vec<ConfigRoot> {
    let mut by_id: BTreeMap<Vec<Digest>, Vec<Digest>> = BTreeMap::new();
    for key in unread.iter().filter(|k| **k != REST) {
        let path = key_path(key);
        let id = config::possible_roots(&path);
        let id = id.map(|r| of(Tag::ConfigRoot, r)).collect();
        by_id.entry(id).or_default().push(of(Tag::Config, &path));
    }
    let roots = by_id.into_iter().map(|(id, mut unread)| {
        unread.sort_unstable();
        ConfigRoot { id, unread }
    });
    roots.collect()
}
