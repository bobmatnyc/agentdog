//! The inventory baseline: canonical skill path to content hash, config file path to
//! content hash, and a hash per file in each skill folder, kept in a caller-supplied
//! state directory.
//!
//! Why: issue #12 raises a provenance finding for a skill that is new or changed since a
//! recorded baseline; issue #17 does the same for agent and MCP config files. The first
//! scan has nothing to compare against, so it records the baseline and says so instead
//! of flagging every entry. Config files can hold secrets, so the baseline keeps a path
//! and a hash per file and never a value.
//! What: `load` reads `inventory-baseline.json` (bounded, no link following); a missing
//! file is `FirstRun`. A baseline written before #17 has no `config` section
//! (`Stored::config` is `None`); one written before #70 has no `skill_files` section; one
//! written before #73 has no `config_unread` list (`Config::unread` is `None`).
//! `write` stores a new baseline through a temp file and
//! `rename`, mode 0600. The baseline is rewritten only to add a missing section;
//! delete the file to accept the current state.
//! Test: `baseline_round_trips_and_rejects_garbage`,
//! `oversize_folders_are_recorded_as_unread`.
// See #12

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::fit::{self, Owner, Put};
use super::fsx::{self, Reason};

/// File name inside the state directory.
pub const FILE_NAME: &str = "inventory-baseline.json";
/// Largest baseline file read.
const MAX_BASELINE_BYTES: u64 = 4 * 1024 * 1024;

/// Skill path to `sha256:<hex>` hash.
pub type Skills = BTreeMap<String, String>;
/// #17: the config section: paths and hashes, no value from a file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    /// Config file path to `sha256:<hex>` hash.
    pub files: BTreeMap<String, String>,
    /// #73: paths not read, files or directories; `None` for a baseline written before
    /// they were recorded.
    pub unread: Option<BTreeSet<String>>,
}

/// #70: skill path to the files in its folder.
pub type SkillFiles = BTreeMap<String, Folder>;

/// #70: the files of one skill folder: what was hashed, and what was not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Folder {
    /// Path relative to the skill folder to `sha256:<hex>`; no root `SKILL.md`.
    pub files: BTreeMap<String, String>,
    /// Relative paths not read, files or directories; `""` is the whole folder.
    pub unread: BTreeSet<String>,
}

/// #73: the key that stands for every path too large to record, in either section.
pub(super) const REST: &str = "/";

impl Folder {
    /// A folder with no comparable file.
    pub(super) fn all_unread() -> Folder {
        Folder {
            unread: BTreeSet::from([String::new()]),
            ..Folder::default()
        }
    }

    pub(super) fn json(&self) -> Value {
        json!({"files": self.files, "unread": self.unread})
    }
}

/// A parsed baseline file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stored {
    pub created_at: Option<String>,
    pub skills: Skills,
    /// #17: `None` for a baseline written before config tracking.
    pub config: Option<Config>,
    /// #70: `None` for a baseline written before skill folders were hashed.
    pub skill_files: Option<SkillFiles>,
}

/// The outcome of loading the baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loaded {
    /// No baseline file existed.
    FirstRun,
    /// The baseline parsed.
    Present(Stored),
    /// The file exists but could not be read or parsed.
    Unreadable(Reason),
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
    let resolved = match fsx::resolve(&path) {
        Ok(r) => r,
        Err(r) => return Loaded::Unreadable(r),
    };
    let file = match fsx::open_canonical(&resolved.canonical, false) {
        Ok(f) => f,
        Err(r) => return Loaded::Unreadable(r),
    };
    let mut text = String::new();
    if file
        .take(MAX_BASELINE_BYTES + 1)
        .read_to_string(&mut text)
        .is_err()
    {
        return Loaded::Unreadable(Reason::InvalidManifest);
    }
    if text.len() as u64 > MAX_BASELINE_BYTES {
        return Loaded::Unreadable(Reason::OverSizeCap);
    }
    parse(&text).map_or(Loaded::Unreadable(Reason::InvalidManifest), Loaded::Present)
}

/// Parses baseline JSON; `None` if the shape is wrong.
fn parse(text: &str) -> Option<Stored> {
    let v: Value = serde_json::from_str(text).ok()?;
    if v.get("schema_version")?.as_u64()? != 1 {
        return None;
    }
    let hashes = |m: &Value| -> Option<BTreeMap<String, String>> {
        m.as_object()?
            .iter()
            .map(|(k, h)| Some((k.clone(), h.as_str()?.to_string())))
            .collect()
    };
    let skills = hashes(v.get("skills")?)?;
    // #17: an absent section is a pre-#17 baseline; a malformed one is garbage.
    let paths = |a: &Value| -> Option<BTreeSet<String>> {
        let paths = a.as_array()?.iter();
        paths.map(|u| u.as_str().map(str::to_string)).collect()
    };
    let config = match v.get("config") {
        None => None,
        Some(c) => Some(Config {
            files: hashes(c)?,
            // #73: absent in a baseline that did not record what it could not read.
            unread: match v.get("config_unread") {
                None => None,
                Some(u) => Some(paths(u)?),
            },
        }),
    };
    // #70: likewise for the skill folder section.
    let folder = |f: &Value| -> Option<Folder> {
        Some(Folder {
            files: hashes(f.get("files")?)?,
            unread: paths(f.get("unread")?)?,
        })
    };
    let skill_files = match v.get("skill_files") {
        None => None,
        Some(s) => Some(
            s.as_object()?
                .iter()
                .map(|(k, f)| Some((k.clone(), folder(f)?)))
                .collect::<Option<_>>()?,
        ),
    };
    let created_at = v.get("created_at").and_then(Value::as_str);
    Some(Stored {
        created_at: created_at.map(str::to_string),
        skills,
        config,
        skill_files,
    })
}

/// The entries to add to a baseline; `None` for a section it already has.
#[derive(Debug, Clone, Default)]
pub struct New {
    pub config: Option<Vec<Owner>>,
    /// Skill folders, and the `SKILL.md` hashes when the baseline has none.
    pub skills: Option<Vec<Owner>>,
}

/// The baseline text with `config` and `skills` shortened to `room` bytes, and the paths
/// that were read and are recorded as unread.
fn shorten(
    config: &[Owner],
    skills: &[Owner],
    room: usize,
    text: &dyn Fn(Vec<Put>) -> String,
) -> (String, Vec<PathBuf>) {
    let fit_skills = |room| {
        let rest = ("skill_files", REST.into(), Folder::all_unread().json());
        fit::fit(skills, room, rest)
    };
    let first = fit_skills(room / 2);
    let rest = ("config_unread", REST.into(), Value::Null);
    let config = fit::fit(config, room - first.used.min(room), rest);
    let skills = fit_skills(room - config.used.min(room));
    let lost = [config.lost, skills.lost].concat();
    (text([config.puts, skills.puts].concat()), lost)
}

/// Writes the baseline in `state_dir`, replacing any existing file: the sections of
/// `keep` as they are, and `new` in full. Only when that passes the size cap is `new`
/// shortened to fit (#73, #75): then half the free room is kept for each of config and
/// skills, and either may use what the other leaves.
/// Returns the paths that were read but did not fit and are recorded as unread. A
/// baseline `load` would refuse for its size is not written: that is `OverSizeCap`, and
/// an existing file stays.
pub fn write(
    state_dir: &Path,
    keep: &Stored,
    new: &New,
    created_at: &str,
) -> Result<Vec<PathBuf>, Reason> {
    let mut body = json!({"schema_version": 1, "created_at": created_at,
        "skills": keep.skills, "config": {}, "skill_files": {}});
    match &keep.config {
        Some(c) => {
            body["config"] = json!(c.files);
            if let Some(unread) = &c.unread {
                body["config_unread"] = json!(unread);
            }
        }
        None => body["config_unread"] = json!([]),
    }
    if let Some(files) = &keep.skill_files {
        let files = files.iter().map(|(k, f)| (k.clone(), f.json()));
        body["skill_files"] = Value::Object(files.collect());
    }
    let max = MAX_BASELINE_BYTES as usize - 1; // the final newline
    let room = max.saturating_sub(body.to_string().len());
    let owners = |o: &Option<Vec<Owner>>| o.clone().unwrap_or_default();
    let (config, skills) = (owners(&new.config), owners(&new.skills));
    let text = |puts: Vec<Put>| {
        let mut body = body.clone();
        for (section, key, value) in puts {
            match &mut body[section] {
                Value::Array(list) => list.push(json!(key)),
                map => map[key] = value,
            }
        }
        body.to_string()
    };
    let mut lost = Vec::new();
    let mut body = text([fit::full(&config), fit::full(&skills)].concat());
    if body.len() > max {
        (body, lost) = shorten(&config, &skills, room, &text);
    }
    if body.len() > max {
        return Err(Reason::OverSizeCap);
    }
    let tmp = state_dir.join(format!(".{FILE_NAME}.tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| Reason::from_io(&e))?;
    let written = f
        .write_all(format!("{body}\n").as_bytes())
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(&tmp, state_dir.join(FILE_NAME)));
    written.map(|()| lost).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        Reason::from_io(&e)
    })
}

#[cfg(test)]
mod tests {
    use super::super::skill_files;
    use super::*;

    #[test]
    fn baseline_round_trips_and_rejects_garbage() {
        let dir = std::env::temp_dir().join(format!("agentdog-baseline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("state");
        assert_eq!(load(&state), Loaded::FirstRun);
        let mut skills = Skills::new();
        skills.insert("/x/skill".into(), "sha256:00".into());
        let mut config = Config::default();
        config
            .files
            .insert("/x/.mcp.json".into(), "sha256:11".into());
        config.unread = Some(BTreeSet::from(["/x/.claude/hooks".into()]));
        let folder = Folder {
            files: BTreeMap::from([("run.sh".into(), "sha256:22".into())]),
            unread: BTreeSet::from(["big".into()]),
        };
        let files = SkillFiles::from([("/x/skill".into(), folder)]);
        let stored = Stored {
            created_at: Some("2026-01-01T00:00:00Z".into()),
            skills: skills.clone(),
            config: Some(config),
            skill_files: Some(files),
        };
        let lost = write(&state, &stored, &New::default(), "2026-01-01T00:00:00Z");
        assert_eq!(lost, Ok(vec![]));
        assert_eq!(load(&state), Loaded::Present(stored));
        // #17: a baseline from before config tracking loads with no config section.
        let old = r#"{"schema_version":1,"created_at":"x","skills":{"/x/skill":"sha256:00"}}"#;
        std::fs::write(state.join(FILE_NAME), old).unwrap();
        let Loaded::Present(old) = load(&state) else {
            panic!("pre-#17 baseline did not load");
        };
        assert_eq!(
            (old.skills, old.config, old.skill_files),
            (skills, None, None)
        );
        // #73: a baseline from before unread config paths were recorded says so.
        let old = r#"{"schema_version":1,"skills":{},"config":{"/x":"h"}}"#;
        std::fs::write(state.join(FILE_NAME), old).unwrap();
        let Loaded::Present(old) = load(&state) else {
            panic!("pre-#73 baseline did not load");
        };
        assert_eq!(old.config.unwrap().unread, None);
        for bad in [
            r#"{"schema_version":1,"skills":{},"config":{"/x":1}}"#,
            r#"{"schema_version":1,"skills":{},"config":{},"config_unread":[1]}"#,
            r#"{"schema_version":1,"skills":{},"skill_files":{"/x":{"files":{}}}}"#,
        ] {
            std::fs::write(state.join(FILE_NAME), bad).unwrap();
            assert_eq!(load(&state), Loaded::Unreadable(Reason::InvalidManifest));
        }
        std::fs::write(state.join(FILE_NAME), "{").unwrap();
        assert_eq!(load(&state), Loaded::Unreadable(Reason::InvalidManifest));
        std::fs::remove_file(state.join(FILE_NAME)).unwrap();
        std::os::unix::fs::symlink("/dev/null", state.join(FILE_NAME)).unwrap();
        assert_eq!(load(&state), Loaded::Unreadable(Reason::NotRegularFile));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #70: a folder whose names would push the baseline past the size `load` accepts is
    /// recorded as unread and returned; the other skill is kept; the file still loads.
    #[test]
    fn oversize_folders_are_recorded_as_unread() {
        let dir = std::env::temp_dir().join(format!("agentdog-fit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let of = |n: usize, width: usize| Folder {
            files: (0..n)
                .map(|i| (format!("{i:0width$}"), "sha256:00".into()))
                .collect(),
            unread: (0..200).map(|i| i.to_string()).collect(),
        };
        let files = SkillFiles::from([
            ("/big".into(), of(3_000, 2_000)),
            ("/small".into(), of(2, 10)),
        ]);
        let new = New {
            skills: Some(skill_files::owners(Some(&Skills::new()), &files)),
            ..New::default()
        };
        let lost = write(&dir, &Stored::default(), &new, "x");
        assert_eq!(lost, Ok(vec![PathBuf::from("/big")]));
        let Loaded::Present(stored) = load(&dir) else {
            panic!("the baseline does not load");
        };
        let stored = stored.skill_files.unwrap();
        assert_eq!(stored["/big"], Folder::all_unread());
        assert_eq!(stored["/small"].files.len(), 2);
        // #75: a folder that fits keeps each unread path, however many.
        assert_eq!(stored["/small"].unread.len(), 200);
        // Nothing fits: the existing file stays.
        let wide = Skills::from([("s".repeat(5 << 20), "h".into())]);
        let wide = Stored {
            skills: wide,
            ..Stored::default()
        };
        let refused = write(&dir, &wide, &new, "x");
        assert_eq!(refused, Err(Reason::OverSizeCap));
        assert!(matches!(load(&dir), Loaded::Present(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
