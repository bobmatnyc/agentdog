//! The skill baseline: canonical skill path to content hash, kept in a caller-supplied
//! state directory.
//!
//! Why: issue #12 raises a provenance finding for a skill that is new or changed since a
//! recorded baseline. The first scan has nothing to compare against, so it records the
//! baseline and says so instead of flagging every skill.
//! What: `load` reads `inventory-baseline.json` (bounded, no link following); a missing
//! file is `FirstRun`. `write` stores a new baseline through a temp file and `rename`,
//! mode 0600. The baseline is never rewritten after the first run; delete the file to
//! accept the current state.
//! Test: `baseline_round_trips_and_rejects_garbage`.
// See #12

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use serde_json::{Value, json};

use super::fsx::{self, Reason};

/// File name inside the state directory.
pub const FILE_NAME: &str = "inventory-baseline.json";
/// Largest baseline file read.
const MAX_BASELINE_BYTES: u64 = 4 * 1024 * 1024;

/// Skill path to `sha256:<hex>` hash.
pub type Skills = BTreeMap<String, String>;

/// The outcome of loading the baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loaded {
    /// No baseline file existed.
    FirstRun,
    /// The baseline parsed.
    Present(Skills),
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
fn parse(text: &str) -> Option<Skills> {
    let v: Value = serde_json::from_str(text).ok()?;
    if v.get("schema_version")?.as_u64()? != 1 {
        return None;
    }
    v.get("skills")?
        .as_object()?
        .iter()
        .map(|(k, h)| Some((k.clone(), h.as_str()?.to_string())))
        .collect()
}

/// Writes `skills` as the baseline in `state_dir`, replacing any existing file.
pub fn write(state_dir: &Path, skills: &Skills, created_at: &str) -> Result<(), Reason> {
    let body = json!({"schema_version": 1, "created_at": created_at, "skills": skills});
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
    written.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        Reason::from_io(&e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_round_trips_and_rejects_garbage() {
        let dir = std::env::temp_dir().join(format!("agentdog-baseline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("state");
        assert_eq!(load(&state), Loaded::FirstRun);
        let mut skills = Skills::new();
        skills.insert("/x/skill".into(), "sha256:00".into());
        write(&state, &skills, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(load(&state), Loaded::Present(skills));
        std::fs::write(state.join(FILE_NAME), "{").unwrap();
        assert_eq!(load(&state), Loaded::Unreadable(Reason::InvalidManifest));
        std::fs::remove_file(state.join(FILE_NAME)).unwrap();
        std::os::unix::fs::symlink("/dev/null", state.join(FILE_NAME)).unwrap();
        assert_eq!(load(&state), Loaded::Unreadable(Reason::NotRegularFile));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
