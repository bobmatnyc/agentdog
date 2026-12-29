//! agentdog's own state directory: location, private permissions and atomic file writes.
//!
//! Why: the sampler and `inventory --state-dir` share one directory (#8), so every file
//! name the sampler owns is listed here and kept apart from `inventory-baseline.json`.
//! What: `resolve_dir` picks the directory; the helpers create it 0700 and write 0600.
//! Test: `write_atomic_replaces_content_with_private_mode`,
//! `sampler_files_do_not_collide_with_the_inventory_baseline`.
// See #8

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Environment override for the state directory (tests, smoke runs).
pub const STATE_DIR_ENV: &str = "AGENTDOG_STATE_DIR";

/// Files and directories the sampler owns inside the state directory.
pub const EVENTS_DIR: &str = "events";
pub const CURSORS_FILE: &str = "cursors.json";
pub const LOCK_FILE: &str = "lock";
pub const META_FILE: &str = "meta.json";
pub const ENROLLED_FILE: &str = "enrolled-repos.json";
pub const MCP_BASELINE_FILE: &str = "mcp-baseline.json";
/// #92: the time of the watchdog's last look; written by `watchdog::status`.
pub const WATCHDOG_STATUS_FILE: &str = "watchdog-status.json";

/// Resolves the state directory: explicit flag, then `AGENTDOG_STATE_DIR`, then the
/// platform default (`$XDG_STATE_HOME/agentdog` or `~/.local/state/agentdog` on Linux,
/// `~/Library/Application Support/agentdog` on macOS).
pub fn resolve_dir(flag: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = flag {
        return Some(p.to_path_buf());
    }
    if let Some(p) = std::env::var_os(STATE_DIR_ENV).filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    if cfg!(target_os = "macos") {
        return home.map(|h| h.join("Library/Application Support/agentdog"));
    }
    match std::env::var_os("XDG_STATE_HOME").filter(|p| !p.is_empty()) {
        Some(x) => Some(PathBuf::from(x).join("agentdog")),
        None => home.map(|h| h.join(".local/state/agentdog")),
    }
}

/// Creates `dir` (and parents) with mode 0700 when missing.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

/// Opens a file for appending, creating it with mode 0600.
pub fn open_private_append(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .mode(0o600)
        .open(path)
}

/// Fsyncs a directory so a create, rename or delete inside it is durable.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Replaces `path` atomically: write a temp file (0600), fsync, rename, fsync the directory.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace(path, bytes, true)?;
    sync_dir(path.parent().unwrap_or(Path::new(".")))
}

/// [`write_atomic`] without the syncs: a reader never sees a partial file, but a power
/// loss can bring back the old one or none. For a file replaced every few seconds.
// #92: `sync_all` is a full drive flush on macOS.
pub fn replace_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace(path, bytes, false)
}

fn replace(path: &Path, bytes: &[u8], sync: bool) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = dir.join(tmp_name);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        if sync {
            f.sync_all()?;
        }
    }
    fs::rename(&tmp, path)
}

#[cfg(test)]
pub mod testutil {
    //! Unique temporary directories for tests, removed on drop.

    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    static NEXT: AtomicU32 = AtomicU32::new(0);

    /// A temporary directory under the system temp dir, deleted on drop.
    pub struct TempDir(PathBuf);

    impl TempDir {
        pub fn new(tag: &str) -> TempDir {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir()
                .join(format!("agentdog-test-{tag}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("create temp dir");
            TempDir(p)
        }

        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::TempDir;
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn sampler_files_do_not_collide_with_the_inventory_baseline() {
        let names = [
            EVENTS_DIR,
            CURSORS_FILE,
            LOCK_FILE,
            META_FILE,
            ENROLLED_FILE,
            MCP_BASELINE_FILE,
            WATCHDOG_STATUS_FILE,
        ];
        let mut sorted = names.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len());
        assert!(!names.contains(&crate::inventory::BASELINE_FILE_NAME));
    }

    #[test]
    fn explicit_flag_wins_over_environment() {
        let p = Path::new("/nonexistent-agentdog/state");
        assert_eq!(resolve_dir(Some(p)), Some(p.to_path_buf()));
    }

    #[test]
    fn write_atomic_replaces_content_with_private_mode() {
        let t = TempDir::new("atomic");
        let dir = t.path().join("s");
        ensure_private_dir(&dir).unwrap();
        let f = dir.join("cursors.json");
        write_atomic(&f, b"one").unwrap();
        write_atomic(&f, b"two").unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"two");
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(!dir.join("cursors.json.tmp").exists());
    }
}
