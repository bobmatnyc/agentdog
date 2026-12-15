//! Resolves a real `curl` for tests, shared by `explain.rs` and `models.rs`.
//!
//! Product discovery checks only the system paths; a test host (for example EVO) may have
//! curl only on `PATH`, so tests resolve their own and name it through `curl_path`.
// #3, #44

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// True when `p` is a regular file (after symlinks) with an execute bit set.
fn is_executable(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

// #3: a Linux host may have curl only on PATH (e.g. ~/.local/bin), not in /usr/bin or /bin.
/// The real curl the shim execs: `AGENTDOG_TEST_CURL` if executable, then the first
/// executable `curl` on this process's PATH other than `shim`, then /usr/bin/curl, /bin/curl.
pub fn real_curl(shim: &Path) -> String {
    if let Some(v) = std::env::var_os("AGENTDOG_TEST_CURL") {
        let p = PathBuf::from(v);
        if is_executable(&p) {
            return p.to_string_lossy().into_owned();
        }
    }
    let shim_canon = std::fs::canonicalize(shim).unwrap_or_else(|_| shim.to_path_buf());
    let on_path = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .filter(|d| !d.as_os_str().is_empty())
            .map(|d| d.join("curl"))
            .find(|c| {
                is_executable(c) && std::fs::canonicalize(c).is_ok_and(|canon| canon != shim_canon)
            })
    });
    if let Some(c) = on_path {
        return c.to_string_lossy().into_owned();
    }
    ["/usr/bin/curl", "/bin/curl"]
        .into_iter()
        .find(|p| is_executable(Path::new(p)))
        .map(str::to_string)
        .unwrap_or_else(|| {
            panic!(
                "no real curl found: AGENTDOG_TEST_CURL is unset or not executable, \
                 no executable `curl` on PATH, and neither /usr/bin/curl nor /bin/curl exists"
            )
        })
}
