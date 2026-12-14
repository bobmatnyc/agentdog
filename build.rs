//! Records the git commit at build time so `agentdog version` can report it.
//!
//! A build without git, or outside a git checkout (a source tarball), still succeeds and
//! simply omits the commit.
// See #1

use std::path::Path;
use std::process::Command;

fn main() {
    let commit = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()));

    if let Some(commit) = commit {
        println!("cargo:rustc-env=AGENTDOG_GIT_COMMIT={commit}");
    }

    // Rerun when HEAD moves; name only paths that exist, because cargo treats a missing
    // rerun-if-changed path as always stale.
    let head = Path::new(".git/HEAD");
    if head.is_file() {
        println!("cargo:rerun-if-changed=.git/HEAD");
        if let Ok(text) = std::fs::read_to_string(head) {
            if let Some(reference) = text.trim().strip_prefix("ref: ") {
                let ref_path = Path::new(".git").join(reference);
                if ref_path.is_file() {
                    println!("cargo:rerun-if-changed={}", ref_path.display());
                }
            }
        }
    }
    println!("cargo:rerun-if-changed=build.rs");
}
