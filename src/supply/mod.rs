//! Supply-chain observation from npm lock files (issue #10, phase C).
//!
//! Why: lock files say which package versions a repository installs and where each came
//! from; phase C compares them and matches them against advisories.
//! What: `lock` reads a lock file into bounded entries with the pull parser `pull`.
//! Nothing here reads Git, enrolls a repository or opens a network connection.
// See #10

pub mod lock;
// #10: the bounded JSON reader under `lock`.
mod pull;
