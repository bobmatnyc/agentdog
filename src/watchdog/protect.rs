//! Protection rules (plan section 3): deny by default.
//!
//! Why: the watchdog must never be able to stop a process it does not own, a system
//! process, an agent, a build or a watcher; only a process under a known agent session
//! or repository that no rule holds may ever be eligible for action. Apps, browsers and
//! everything else are alert only.
//! What: [`Table::verdict`] returns the first rule that holds the process, in this order:
//! `pid_1`, `other_user`, `agentdog` (itself and its ancestors), the system rules for the
//! snapshot's OS (macOS: `exe_unknown`, `system_path` for /System, /usr/libexec,
//! /usr/sbin, /sbin, /usr/bin and /bin, so a runaway `/usr/bin/git` is alert only,
//! `system_launchd`; Linux: `system_uid` below 1000, `kernel_thread`, `cgroup_unknown`,
//! `system_cgroup` outside `user@<uid>.service`), the named rules (`agent` for claude,
//! codex and tm, `tmux`, `trusty_service`, `database`), `agent_shell` (a shell whose
//! parent is an agent), `watcher_tree` and `build_tree` (the process or any ancestor),
//! and `owner_unknown`. A process no rule holds is eligible, with its owner.
//! Test: `protection_rules_table`, `watcher_trees_are_protected`,
//! `agent_child_shells_are_protected`, `owned_descendant_is_eligible`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::{Os, Proc, Snapshot};

/// Most ancestors walked.
const MAX_DEPTH: usize = 64;
/// Most ancestors kept in a trace.
const CHAIN_MAX: usize = 16;
const ARGV_MAX: usize = 512;

#[cfg(any(test, target_os = "macos"))]
const MACOS_SYSTEM: [&str; 6] = [
    "/System/",
    "/usr/libexec/",
    "/usr/sbin/",
    "/sbin/",
    "/usr/bin/",
    "/bin/",
];
#[cfg(any(test, target_os = "linux"))]
const LINUX_UID_MIN: u32 = 1000;
#[cfg(any(test, target_os = "macos"))]
const MACOS_UID_MIN: u32 = 501;

const AGENTS: [&str; 4] = ["claude", "codex", "tm", "trusty-mpm"];
const DATABASES: [&str; 7] = [
    "postgres",
    "postmaster",
    "mysqld",
    "mariadbd",
    "redis-server",
    "mongod",
    "sqlite3",
];
const SHELLS: [&str; 9] = [
    "sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "csh", "nu",
];
const WATCHERS: [&str; 9] = [
    "cargo-watch",
    "watchexec",
    "nodemon",
    "entr",
    "fswatch",
    "watchman",
    "chokidar",
    "reflex",
    "modd",
];
const BUILDS: [&str; 21] = [
    "cargo",
    "rustc",
    "rust-lld",
    "cc",
    "c++",
    "clang",
    "clang++",
    "gcc",
    "g++",
    "ld",
    "ld64",
    "ld.lld",
    "lld",
    "make",
    "gmake",
    "ninja",
    "xcodebuild",
    "swiftc",
    "npm",
    "pnpm",
    "yarn",
];
const INTERPRETERS: [&str; 5] = ["node", "bun", "deno", "python", "python3"];

/// The last path segment, without a login shell's leading `-`.
fn base(s: &str) -> &str {
    let b = s.rsplit('/').next().unwrap_or(s);
    b.strip_prefix('-').unwrap_or(b)
}

/// Every name a process answers to: comm, exe and argv[0] basenames, and argv[1] when
/// argv[0] is an interpreter (`node /x/claude`).
fn names(p: &Proc) -> Vec<&str> {
    let mut out = vec![base(&p.comm)];
    if let Some(e) = &p.exe {
        out.push(base(e));
    }
    if let Some(argv) = &p.argv
        && let Some(a0) = argv.first()
    {
        out.push(base(a0));
        if INTERPRETERS.contains(&base(a0))
            && let Some(a1) = argv.get(1)
        {
            out.push(base(a1));
        }
    }
    out.retain(|n| !n.is_empty());
    out
}

/// The name shown in traces: exe basename, else comm.
pub fn display_name(p: &Proc) -> String {
    p.exe
        .as_deref()
        .map(base)
        .filter(|b| !b.is_empty())
        .unwrap_or(p.comm.as_str())
        .to_string()
}

/// argv joined, redacted and cut to 512 bytes; `None` when unreadable.
pub fn argv_redacted(p: &Proc) -> Option<String> {
    let mut s = crate::redact::redact(&p.argv.as_ref()?.join(" ")).0;
    if s.len() > ARGV_MAX {
        let mut cut = ARGV_MAX;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    Some(s)
}

fn named_any(p: &Proc, set: &[&str]) -> bool {
    names(p).iter().any(|n| set.contains(n))
}

fn is_agent(p: &Proc) -> bool {
    named_any(p, &AGENTS)
}

fn is_watcher(p: &Proc) -> bool {
    if named_any(p, &WATCHERS) {
        return true;
    }
    // `cargo watch`, `npm run watch`, `tsc --watch`, `jest --watchAll`.
    p.argv.as_ref().is_some_and(|a| {
        a.iter()
            .skip(1)
            .any(|w| w == "watch" || w.starts_with("--watch"))
    })
}

fn is_build(p: &Proc) -> bool {
    if named_any(p, &BUILDS) {
        return true;
    }
    // `go build`, `go test`, `go run`, `go install`.
    named_any(p, &["go"])
        && p.argv.as_ref().is_some_and(|a| {
            a.get(1)
                .is_some_and(|w| ["build", "test", "run", "install"].contains(&w.as_str()))
        })
}

/// Who a process belongs to, and the rule that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The first rule that holds the process; `None` means eligible.
    pub reason: Option<&'static str>,
    /// Nearest agent ancestor: (name, pid).
    pub session: Option<(String, i32)>,
    /// Repository root holding the process's working directory.
    pub repo: Option<String>,
    /// Ancestors up to the session or the root: (pid, name).
    pub chain: Vec<(i32, String)>,
}

impl Verdict {
    pub fn chain_json(&self) -> Value {
        let items: Vec<Value> = self
            .chain
            .iter()
            .map(|(pid, n)| json!({"pid": pid, "name": crate::redact::redact(n).0}))
            .collect();
        Value::Array(items)
    }

    pub fn session_json(&self) -> Value {
        match &self.session {
            Some((n, pid)) => json!({"agent": n, "pid": pid}),
            None => Value::Null,
        }
    }
}

/// The process table indexed by pid.
pub struct Table<'a> {
    snap: &'a Snapshot,
    by_pid: HashMap<i32, &'a Proc>,
    /// agentdog and every ancestor of it.
    own_line: HashSet<i32>,
}

impl<'a> Table<'a> {
    pub fn new(snap: &'a Snapshot) -> Table<'a> {
        let by_pid: HashMap<i32, &Proc> = snap.procs.iter().map(|p| (p.pid, p)).collect();
        let mut t = Table {
            snap,
            by_pid,
            own_line: HashSet::new(),
        };
        let mut own: HashSet<i32> = t.ancestors(snap.own_pid).iter().map(|p| p.pid).collect();
        own.insert(snap.own_pid);
        t.own_line = own;
        t
    }

    /// Ancestors of `pid`, nearest first, without `pid` itself; stops at a cycle, at an
    /// unknown parent or after `MAX_DEPTH`.
    fn ancestors(&self, pid: i32) -> Vec<&'a Proc> {
        let mut out = Vec::new();
        let mut seen = HashSet::from([pid]);
        let mut at = self.by_pid.get(&pid).map(|p| p.ppid);
        while let Some(ppid) = at {
            if out.len() >= MAX_DEPTH || !seen.insert(ppid) {
                break;
            }
            let Some(parent) = self.by_pid.get(&ppid) else {
                break;
            };
            out.push(*parent);
            at = Some(parent.ppid);
        }
        out
    }

    /// The OS system rules.
    fn system(&self, p: &Proc) -> Option<&'static str> {
        match self.snap.os {
            #[cfg(any(test, target_os = "macos"))]
            Os::Macos => {
                let Some(exe) = &p.exe else {
                    return Some("exe_unknown");
                };
                if MACOS_SYSTEM.iter().any(|pre| exe.starts_with(pre)) {
                    return Some("system_path");
                }
                (p.ppid == 1 && p.uid < MACOS_UID_MIN).then_some("system_launchd")
            }
            #[cfg(any(test, target_os = "linux"))]
            Os::Linux => {
                if p.uid < LINUX_UID_MIN {
                    return Some("system_uid");
                }
                if p.pid == 2 || p.ppid == 2 || p.argv.as_ref().is_some_and(Vec::is_empty) {
                    return Some("kernel_thread");
                }
                match &p.cgroup {
                    None => Some("cgroup_unknown"),
                    Some(cg) if !cg.contains("/user@") => Some("system_cgroup"),
                    Some(_) => None,
                }
            }
        }
    }

    /// The verdict for `p`; see the module doc for the rule order.
    pub fn verdict(&self, p: &Proc, repos: &[PathBuf]) -> Verdict {
        let up = self.ancestors(p.pid);
        let session = up
            .iter()
            .find(|a| is_agent(a))
            .map(|a| (display_name(a), a.pid));
        let repo = p.cwd.as_deref().and_then(|c| {
            repos
                .iter()
                .find(|r| Path::new(c).starts_with(r))
                .map(|r| r.to_string_lossy().into_owned())
        });
        let mut chain = Vec::new();
        for a in &up {
            if chain.len() >= CHAIN_MAX {
                break;
            }
            chain.push((a.pid, display_name(a)));
            if is_agent(a) {
                break;
            }
        }
        let parent_is_agent = up.first().is_some_and(|a| is_agent(a));
        let reason = if p.pid <= 1 {
            Some("pid_1")
        } else if p.uid != self.snap.own_uid {
            Some("other_user")
        } else if self.own_line.contains(&p.pid) {
            Some("agentdog")
        } else if let Some(r) = self.system(p) {
            Some(r)
        } else if is_agent(p) {
            Some("agent")
        } else if named_any(p, &["tmux"]) {
            Some("tmux")
        } else if names(p).iter().any(|n| n.starts_with("trusty-")) {
            Some("trusty_service")
        } else if named_any(p, &DATABASES) {
            Some("database")
        } else if parent_is_agent && named_any(p, &SHELLS) {
            Some("agent_shell")
        } else if is_watcher(p) || up.iter().any(|a| is_watcher(a)) {
            Some("watcher_tree")
        } else if is_build(p) || up.iter().any(|a| is_build(a)) {
            Some("build_tree")
        } else if session.is_none() && repo.is_none() {
            Some("owner_unknown")
        } else {
            None
        };
        Verdict {
            reason,
            session,
            repo,
            chain,
        }
    }
}
