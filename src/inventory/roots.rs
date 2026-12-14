//! The default inventory root table and its expansion against the environment.
//!
//! Why: every location the inventory reads by default lives in one table, so a reviewer
//! can see the whole read surface in one place.
//! What: `DEFAULT_ROOTS` lists per-user skill directories, global npm `node_modules`
//! directories, bin directories that may hold an agent CLI launcher, and extra allowed
//! roots that a link may resolve into. `defaults` expands the table with an injected
//! environment lookup and returns a gap for a required variable that is unset.
//! Test: `defaults_expand_home_and_report_unset_home`.
// See #12

use std::ffi::OsString;
use std::path::PathBuf;

use super::fsx::Reason;

/// What a root is scanned for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Each child directory is a skill holding `SKILL.md`.
    Skills,
    /// A global `node_modules`; each child (or `@scope/child`) is a package.
    Npm,
    /// A bin directory; only entries named in `catalog::LAUNCHERS` are candidates.
    Bin,
    /// Not scanned; a link may resolve into it.
    Allow,
}

impl Kind {
    /// The schema string for this kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Skills => "skills",
            Kind::Npm => "npm",
            Kind::Bin => "bin",
            Kind::Allow => "allow",
        }
    }
}

/// Where a default root's path starts.
#[derive(Clone, Copy)]
enum Base {
    /// `$HOME`; an unset or relative `HOME` is a gap.
    Home,
    /// An optional variable; unset means the root does not apply.
    OptionalEnv(&'static str),
    /// An absolute path.
    Abs,
}

/// One row of the default root table.
struct Spec {
    kind: Kind,
    class: &'static str,
    base: Base,
    rel: &'static str,
}

const fn spec(kind: Kind, class: &'static str, base: Base, rel: &'static str) -> Spec {
    Spec {
        kind,
        class,
        base,
        rel,
    }
}

/// Every location read by default. Missing directories are recorded as absent, not gaps.
const DEFAULT_ROOTS: &[Spec] = &[
    // Per-user skill directories.
    spec(
        Kind::Skills,
        "claude_code_user_skills",
        Base::Home,
        ".claude/skills",
    ),
    spec(
        Kind::Skills,
        "agents_user_skills",
        Base::Home,
        ".agents/skills",
    ),
    spec(
        Kind::Skills,
        "codex_user_skills",
        Base::Home,
        ".codex/skills",
    ),
    spec(
        Kind::Skills,
        "gemini_cli_user_skills",
        Base::Home,
        ".gemini/skills",
    ),
    spec(
        Kind::Skills,
        "opencode_user_skills",
        Base::Home,
        ".config/opencode/skills",
    ),
    spec(
        Kind::Skills,
        "openclaw_user_skills",
        Base::Home,
        ".openclaw/skills",
    ),
    // Global npm package directories: an explicit prefix, a per-user prefix, the
    // usual /usr/local and Homebrew prefixes, and a distribution-packaged node.
    spec(
        Kind::Npm,
        "npm_config_prefix",
        Base::OptionalEnv("NPM_CONFIG_PREFIX"),
        "lib/node_modules",
    ),
    spec(
        Kind::Npm,
        "npm_user_prefix",
        Base::Home,
        ".npm-global/lib/node_modules",
    ),
    spec(
        Kind::Npm,
        "npm_usr_local",
        Base::Abs,
        "/usr/local/lib/node_modules",
    ),
    spec(
        Kind::Npm,
        "npm_homebrew",
        Base::Abs,
        "/opt/homebrew/lib/node_modules",
    ),
    spec(Kind::Npm, "npm_system", Base::Abs, "/usr/lib/node_modules"),
    // Bin directories that may hold an agent CLI launcher.
    spec(
        Kind::Bin,
        "npm_config_prefix_bin",
        Base::OptionalEnv("NPM_CONFIG_PREFIX"),
        "bin",
    ),
    spec(Kind::Bin, "user_local_bin", Base::Home, ".local/bin"),
    spec(Kind::Bin, "npm_user_bin", Base::Home, ".npm-global/bin"),
    spec(Kind::Bin, "usr_local_bin", Base::Abs, "/usr/local/bin"),
    spec(Kind::Bin, "homebrew_bin", Base::Abs, "/opt/homebrew/bin"),
    spec(Kind::Bin, "usr_bin", Base::Abs, "/usr/bin"),
    // Link targets: a skill linked to a checkout in the home directory, a launcher
    // linked into its package or Homebrew Cellar.
    spec(Kind::Allow, "home", Base::Home, ""),
    spec(Kind::Allow, "usr_local", Base::Abs, "/usr/local"),
    spec(Kind::Allow, "homebrew", Base::Abs, "/opt/homebrew"),
];

/// A root to scan or allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub kind: Kind,
    pub class: &'static str,
    pub path: PathBuf,
}

/// A default row that could not be expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unexpanded {
    pub class: &'static str,
    pub variable: &'static str,
    /// `Some(UnsetEnv)` for a required variable; `None` for an optional one.
    pub gap: Option<Reason>,
}

/// Expands the default table with `env`, which looks up a variable.
pub fn defaults(env: &dyn Fn(&str) -> Option<OsString>) -> (Vec<Root>, Vec<Unexpanded>) {
    let mut roots = Vec::new();
    let mut skipped = Vec::new();
    for s in DEFAULT_ROOTS {
        let (variable, required) = match s.base {
            Base::Abs => {
                roots.push(Root {
                    kind: s.kind,
                    class: s.class,
                    path: PathBuf::from(s.rel),
                });
                continue;
            }
            Base::Home => ("HOME", true),
            Base::OptionalEnv(v) => (v, false),
        };
        match env(variable).map(PathBuf::from).filter(|p| p.is_absolute()) {
            Some(base) => {
                let path = if s.rel.is_empty() {
                    base
                } else {
                    base.join(s.rel)
                };
                roots.push(Root {
                    kind: s.kind,
                    class: s.class,
                    path,
                });
            }
            None => skipped.push(Unexpanded {
                class: s.class,
                variable,
                gap: required.then_some(Reason::UnsetEnv),
            }),
        }
    }
    (roots, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_expand_home_and_report_unset_home() {
        let home = |v: &str| (v == "HOME").then(|| OsString::from("/home/example"));
        let (roots, skipped) = defaults(&home);
        assert!(roots.contains(&Root {
            kind: Kind::Skills,
            class: "claude_code_user_skills",
            path: PathBuf::from("/home/example/.claude/skills"),
        }));
        assert!(
            skipped
                .iter()
                .all(|u| u.variable == "NPM_CONFIG_PREFIX" && u.gap.is_none())
        );

        let relative = |v: &str| (v == "HOME").then(|| OsString::from("relative"));
        let (roots, skipped) = defaults(&relative);
        assert!(roots.iter().all(|r| !r.path.starts_with("relative")));
        let unset: Vec<_> = skipped
            .iter()
            .filter(|u| u.gap == Some(Reason::UnsetEnv))
            .collect();
        assert_eq!(
            unset.len(),
            DEFAULT_ROOTS
                .iter()
                .filter(|s| matches!(s.base, Base::Home))
                .count()
        );
    }
}
