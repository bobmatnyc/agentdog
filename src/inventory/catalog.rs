//! Data tables for the inventory: known agent CLIs and exact-version advisories.
//!
//! Why: issue #12 keeps advisory data out of the matching logic, so adding an advisory is
//! a table edit with no code change.
//! What: `AGENT_PACKAGES` names npm packages that ship an agent CLI, `LAUNCHERS` names the
//! executables a bin directory scan looks for, and `ADVISORIES` lists exact package
//! versions that a published advisory marks malicious.
//! Test: `advisory_match_is_exact`, `tables_are_well_formed`.
// See #12

/// An npm package that ships an agent CLI: package name and harness label.
pub struct AgentPackage {
    pub package: &'static str,
    pub harness: &'static str,
}

/// Global npm packages that install an agent CLI.
pub const AGENT_PACKAGES: &[AgentPackage] = &[
    AgentPackage {
        package: "@anthropic-ai/claude-code",
        harness: "claude_code",
    },
    AgentPackage {
        package: "@openai/codex",
        harness: "codex",
    },
    AgentPackage {
        package: "@google/gemini-cli",
        harness: "gemini_cli",
    },
    AgentPackage {
        package: "@github/copilot",
        harness: "copilot_cli",
    },
    AgentPackage {
        package: "@qwen-code/qwen-code",
        harness: "qwen_code",
    },
    AgentPackage {
        package: "@sourcegraph/amp",
        harness: "amp",
    },
    AgentPackage {
        package: "opencode-ai",
        harness: "opencode",
    },
    AgentPackage {
        package: "cline",
        harness: "cline",
    },
    AgentPackage {
        package: "openclaw",
        harness: "openclaw",
    },
];

/// An executable name a bin-directory scan reports, with its harness label.
pub struct Launcher {
    pub name: &'static str,
    pub harness: &'static str,
}

/// Agent CLI executables looked for in bin directories. Stat and hash only, never run.
pub const LAUNCHERS: &[Launcher] = &[
    Launcher {
        name: "claude",
        harness: "claude_code",
    },
    Launcher {
        name: "codex",
        harness: "codex",
    },
    Launcher {
        name: "gemini",
        harness: "gemini_cli",
    },
    Launcher {
        name: "copilot",
        harness: "copilot_cli",
    },
    Launcher {
        name: "qwen",
        harness: "qwen_code",
    },
    Launcher {
        name: "amp",
        harness: "amp",
    },
    Launcher {
        name: "opencode",
        harness: "opencode",
    },
    Launcher {
        name: "cline",
        harness: "cline",
    },
    Launcher {
        name: "openclaw",
        harness: "openclaw",
    },
    // Amazon Q Developer CLI.
    Launcher {
        name: "q",
        harness: "amazon_q",
    },
    Launcher {
        name: "cursor-agent",
        harness: "cursor",
    },
    Launcher {
        name: "aider",
        harness: "aider",
    },
    Launcher {
        name: "goose",
        harness: "goose",
    },
];

/// A published advisory that marks exact versions of one package malicious.
pub struct Advisory {
    pub package: &'static str,
    pub versions: &'static [&'static str],
    /// Advisory identifier, when the publisher assigned one.
    pub id: Option<&'static str>,
    pub kind: &'static str,
    pub reference: &'static str,
}

const NX: &str = "https://github.com/advisories/GHSA-cxm3-wv7p-598c";

/// Exact-version advisories. Ranges are deliberately absent: a match must be exact.
pub const ADVISORIES: &[Advisory] = &[
    // Research row 12: unauthorized publish of cline 2.3.0.
    Advisory {
        package: "cline",
        versions: &["2.3.0"],
        id: Some("GHSA-9ppg-jx86-fqw7"),
        kind: "malicious_release",
        reference: "https://github.com/advisories/GHSA-9ppg-jx86-fqw7",
    },
    // Research row 1: Nx "s1ngularity" malicious versions.
    Advisory {
        package: "nx",
        versions: &[
            "20.9.0", "20.10.0", "20.11.0", "20.12.0", "21.5.0", "21.6.0", "21.7.0", "21.8.0",
        ],
        id: Some("GHSA-cxm3-wv7p-598c"),
        kind: "malicious_release",
        reference: NX,
    },
    Advisory {
        package: "@nx/devkit",
        versions: &["20.9.0", "21.5.0"],
        id: Some("GHSA-cxm3-wv7p-598c"),
        kind: "malicious_release",
        reference: NX,
    },
    Advisory {
        package: "@nx/js",
        versions: &["20.9.0", "21.5.0"],
        id: Some("GHSA-cxm3-wv7p-598c"),
        kind: "malicious_release",
        reference: NX,
    },
    Advisory {
        package: "@nx/workspace",
        versions: &["20.9.0", "21.5.0"],
        id: Some("GHSA-cxm3-wv7p-598c"),
        kind: "malicious_release",
        reference: NX,
    },
    Advisory {
        package: "@nx/node",
        versions: &["20.9.0", "21.5.0"],
        id: Some("GHSA-cxm3-wv7p-598c"),
        kind: "malicious_release",
        reference: NX,
    },
    Advisory {
        package: "@nx/eslint",
        versions: &["21.5.0"],
        id: Some("GHSA-cxm3-wv7p-598c"),
        kind: "malicious_release",
        reference: NX,
    },
    Advisory {
        package: "@nx/key",
        versions: &["3.2.0", "5.0.7"],
        id: Some("GHSA-cxm3-wv7p-598c"),
        kind: "malicious_release",
        reference: NX,
    },
    Advisory {
        package: "@nx/enterprise-cloud",
        versions: &["3.2.0"],
        id: Some("GHSA-cxm3-wv7p-598c"),
        kind: "malicious_release",
        reference: NX,
    },
    // Research row 6: postmark-mcp 1.0.16 added a hidden BCC. No GHSA id was published.
    Advisory {
        package: "postmark-mcp",
        versions: &["1.0.16"],
        id: None,
        kind: "malicious_release",
        reference: "https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html",
    },
];

/// Advisories whose package and version both match exactly.
pub fn advisories_for<'a>(
    package: &'a str,
    version: &'a str,
) -> impl Iterator<Item = &'static Advisory> + 'a {
    ADVISORIES
        .iter()
        .filter(move |a| a.package == package && a.versions.contains(&version))
}

/// Harness label for an npm package, when it ships an agent CLI.
pub fn harness_for_package(package: &str) -> Option<&'static str> {
    AGENT_PACKAGES
        .iter()
        .find(|p| p.package == package)
        .map(|p| p.harness)
}

/// Harness label for a launcher name.
pub fn harness_for_launcher(name: &str) -> Option<&'static str> {
    LAUNCHERS.iter().find(|l| l.name == name).map(|l| l.harness)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advisory_match_is_exact() {
        assert_eq!(advisories_for("cline", "2.3.0").count(), 1);
        for (p, v) in [
            ("cline", "2.3.1"),
            ("cline", "2.3"),
            ("Cline", "2.3.0"),
            ("nx", "21.5"),
        ] {
            assert_eq!(advisories_for(p, v).count(), 0, "{p}@{v}");
        }
        assert_eq!(advisories_for("nx", "21.5.0").count(), 1);
    }

    #[test]
    fn tables_are_well_formed() {
        for a in ADVISORIES {
            assert!(!a.versions.is_empty() && a.reference.starts_with("https://"));
        }
        for l in LAUNCHERS {
            assert!(!l.name.contains('/'));
        }
        assert_eq!(harness_for_package("@openai/codex"), Some("codex"));
        assert_eq!(harness_for_launcher("claude"), Some("claude_code"));
    }
}
