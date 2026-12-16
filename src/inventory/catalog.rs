//! Data tables for the inventory: known agent CLIs and exact-version advisories.
//!
//! Why: issue #12 keeps advisory data out of the matching logic, so adding an advisory is
//! a table edit with no code change.
//! What: `AGENT_PACKAGES` names npm packages that ship an agent CLI, `LAUNCHERS` names the
//! executables a bin directory scan looks for, and `ADVISORIES` lists exact package
//! versions that a published advisory marks malicious. Each harness entry carries an
//! `adapter` marker: whether agentdog reads that harness's logs (#18). `ADAPTER_PRIORITY`
//! is the order adapters are planned in.
//! Test: `advisory_match_is_exact`, `tables_are_well_formed`, `adapter_priority_is_pinned`.
// See #12

/// An npm package that ships an agent CLI: package name and harness label.
pub struct AgentPackage {
    pub package: &'static str,
    pub harness: &'static str,
    // #18: a discovered harness with no log adapter is a coverage gap, not silence.
    /// Whether agentdog has a log adapter for this harness. None has one yet.
    pub adapter: bool,
}

/// Global npm packages that install an agent CLI.
pub const AGENT_PACKAGES: &[AgentPackage] = &[
    AgentPackage {
        package: "@anthropic-ai/claude-code",
        harness: "claude_code",
        adapter: false,
    },
    AgentPackage {
        package: "@openai/codex",
        harness: "codex",
        adapter: false,
    },
    AgentPackage {
        package: "@google/gemini-cli",
        harness: "gemini_cli",
        adapter: false,
    },
    AgentPackage {
        package: "@github/copilot",
        harness: "copilot_cli",
        adapter: false,
    },
    AgentPackage {
        package: "@qwen-code/qwen-code",
        harness: "qwen_code",
        adapter: false,
    },
    AgentPackage {
        package: "@sourcegraph/amp",
        harness: "amp",
        adapter: false,
    },
    AgentPackage {
        package: "opencode-ai",
        harness: "opencode",
        adapter: false,
    },
    AgentPackage {
        package: "cline",
        harness: "cline",
        adapter: false,
    },
    AgentPackage {
        package: "openclaw",
        harness: "openclaw",
        adapter: false,
    },
];

/// An executable name a bin-directory scan reports, with its harness label.
pub struct Launcher {
    pub name: &'static str,
    pub harness: &'static str,
    /// #18: whether agentdog has a log adapter for this harness. None has one yet.
    pub adapter: bool,
}

/// Agent CLI executables looked for in bin directories. Stat and hash only, never run.
pub const LAUNCHERS: &[Launcher] = &[
    Launcher {
        name: "claude",
        harness: "claude_code",
        adapter: false,
    },
    Launcher {
        name: "codex",
        harness: "codex",
        adapter: false,
    },
    Launcher {
        name: "gemini",
        harness: "gemini_cli",
        adapter: false,
    },
    Launcher {
        name: "copilot",
        harness: "copilot_cli",
        adapter: false,
    },
    Launcher {
        name: "qwen",
        harness: "qwen_code",
        adapter: false,
    },
    Launcher {
        name: "amp",
        harness: "amp",
        adapter: false,
    },
    Launcher {
        name: "opencode",
        harness: "opencode",
        adapter: false,
    },
    Launcher {
        name: "cline",
        harness: "cline",
        adapter: false,
    },
    Launcher {
        name: "openclaw",
        harness: "openclaw",
        adapter: false,
    },
    // Amazon Q Developer CLI.
    Launcher {
        name: "q",
        harness: "amazon_q",
        adapter: false,
    },
    Launcher {
        name: "cursor-agent",
        harness: "cursor",
        adapter: false,
    },
    Launcher {
        name: "aider",
        harness: "aider",
        adapter: false,
    },
    Launcher {
        name: "goose",
        harness: "goose",
        adapter: false,
    },
];

// #18: the adapter build order from docs/research/agentic-attacks.md, gap 2.
/// Harness labels in the order their log adapters are planned: Cursor, Copilot, Gemini CLI.
pub const ADAPTER_PRIORITY: &[&str] = &["cursor", "copilot_cli", "gemini_cli"];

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

/// #18: whether the package entry for `package` has a log adapter; false when unknown.
pub fn package_has_adapter(package: &str) -> bool {
    AGENT_PACKAGES
        .iter()
        .any(|p| p.package == package && p.adapter)
}

/// #18: whether the launcher entry for `name` has a log adapter; false when unknown.
pub fn launcher_has_adapter(name: &str) -> bool {
    LAUNCHERS.iter().any(|l| l.name == name && l.adapter)
}

/// #18: the display name of a harness label, for gap text; the label itself when unknown.
pub fn harness_name(harness: &'static str) -> &'static str {
    match harness {
        "claude_code" => "Claude Code",
        "codex" => "Codex",
        "gemini_cli" => "Gemini CLI",
        "copilot_cli" => "Copilot",
        "qwen_code" => "Qwen Code",
        "amp" => "Amp",
        "opencode" => "OpenCode",
        "cline" => "Cline",
        "openclaw" => "OpenClaw",
        "amazon_q" => "Amazon Q",
        "cursor" => "Cursor",
        "aider" => "Aider",
        "goose" => "Goose",
        other => other,
    }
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
        // #18: every harness has a display name, and none has an adapter yet.
        let harnesses = AGENT_PACKAGES
            .iter()
            .map(|p| (p.harness, p.adapter))
            .chain(LAUNCHERS.iter().map(|l| (l.harness, l.adapter)));
        for (h, adapter) in harnesses {
            assert_ne!(harness_name(h), h, "{h} has no display name");
            assert!(!adapter, "{h}");
        }
    }

    /// #18: the adapter order is Cursor, Copilot, Gemini CLI, and each is a known harness.
    #[test]
    fn adapter_priority_is_pinned() {
        let names: Vec<&str> = ADAPTER_PRIORITY.iter().copied().map(harness_name).collect();
        assert_eq!(names, ["Cursor", "Copilot", "Gemini CLI"]);
        for h in ADAPTER_PRIORITY {
            let known = AGENT_PACKAGES.iter().any(|p| p.harness == *h)
                || LAUNCHERS.iter().any(|l| l.harness == *h);
            assert!(known, "{h}");
        }
    }
}
