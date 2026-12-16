//! Discovered agent harnesses that agentdog has no log adapter for, as named coverage gaps.
//!
//! Why: issue #18, gap 2 of `docs/research/agentic-attacks.md`. agentdog cannot read the
//! logs of an installed harness it has no adapter for, so a report with no findings must
//! not read as clean while one is installed.
//! What: `gaps` groups the scanner's launcher and npm package items by harness label,
//! keeps those whose catalog entry has no adapter, and records every entry path that
//! found each one. `json` and `priority_names` render them beside
//! `catalog::ADAPTER_PRIORITY`.
//! Test: `discovered_harness_without_adapter_degrades_coverage`,
//! `no_harness_gives_no_adapter_gap`, `text_report_names_adapter_gap_without_findings`
//! in `tests/inventory.rs`.
// See #18

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Value, json};

use super::catalog;
use super::scan::{ItemKind, Scanner};

/// One harness found on disk with no log adapter, and the entry paths that found it.
pub struct AdapterGap {
    pub harness: &'static str,
    pub found: Vec<PathBuf>,
}

impl AdapterGap {
    /// The gap in plain words, e.g. `Cursor: installed, no adapter`.
    pub fn text(&self) -> String {
        format!(
            "{}: installed, no adapter",
            catalog::harness_name(self.harness)
        )
    }
}

/// One gap per discovered harness whose catalog entry has no adapter, by harness label.
/// The found path is the first directory entry that reached the item, as in
/// `Report::agent_entries`.
pub fn gaps(scanner: &Scanner) -> Vec<AdapterGap> {
    let mut by_harness: BTreeMap<&'static str, Vec<PathBuf>> = BTreeMap::new();
    for item in scanner.items.values() {
        let Some(harness) = item.harness else {
            continue;
        };
        let adapter = match item.kind {
            ItemKind::NpmPackage => catalog::package_has_adapter(&item.name),
            ItemKind::CliLauncher => catalog::launcher_has_adapter(&item.name),
            ItemKind::Skill => continue,
        };
        if adapter {
            continue;
        }
        let entry = item.aliases.first().map_or(&item.path, |a| &a.path);
        by_harness.entry(harness).or_default().push(entry.clone());
    }
    by_harness
        .into_iter()
        .map(|(harness, found)| AdapterGap { harness, found })
        .collect()
}

/// The JSON array of adapter gaps: harness label, display name, reason, text, paths.
pub fn json(gaps: &[AdapterGap]) -> Value {
    let rows: Vec<Value> = gaps
        .iter()
        .map(|g| {
            let found: Vec<String> = g
                .found
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            json!({
                "harness": g.harness,
                "name": catalog::harness_name(g.harness),
                "reason": "no_adapter",
                "text": g.text(),
                "found": found,
            })
        })
        .collect();
    Value::Array(rows)
}

/// Display names of `catalog::ADAPTER_PRIORITY`, in order.
pub fn priority_names() -> Vec<&'static str> {
    catalog::ADAPTER_PRIORITY
        .iter()
        .copied()
        .map(catalog::harness_name)
        .collect()
}
