//! The plugin list a `claude -p` init event reports, made safe for a receipt.
//!
//! Why: a plugin refusal that gives only a count cannot inform an allow-list decision,
//! but the values come from the child's stream and may hold home paths, credentials,
//! control characters or a line's worth of bytes. See #15.
//! What: each entry's `name`, `source` and `path` strings with path-like values
//! withheld or reduced, credentials redacted, controls flattened and length capped;
//! at most [`LIST_MAX`] entries, with the full count kept.
//! Test: `list_keeps_names_and_sources_in_order`, `list_withholds_home_paths`,
//! `list_tolerates_malformed_entries`, `list_bounds_count_and_length`.
// See #15

use serde_json::{Value, json};

use super::scrub;
use crate::inventory::printable;

/// Most plugin entries a receipt lists; `count` still gives the full number.
pub const LIST_MAX: usize = 32;

/// Longest value, in chars, a receipt keeps for one plugin field.
pub const VALUE_MAX: usize = 128;

/// Stand-in for a path-like value that sits outside the Claude plugins folder.
pub const WITHHELD: &str = "[path withheld]";

/// The Claude Code plugins folder; a path under it is shown relative to it.
const PLUGINS_ROOT: &str = ".claude/plugins/";

/// One init-event plugin entry; a field that is absent or not a string is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plugin {
    pub name: Option<String>,
    pub source: Option<String>,
    pub path: Option<String>,
}

/// The init event's plugin list as a receipt shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plugins {
    /// Entries in the init event, including any past [`LIST_MAX`].
    pub count: usize,
    /// The first [`LIST_MAX`] entries, in init-event order.
    pub listed: Vec<Plugin>,
}

/// #15: a stream value with any path in it withheld
///
/// Why: plugin paths and some sources are absolute paths under the user's home.
/// What: a value holding `/`, `\` or starting with `~` becomes `claude-plugins:<rest>`
/// when it lies under `.claude/plugins/` with no `..` segment, else [`WITHHELD`]. Any
/// other value is returned unchanged.
/// Test: `list_withholds_home_paths`.
pub fn withhold_path(raw: &str) -> String {
    if !(raw.contains('/') || raw.contains('\\') || raw.starts_with('~')) {
        return raw.to_string();
    }
    let unix = raw.replace('\\', "/");
    let Some(at) = unix.find(PLUGINS_ROOT) else {
        return WITHHELD.into();
    };
    let rest = &unix[at + PLUGINS_ROOT.len()..];
    if rest.is_empty() || rest.split('/').any(|s| s == "..") {
        return WITHHELD.into();
    }
    format!("claude-plugins:{rest}")
}

/// A stream value as a receipt keeps it: path withheld, then scrubbed, then capped.
fn clean(raw: &str) -> String {
    let s = scrub(&withhold_path(raw), None);
    let head: String = s.chars().take(VALUE_MAX).collect();
    if head.len() < s.len() {
        format!("{head}...")
    } else {
        head
    }
}

/// #15: every plugin entry of an init event, made safe for a receipt
///
/// What: entries that are not objects, and fields that are not strings, become `None`;
/// nothing here fails, so a malformed list is still listed and still refused.
/// Test: `list_keeps_names_and_sources_in_order`, `list_tolerates_malformed_entries`,
/// `list_bounds_count_and_length`.
pub fn list(plugins: &[Value]) -> Plugins {
    let field = |p: &Value, k: &str| p.get(k).and_then(Value::as_str).map(clean);
    Plugins {
        count: plugins.len(),
        listed: plugins
            .iter()
            .take(LIST_MAX)
            .map(|p| Plugin {
                name: field(p, "name"),
                source: field(p, "source"),
                path: field(p, "path"),
            })
            .collect(),
    }
}

impl Plugins {
    /// `{"count": N, "listed": [{"name", "source", "path"}, ...]}`.
    pub fn to_json(&self) -> Value {
        let listed: Vec<Value> = self
            .listed
            .iter()
            .map(|p| json!({"name": p.name, "source": p.source, "path": p.path}))
            .collect();
        json!({"count": self.count, "listed": listed})
    }

    /// One `plugin` line per listed entry, `-` for a missing field, and a closing line
    /// when entries were left out.
    pub fn to_text(&self) -> String {
        let v = |s: &Option<String>| s.as_deref().map_or("-".to_string(), printable);
        let mut out = String::new();
        for p in &self.listed {
            out += &format!(
                "plugin     {}  source {}  path {}\n",
                v(&p.name),
                v(&p.source),
                v(&p.path)
            );
        }
        if self.count > self.listed.len() {
            out += &format!(
                "plugins    {} listed of {} in the init event\n",
                self.listed.len(),
                self.count
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Vec<Value> {
        serde_json::from_str::<Value>(s)
            .unwrap()
            .as_array()
            .unwrap()
            .clone()
    }

    fn entry(name: &str, source: &str, path: &str) -> Plugin {
        Plugin {
            name: Some(name.into()),
            source: Some(source.into()),
            path: Some(path.into()),
        }
    }

    #[test]
    fn list_keeps_names_and_sources_in_order() {
        assert_eq!(
            list(&[]),
            Plugins {
                count: 0,
                listed: vec![]
            }
        );
        let got = list(&parse(
            r#"[{"name":"cc-plugin-verbs","path":"builtin","source":"cc-plugin-verbs@builtin"},
                {"name":"lint-kit","path":"builtin","source":"lint-kit@acme-market"}]"#,
        ));
        assert_eq!(got.count, 2);
        assert_eq!(
            got.listed,
            vec![
                entry("cc-plugin-verbs", "cc-plugin-verbs@builtin", "builtin"),
                entry("lint-kit", "lint-kit@acme-market", "builtin"),
            ]
        );
        let text = got.to_text();
        assert!(text.contains("plugin     lint-kit  source lint-kit@acme-market  path builtin\n"));
        assert!(!text.contains("listed of"), "{text}");
    }

    #[test]
    fn list_withholds_home_paths() {
        let home = "/Users/agentdog-fixture-user";
        let raw = format!(
            r#"[{{"name":"p","source":"p@{home}/market","path":"{home}/.claude/plugins/cache/mkt/p/1.0.0"}},
                {{"name":"{home}/n","source":"~/x","path":"C:\\Users\\agentdog-fixture-user\\.claude\\plugins\\cache\\q"}},
                {{"name":"r","source":"r@m","path":"/home/agentdog-fixture-user/.claude/plugins/../../secret"}}]"#
        );
        let got = list(&parse(&raw));
        assert_eq!(
            got.listed,
            vec![
                entry("p", WITHHELD, "claude-plugins:cache/mkt/p/1.0.0"),
                entry(WITHHELD, WITHHELD, "claude-plugins:cache/q"),
                entry("r", "r@m", WITHHELD),
            ]
        );
        let all = format!("{}{}", got.to_json(), got.to_text());
        assert!(!all.contains("agentdog-fixture-user"), "{all}");
    }

    #[test]
    fn list_tolerates_malformed_entries() {
        let got = list(&parse(
            r#"["bare", 7, null, {"name":7,"source":["x"],"path":{}}, {"name":"a\nb\u001b[31m"}]"#,
        ));
        assert_eq!(got.count, 5);
        let none = Plugin {
            name: None,
            source: None,
            path: None,
        };
        assert_eq!(
            got.listed[..4],
            vec![none.clone(), none.clone(), none.clone(), none]
        );
        assert_eq!(got.listed[4].name.as_deref(), Some("a b [31m"));
        assert!(got.to_text().contains("plugin     -  source -  path -\n"));
    }

    #[test]
    fn list_bounds_count_and_length() {
        let one =
            serde_json::json!({"name": "a".repeat(1 << 20), "source": "s@m", "path": "builtin"});
        let got = list(&vec![one; 1000]);
        assert_eq!(got.count, 1000);
        assert_eq!(got.listed.len(), LIST_MAX);
        let name = got.listed[0].name.as_deref().unwrap();
        assert_eq!(name, format!("{}...", "a".repeat(VALUE_MAX)));
        assert!(
            got.to_text()
                .ends_with("plugins    32 listed of 1000 in the init event\n")
        );
    }
}
