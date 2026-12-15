//! Runtime isolation proof for `claude -p --output-format stream-json --verbose`.
//!
//! Why: flags and the static policy pre-flight cannot rule out remotely delivered managed
//! settings or a CLI change, so the stream itself must show the session is tool-less and
//! hook-less, and any tool activity must end the process before the tool runs. See #3.
//!
//! What: each stdout line is one JSON event. Field names assumed (to be confirmed by the
//! first live run; an unknown shape fails closed):
//! - init: `{"type":"system","subtype":"init","tools":[],"mcp_servers":[],"plugins":[]}`;
//!   all three must be present and be arrays; `tools` and `mcp_servers` must be empty and
//!   `plugins` may hold only the recorded built-ins in `BUILTIN_PLUGINS` (#38). Before it, only
//!   `{"type":"system","subtype":"ui_invalidate"}` events are skipped (#38); any other
//!   pre-init event fails closed, and the 1 MiB stdout cap ends an endless skipped prefix.
//! - hook events: a `type` or `subtype` string containing `hook` (`hook_started`,
//!   `hook_progress`, `hook_response` under `--include-hook-events`).
//! - tool activity: a `type` or `subtype` string containing `tool`; an
//!   `assistant`/`user` `message.content[]` block whose `type` contains `tool`
//!   (`tool_use`, `server_tool_use`, `mcp_tool_use`, `tool_result`); a `stream_event`
//!   whose `event.content_block.type` contains `tool` or whose `event.delta.type` is
//!   `input_json_delta`; or any line holding the literal `"tool_use"` or `"tool_result"`.
//! - the answer: the last `{"type":"result", ...}` line, parsed after exit.

use serde_json::Value;

use super::plugins::{self, withhold_path};
use super::{Failure, Kind};

/// Largest result line kept.
const RESULT_MAX: usize = 1024 * 1024;

/// State built from the stream while `claude` runs.
#[derive(Debug, Default)]
pub struct Monitor {
    /// A clean init event was seen.
    pub init_ok: bool,
    /// The last `result` event's raw line.
    pub result: Option<String>,
    /// Why the stream was stopped; set once, before the process group is killed.
    pub stop: Option<Failure>,
}

/// A string field, lower-cased, or empty.
fn field(v: &Value, name: &str) -> String {
    v[name].as_str().unwrap_or_default().to_ascii_lowercase()
}

fn is_hook(v: &Value) -> bool {
    field(v, "type").contains("hook") || field(v, "subtype").contains("hook")
}

fn is_tool(v: &Value, line: &str) -> bool {
    let blocks = v["message"]["content"].as_array();
    let block_tool = blocks.is_some_and(|b| b.iter().any(|c| field(c, "type").contains("tool")));
    let event = &v["event"];
    field(v, "type").contains("tool")
        || field(v, "subtype").contains("tool")
        || block_tool
        || field(&event["content_block"], "type").contains("tool")
        || field(&event["delta"], "type") == "input_json_delta"
        || line.contains("\"tool_use\"")
        || line.contains("\"tool_result\"")
}

/// #38: built-in plugins accepted by owner ruling Dkp; recorded from claude 2.1.347
///
/// Why: claude 2.1.347 lists these in `init.plugins` even with an empty
/// `CLAUDE_CONFIG_DIR`, so an empty-list rule refuses every live call.
/// What: an init `plugins` entry passes only as exactly
/// `{"name": N, "path": "builtin", "source": "N@builtin"}` with N in this list.
/// Test: `monitor_accepts_recorded_builtin_plugins`,
/// `monitor_rejects_unrecorded_or_malformed_plugins`.
const BUILTIN_PLUGINS: [&str; 4] = [
    "cc-plugin-agents-md",
    "cc-plugin-privacy",
    "cc-plugin-plugin-authoring",
    "cc-plugin-verbs",
];

/// Longest stream-supplied plugin name, in chars, that a failure detail repeats.
const NAME_CAP: usize = 64;

/// #38: a stream-supplied name as it may appear in a failure detail
///
/// Why: the name comes from the child's stream, so it can carry newlines, ANSI
/// escapes or up to a line's worth of bytes.
/// What: the name with any path withheld (#15), then its first [`NAME_CAP`] chars in
/// Rust debug (escaped, quoted) form, plus `...` when the name was longer.
/// Test: `monitor_escapes_control_characters_in_plugin_name`,
/// `monitor_bounds_long_plugin_name`, `monitor_names_every_plugin_on_refusal`.
fn shown(name: &str) -> String {
    let name = withhold_path(name);
    let head: String = name.chars().take(NAME_CAP).collect();
    let more = if head.len() < name.len() { "..." } else { "" };
    format!("{head:?}{more}")
}

/// Why `plugins` is not a subset of [`BUILTIN_PLUGINS`] in the recorded shape, naming
/// the first entry that fails, or `None` when every entry is a distinct recorded built-in.
fn plugins_problem(plugins: &[Value]) -> Option<String> {
    let mut seen: Vec<&str> = Vec::new();
    for (i, p) in plugins.iter().enumerate() {
        let Some(name) = p["name"].as_str() else {
            return Some(format!("init event plugins[{i}] has no name"));
        };
        let builtin = p.as_object().is_some_and(|o| o.len() == 3)
            && p["path"].as_str() == Some("builtin")
            && p["source"].as_str() == Some(format!("{name}@builtin").as_str())
            && BUILTIN_PLUGINS.contains(&name);
        if !builtin {
            return Some(format!(
                "init event lists plugin {}, not a recorded built-in",
                shown(name)
            ));
        }
        if seen.contains(&name) {
            return Some(format!("init event lists plugin {} twice", shown(name)));
        }
        seen.push(name);
    }
    None
}

/// The init event's isolation verdict: `None` when `tools` and `mcp_servers` are present
/// and empty and `plugins` is present and holds only recorded built-ins.
///
/// What: otherwise an `unavailable` failure; a refusal because of `plugins` also names
/// every listed plugin (#15).
/// Test: `monitor_names_every_plugin_on_refusal`.
fn init_problem(v: &Value) -> Option<Failure> {
    let unproven = |p: String| Failure::new(Kind::Unavailable, format!("isolation unproven: {p}"));
    for name in ["tools", "mcp_servers", "plugins"] {
        match v[name].as_array() {
            None => return Some(unproven(format!("init event has no `{name}` list"))),
            Some(a) if name == "plugins" => {
                // #15: a plugin refusal carries each plugin's name, source and path.
                return plugins_problem(a).map(|p| unproven(p).with_plugins(plugins::list(a)));
            }
            Some(a) if !a.is_empty() => {
                return Some(unproven(format!("init event lists {} {name}", a.len())));
            }
            Some(_) => {}
        }
    }
    None
}

impl Monitor {
    /// Judges one stdout line; `false` means stop and kill now.
    ///
    /// What: a hook event, or an init that is first missing or not clean, sets
    /// `unavailable`; tool activity sets `tool_activity`; a non-JSON line sets
    /// `invalid_response`. Other events are discarded; only the last result is kept.
    /// Test: `monitor_requires_clean_init_and_stops_on_hooks_and_tools`,
    /// `monitor_accepts_ui_invalidate_before_init`, `monitor_rejects_other_pre_init_events`,
    /// `monitor_accepts_recorded_builtin_plugins`,
    /// `monitor_rejects_unrecorded_or_malformed_plugins`.
    pub fn line(&mut self, raw: &[u8]) -> bool {
        if self.stop.is_some() {
            return false;
        }
        let line = String::from_utf8_lossy(raw);
        let line = line.trim();
        if line.is_empty() {
            return true;
        }
        let stop = |kind, detail: String| Some(Failure::new(kind, detail));
        let v = match serde_json::from_str::<Value>(line) {
            Ok(v) if v.is_object() => v,
            _ => {
                self.stop = if self.init_ok {
                    stop(
                        Kind::InvalidResponse,
                        "stream line is not a JSON event".into(),
                    )
                } else {
                    stop(
                        Kind::Unavailable,
                        "isolation unproven: first stream line is not a JSON event".into(),
                    )
                };
                return false;
            }
        };
        let kind = field(&v, "type");
        let is_init = kind == "system" && field(&v, "subtype") == "init";
        self.stop = if is_hook(&v) {
            stop(
                Kind::Unavailable,
                format!(
                    "hook event `{}` on the stream; hooks are not isolated",
                    field(&v, "subtype")
                ),
            )
        } else if is_tool(&v, line) {
            stop(
                Kind::ToolActivity,
                format!("tool activity on the stream (`{kind}` event)"),
            )
        } else if is_init {
            init_problem(&v)
        } else if !self.init_ok && kind == "system" && field(&v, "subtype") == "ui_invalidate" {
            // #38: live claude emits system/ui_invalidate before init; skip only that event.
            None
        } else if !self.init_ok {
            stop(
                Kind::Unavailable,
                format!("isolation unproven: first event is `{kind}`, not system/init"),
            )
        } else {
            None
        };
        if self.stop.is_some() {
            return false;
        }
        if is_init {
            self.init_ok = true;
        } else if kind == "result" {
            self.result = Some(line.chars().take(RESULT_MAX).collect());
        }
        true
    }

    /// The outcome once the child ended without a stop: the result line, or why not.
    pub fn finish(&self) -> Result<&str, Failure> {
        if !self.init_ok {
            return Err(Failure::new(
                Kind::Unavailable,
                "isolation unproven: no init event",
            ));
        }
        self.result
            .as_deref()
            .ok_or_else(|| Failure::new(Kind::InvalidResponse, "no result event on the stream"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INIT: &str = r#"{"type":"system","subtype":"init","tools":[],"mcp_servers":[],"plugins":[],"model":"m"}"#;
    const RESULT: &str = r#"{"type":"result","subtype":"success","num_turns":1,"result":"x"}"#;

    fn feed(lines: &[&str]) -> Monitor {
        let mut m = Monitor::default();
        for l in lines {
            if !m.line(l.as_bytes()) {
                break;
            }
        }
        m
    }

    fn stopped(lines: &[&str]) -> Kind {
        feed(lines).stop.expect("stream should stop").kind
    }

    #[test]
    fn monitor_requires_clean_init_and_stops_on_hooks_and_tools() {
        let text = r#"{"type":"assistant","message":{"content":[{"type":"text","text":"a tool_use word"}]}}"#;
        let delta = r#"{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"hi"}}}"#;
        let m = feed(&[INIT, delta, text, "", RESULT]);
        assert!(m.stop.is_none(), "{:?}", m.stop);
        assert_eq!(m.finish().unwrap(), RESULT);

        let u = Kind::Unavailable;
        let t = Kind::ToolActivity;
        let cases: Vec<(Vec<String>, Kind)> = vec![
            (vec![RESULT.into()], u),
            (vec!["not json".into()], u),
            (vec![INIT.replace(r#""tools":[]"#, r#""tools":["Bash"]"#)], u),
            (vec![INIT.replace(r#""mcp_servers":[]"#, r#""mcp_servers":[{"name":"x"}]"#)], u),
            (vec![INIT.replace(r#""plugins":[]"#, r#""plugins":[{"name":"p"}]"#)], u),
            (vec![INIT.replace(r#","plugins":[]"#, "")], u),
            (vec![INIT.into(), r#"{"type":"system","subtype":"hook_started","hook_name":"h"}"#.into()], u),
            (vec![r#"{"type":"system","subtype":"hook_response"}"#.into()], u),
            (vec![INIT.into(), r#"{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Bash"}]}}"#.into()], t),
            (vec![INIT.into(), r#"{"type":"stream_event","event":{"type":"content_block_start","content_block":{"type":"tool_use"}}}"#.into()], t),
            (vec![INIT.into(), r#"{"type":"stream_event","event":{"delta":{"type":"input_json_delta"}}}"#.into()], t),
            (vec![INIT.into(), r#"{"type":"user","message":{"content":[{"type":"tool_result"}]}}"#.into()], t),
            (vec![INIT.into(), r#"{"type":"tool_progress"}"#.into()], t),
            (vec![INIT.into(), "garbage".into()], Kind::InvalidResponse),
        ];
        for (lines, want) in cases {
            let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
            assert_eq!(stopped(&refs), want, "{lines:?}");
        }
        assert_eq!(feed(&[]).finish().unwrap_err().kind, u);
        assert_eq!(
            feed(&[INIT]).finish().unwrap_err().kind,
            Kind::InvalidResponse
        );
    }

    const UI_INVALIDATE: &str = r#"{"type":"system","subtype":"ui_invalidate"}"#;

    #[test]
    fn monitor_accepts_ui_invalidate_before_init() {
        // The live prefix (#38): system/ui_invalidate, then system/init.
        let text = r#"{"type":"assistant","message":{"content":[{"type":"text","text":"a"}]}}"#;
        let m = feed(&[UI_INVALIDATE, INIT, text, RESULT]);
        assert!(m.stop.is_none(), "{:?}", m.stop);
        assert_eq!(m.finish().unwrap(), RESULT);
        let m = feed(&[UI_INVALIDATE, UI_INVALIDATE, INIT, RESULT]);
        assert_eq!(m.finish().unwrap(), RESULT);
        // A skipped prefix with no init after it is still unproven.
        let m = feed(&[UI_INVALIDATE, UI_INVALIDATE]);
        assert!(m.stop.is_none());
        assert_eq!(m.finish().unwrap_err().kind, Kind::Unavailable);
    }

    #[test]
    fn monitor_rejects_other_pre_init_events() {
        for first in [
            r#"{"type":"system","subtype":"some_other_subtype"}"#,
            r#"{"type":"system"}"#,
            r#"{"type":"assistant","subtype":"ui_invalidate"}"#,
            r#"{"type":"stream_event","event":{"type":"message_start"}}"#,
        ] {
            let m = feed(&[UI_INVALIDATE, first, INIT, RESULT]);
            let stop = m.stop.expect("stream should stop");
            assert_eq!(stop.kind, Kind::Unavailable, "{first}");
            assert!(stop.detail.contains("not system/init"), "{}", stop.detail);
            assert_eq!(
                stopped(&[first, INIT, RESULT]),
                Kind::Unavailable,
                "{first}"
            );
        }
        // A bad init after the prefix is still refused.
        let tools = INIT.replace(r#""tools":[]"#, r#""tools":["Bash"]"#);
        assert_eq!(stopped(&[UI_INVALIDATE, &tools]), Kind::Unavailable);
    }

    /// One live `claude -p` stream (2.1.347, empty `CLAUDE_CONFIG_DIR`), ids and paths scrubbed.
    const LIVE_BUILTIN_PLUGINS: &str =
        include_str!("../../fixtures/claude-stream/init-builtin-plugins-2.1.347.jsonl");

    fn with_plugins(entries: &str) -> String {
        INIT.replace(r#""plugins":[]"#, &format!(r#""plugins":[{entries}]"#))
    }

    fn builtin(name: &str) -> String {
        format!(r#"{{"name":"{name}","path":"builtin","source":"{name}@builtin"}}"#)
    }

    #[test]
    fn monitor_accepts_recorded_builtin_plugins() {
        let lines: Vec<&str> = LIVE_BUILTIN_PLUGINS.lines().collect();
        let m = feed(&lines);
        assert!(m.stop.is_none(), "{:?}", m.stop);
        assert!(m.finish().unwrap().contains(r#""type":"result""#));
        // Any subset of the recorded list passes.
        let one = with_plugins(&builtin("cc-plugin-verbs"));
        assert!(feed(&[&one, RESULT]).finish().is_ok());
    }

    #[test]
    fn monitor_rejects_unrecorded_or_malformed_plugins() {
        let verbs = builtin("cc-plugin-verbs");
        let cases: Vec<(String, &str)> = vec![
            (builtin("cc-plugin-other"), r#""cc-plugin-other""#),
            (format!("{verbs},{}", builtin("cc-plugin-other")), r#""cc-plugin-other""#),
            (
                r#"{"name":"cc-plugin-verbs","path":"/p/verbs","source":"cc-plugin-verbs@builtin"}"#.into(),
                r#""cc-plugin-verbs""#,
            ),
            (
                r#"{"name":"cc-plugin-verbs","path":"builtin","source":"cc-plugin-verbs@market"}"#.into(),
                r#""cc-plugin-verbs""#,
            ),
            (
                r#"{"name":"cc-plugin-verbs","path":"builtin","source":"cc-plugin-privacy@builtin"}"#.into(),
                r#""cc-plugin-verbs""#,
            ),
            (
                r#"{"name":"cc-plugin-verbs","path":"builtin","source":"cc-plugin-verbs@builtin","hooks":{}}"#.into(),
                r#""cc-plugin-verbs""#,
            ),
            (r#"{"name":"cc-plugin-verbs"}"#.into(), r#""cc-plugin-verbs""#),
            (format!("{verbs},{verbs}"), r#""cc-plugin-verbs" twice"#),
            (r#""cc-plugin-verbs""#.into(), "plugins[0]"),
            (r#"{"path":"builtin","source":"@builtin"}"#.into(), "plugins[0]"),
            (format!(r#"{verbs},{{"name":7}}"#), "plugins[1]"),
        ];
        for (entries, named) in cases {
            let init = with_plugins(&entries);
            let stop = feed(&[&init, RESULT]).stop.expect("stream should stop");
            assert_eq!(stop.kind, Kind::Unavailable, "{entries}");
            assert!(stop.detail.contains(named), "{entries}: {}", stop.detail);
        }
    }

    #[test]
    fn monitor_names_every_plugin_on_refusal() {
        // Recorded built-ins alone: no refusal, so no list.
        assert!(
            feed(&[&with_plugins(&builtin("cc-plugin-verbs")), RESULT])
                .stop
                .is_none()
        );
        // Tools refuse first: the refusal is not because of plugins.
        let tools = with_plugins(&builtin("x")).replace(r#""tools":[]"#, r#""tools":["Bash"]"#);
        let stop = feed(&[&tools]).stop.expect("stream should stop");
        assert_eq!(stop.plugins, None);

        let home = "/Users/agentdog-fixture-user";
        let entries = format!(
            r#"{},{{"name":"{home}/evil","path":"builtin","source":"e@m"}},{{"name":"lint-kit","path":"{home}/.claude/plugins/cache/acme/lint-kit/1.0.0","source":"lint-kit@acme"}},7"#,
            builtin("cc-plugin-verbs")
        );
        let stop = feed(&[&with_plugins(&entries), RESULT])
            .stop
            .expect("stream should stop");
        assert_eq!(stop.kind, Kind::Unavailable);
        let got = stop.plugins.as_ref().expect("plugins listed");
        assert_eq!(got.count, 4);
        let names: Vec<Option<&str>> = got.listed.iter().map(|p| p.name.as_deref()).collect();
        assert_eq!(
            names,
            [
                Some("cc-plugin-verbs"),
                Some("[path withheld]"),
                Some("lint-kit"),
                None
            ]
        );
        // The detail names the first refused entry, its path withheld.
        assert!(
            stop.detail.contains(r#""[path withheld]""#),
            "{}",
            stop.detail
        );
        assert_eq!(got.listed[2].source.as_deref(), Some("lint-kit@acme"));
        assert_eq!(
            got.listed[2].path.as_deref(),
            Some("claude-plugins:cache/acme/lint-kit/1.0.0")
        );
        let all = format!("{} {}", stop.detail, got.to_json());
        assert!(!all.contains("agentdog-fixture-user"), "{all}");
    }

    fn plugin_stop(name: &str) -> String {
        let entry = serde_json::json!({"name": name, "path": "builtin", "source": "x"});
        let stop = feed(&[&with_plugins(&entry.to_string()), RESULT])
            .stop
            .expect("stream should stop");
        assert_eq!(stop.kind, Kind::Unavailable);
        stop.detail
    }

    #[test]
    fn monitor_escapes_control_characters_in_plugin_name() {
        let detail = plugin_stop("evil\nline\u{1b}[31mred");
        assert!(!detail.chars().any(char::is_control), "{detail:?}");
        assert!(detail.contains(r#""evil\nline\u{1b}[31mred""#), "{detail}");
    }

    #[test]
    fn monitor_bounds_long_plugin_name() {
        let detail = plugin_stop(&"a".repeat(1 << 20));
        assert!(detail.len() < 200, "{} bytes", detail.len());
        assert!(
            detail.contains(&format!("\"{}\"...", "a".repeat(NAME_CAP))),
            "{detail}"
        );
    }
}
