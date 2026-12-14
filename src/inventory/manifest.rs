//! Manifest field extraction: `SKILL.md` front matter and `package.json` `bin` names.
//!
//! Why: issue #12 allows only manifest fields to leave the scan, and a field may carry
//! control or invisible formatting characters planted to mislead a reader.
//! What: `field` validates one string; `front_matter` keeps only `name` and `version`;
//! `bin_names` lists executable names. Every other key is ignored.
//! `printable` escapes a string for text output.
//! Test: `front_matter_reads_only_name_and_version`, `bin_names_handle_string_and_object`,
//! `printable_escapes_controls_and_invisible_characters`.
// See #12

use serde_json::Value;

/// Longest manifest string reported.
const MAX_FIELD: usize = 128;

/// Validates one manifest string: trimmed, unquoted, 1..=128 chars, no control or
/// invisible formatting characters. Anything else is dropped, not reported.
pub fn field(raw: &str) -> Option<String> {
    let t = raw.trim();
    let t = t
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(t)
        .trim();
    let ok = !t.is_empty() && t.chars().count() <= MAX_FIELD && !t.chars().any(invisible);
    ok.then(|| t.to_string())
}

/// A control character, or an invisible formatting character (zero-width, bidi, BOM).
fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Escapes a string for terminal text output: `\` doubles, and every control or
/// invisible formatting character becomes `\u{..}`, so a planted path or name cannot
/// move the cursor, inject an escape sequence or reorder the line.
pub fn printable(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if invisible(c) {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Reads `name` and `version` from YAML front matter (top level, or `version` under a
/// top-level `metadata:` block). Every other key is ignored.
pub fn front_matter(prefix: &[u8]) -> (Option<String>, Option<String>) {
    let text = String::from_utf8_lossy(prefix);
    let mut lines = text.lines();
    if lines.next().map(str::trim_end) != Some("---") {
        return (None, None);
    }
    let (mut name, mut version) = (None, None);
    let mut in_metadata = false;
    for line in lines {
        if line.trim_end() == "---" {
            break;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        let Some((key, value)) = line.trim().split_once(':') else {
            continue;
        };
        match (indented, key.trim()) {
            (false, "name") => name = field(value),
            (false, "version") => version = field(value),
            (false, "metadata") => in_metadata = true,
            (false, _) => in_metadata = false,
            (true, "version") if in_metadata && version.is_none() => version = field(value),
            _ => {}
        }
    }
    (name, version)
}

/// Executable names from a `package.json` `bin` field (string or object).
pub fn bin_names(package: &str, bin: Option<&Value>) -> Vec<String> {
    match bin {
        Some(Value::String(_)) => field(package.rsplit('/').next().unwrap_or(package))
            .into_iter()
            .collect(),
        Some(Value::Object(map)) => map.keys().take(16).filter_map(|k| field(k)).collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn front_matter_reads_only_name_and_version() {
        let md =
            b"---\nname: demo\ndescription: ignore me\nmetadata:\n  version: \"1.2\"\n---\nbody";
        assert_eq!(front_matter(md), (Some("demo".into()), Some("1.2".into())));
        assert_eq!(front_matter(b"name: x\n"), (None, None));
        let hidden = "---\nname: de\u{202e}mo\n---\n";
        assert_eq!(front_matter(hidden.as_bytes()).0, None);
    }

    #[test]
    fn printable_escapes_controls_and_invisible_characters() {
        let esc = char::from(0x1b_u8);
        let input = format!("a{esc}[2Jb\nc\u{202e}d\\e");
        assert_eq!(printable(&input), "a\\u{1b}[2Jb\\u{a}c\\u{202e}d\\\\e");
        assert_eq!(printable("plain/path"), "plain/path");
    }

    #[test]
    fn bin_names_handle_string_and_object() {
        let s = Value::String("cli.js".into());
        assert_eq!(bin_names("@openai/codex", Some(&s)), vec!["codex"]);
        let o: Value = serde_json::from_str(r#"{"a":"x","b":"y"}"#).unwrap();
        assert_eq!(bin_names("p", Some(&o)), vec!["a", "b"]);
    }
}
