//! Minimal JSON string escaping for the hand-written health serializer.
// See #1

use std::fmt::Write as _;

/// Appends `s` to `out` as a quoted JSON string, escaping quotes, backslashes and controls.
pub fn push_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        let code = u32::from(c);
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if code == 0x08 => out.push_str("\\b"),
            _ if code == 0x0c => out.push_str("\\f"),
            _ if code < 0x20 || code == 0x7f => {
                out.push('\\');
                out.push('u');
                let _ = write!(out, "{code:04x}");
            }
            _ => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn escaped(s: &str) -> String {
        let mut out = String::new();
        push_string(&mut out, s);
        out
    }

    #[test]
    fn push_string_escapes_specials_and_controls() {
        let bell = char::from(7u8).to_string();
        let backspace = char::from(8u8).to_string();
        let slash_u = String::from("\\") + "u";
        let cases = [
            ("plain".to_string(), "\"plain\"".to_string()),
            ("a\"b".to_string(), "\"a\\\"b\"".to_string()),
            ("a\\b".to_string(), "\"a\\\\b\"".to_string()),
            ("l1\nl2\r\t".to_string(), "\"l1\\nl2\\r\\t\"".to_string()),
            (backspace, "\"\\b\"".to_string()),
            (bell, format!("\"{slash_u}0007\"")),
            ("caf\u{e9}".to_string(), "\"caf\u{e9}\"".to_string()),
        ];
        for (input, want) in cases {
            assert_eq!(escaped(&input), want, "input={input:?}");
        }
    }
}
