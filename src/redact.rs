//! Hand-written credential matchers: a match is replaced by `[REDACTED:<rule-id>]`, and
//! the only constructor of stored excerpts.
//!
//! Why: incident evidence passes through here before it enters any explanation prompt,
//! receipt or error detail, so a credential-shaped string never leaves the host. The
//! event store (#8) keeps pointers and hashes, not content; where a short excerpt is
//! unavoidable (a gap reason) it is redacted and truncated here first.
//! Test: `redact_replaces_each_rule_family`, `excerpt_truncates_after_redaction`.
// See #3
// #8: one redaction module; the stored-excerpt constructor merged in from 5407990.

use crate::event::Excerpt;

/// Longest stored excerpt, in bytes.
pub const EXCERPT_MAX: usize = 120;

/// One matcher: returns the byte length of a credential starting at `i`, if any.
type Matcher = fn(&[u8], usize) -> Option<usize>;

/// Rule ids and matchers, in priority order.
const RULES: [(&str, Matcher); 11] = [
    ("private_key", private_key),
    ("aws_access_key", aws_key),
    ("bedrock_api_key", bedrock_key),
    ("fireworks_api_key", fireworks_key),
    ("github_token", github_token),
    ("sk_api_key", sk_key),
    ("slack_token", slack_token),
    ("jwt", jwt),
    ("bearer", bearer),
    ("url_userinfo", url_userinfo),
    ("assigned_secret", assigned_secret),
];

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Length of the run of bytes from `i` satisfying `pred`.
fn run(s: &[u8], i: usize, pred: impl Fn(u8) -> bool) -> usize {
    s[i.min(s.len())..].iter().take_while(|&&b| pred(b)).count()
}

/// True when `s[i..]` starts with `p`, ASCII case-insensitively.
fn starts_ci(s: &[u8], i: usize, p: &[u8]) -> bool {
    s.len() >= i + p.len() && s[i..i + p.len()].eq_ignore_ascii_case(p)
}

/// True when position `i` is not inside a longer word.
fn word_start(s: &[u8], i: usize) -> bool {
    i == 0 || !s[i - 1].is_ascii_alphanumeric()
}

fn aws_key(s: &[u8], i: usize) -> Option<usize> {
    let prefix = s.get(i..i + 4)?;
    if (prefix != b"AKIA" && prefix != b"ASIA") || !word_start(s, i) {
        return None;
    }
    let n = run(s, i + 4, |b| b.is_ascii_uppercase() || b.is_ascii_digit());
    (n >= 16).then_some(4 + n)
}

fn is_base64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='
}

/// Amazon Bedrock API keys. See #3.
///
/// What: long-term `ABSK` + base64 (gitleaks `aws-amazon-bedrock-api-key-long-lived`:
/// 109-269 chars; 40 here), and short-term `bedrock-api-key-` + base64 presigned URL +
/// `&Version=N` (aws-bedrock-token-generator README).
fn bedrock_key(s: &[u8], i: usize) -> Option<usize> {
    if !word_start(s, i) {
        return None;
    }
    let (prefix, min): (&[u8], usize) = if s[i..].starts_with(b"ABSK") {
        (b"ABSK", 40)
    } else if s[i..].starts_with(b"bedrock-api-key-") {
        (b"bedrock-api-key-", 20)
    } else {
        return None;
    };
    let n = run(s, i + prefix.len(), is_base64_byte);
    if n < min {
        return None;
    }
    let mut end = i + prefix.len() + n;
    if s[end..].starts_with(b"&Version=") {
        end += 9 + run(s, end + 9, |b| b.is_ascii_digit());
    }
    Some(end - i)
}

/// Fireworks AI API keys: `fw_` + at least 20 token characters. See #3.
fn fireworks_key(s: &[u8], i: usize) -> Option<usize> {
    if !s[i..].starts_with(b"fw_") || !word_start(s, i) {
        return None;
    }
    let n = run(s, i + 3, |b| b.is_ascii_alphanumeric());
    (n >= 20).then_some(3 + n)
}

fn github_token(s: &[u8], i: usize) -> Option<usize> {
    if !word_start(s, i) {
        return None;
    }
    for p in [
        &b"github_pat_"[..],
        b"ghp_",
        b"gho_",
        b"ghs_",
        b"ghu_",
        b"ghr_",
    ] {
        if s[i..].starts_with(p) {
            let n = run(s, i + p.len(), |b| b.is_ascii_alphanumeric() || b == b'_');
            return (n >= 20).then_some(p.len() + n);
        }
    }
    None
}

fn sk_key(s: &[u8], i: usize) -> Option<usize> {
    if !s[i..].starts_with(b"sk-") || !word_start(s, i) {
        return None;
    }
    let n = run(s, i + 3, is_token_byte);
    (n >= 20).then_some(3 + n)
}

fn slack_token(s: &[u8], i: usize) -> Option<usize> {
    let head = s.get(i..i + 5)?;
    if !head.starts_with(b"xox") || !b"abprs".contains(&head[3]) || head[4] != b'-' {
        return None;
    }
    let n = run(s, i + 5, |b| b.is_ascii_alphanumeric() || b == b'-');
    (n >= 10).then_some(5 + n)
}

fn private_key(s: &[u8], i: usize) -> Option<usize> {
    if !s[i..].starts_with(b"-----BEGIN ") {
        return None;
    }
    let header_end = find(s, i + 11, b"-----")?;
    if !s[i..header_end].ends_with(b"PRIVATE KEY") {
        return None;
    }
    // Through the END marker's closing dashes, or to the end of the text.
    let end = find(s, header_end + 5, b"-----END ")
        .and_then(|e| find(s, e + 9, b"-----").map(|c| c + 5))
        .unwrap_or(s.len());
    Some(end - i)
}

fn jwt(s: &[u8], i: usize) -> Option<usize> {
    if !s[i..].starts_with(b"eyJ") || !word_start(s, i) {
        return None;
    }
    let mut at = i;
    for seg in 0..3 {
        let n = run(s, at, is_token_byte);
        if n < 4 {
            return None;
        }
        at += n;
        if seg < 2 {
            if s.get(at) != Some(&b'.') {
                return None;
            }
            at += 1;
        }
    }
    Some(at - i)
}

fn bearer(s: &[u8], i: usize) -> Option<usize> {
    if !starts_ci(s, i, b"bearer") || !word_start(s, i) {
        return None;
    }
    let spaces = run(s, i + 6, |b| b == b' ');
    if spaces == 0 {
        return None;
    }
    let n = run(s, i + 6 + spaces, |b| {
        is_token_byte(b) || b"._~+/=".contains(&b)
    });
    (n >= 20).then_some(6 + spaces + n)
}

fn url_userinfo(s: &[u8], i: usize) -> Option<usize> {
    if !s[i..].starts_with(b"://") {
        return None;
    }
    let stop = |b: u8| b == b'/' || b == b'@' || b.is_ascii_whitespace();
    let user = run(s, i + 3, |b| !stop(b) && b != b':');
    if user == 0 || s.get(i + 3 + user) != Some(&b':') {
        return None;
    }
    let pass = run(s, i + 4 + user, |b| !stop(b));
    (pass > 0 && s.get(i + 4 + user + pass) == Some(&b'@')).then_some(4 + user + pass)
}

fn assigned_secret(s: &[u8], i: usize) -> Option<usize> {
    if !word_start(s, i) {
        return None;
    }
    let names: [&[u8]; 5] = [b"authorization", b"password", b"secret", b"token", b"key"];
    let name = names.iter().find(|n| starts_ci(s, i, n))?;
    // Allow a word suffix such as `api_key` / `tokens`, then optional quotes and spaces.
    let mut at = i + name.len() + run(s, i + name.len(), is_token_byte);
    at += run(s, at, |b| b == b'"' || b == b'\'' || b == b' ');
    if !matches!(s.get(at), Some(b'=' | b':')) {
        return None;
    }
    at += 1;
    at += run(s, at, |b| b == b'"' || b == b'\'' || b == b' ');
    let n = run(s, at, |b| is_token_byte(b) || b"+/=.".contains(&b));
    let value = &s[at..at + n];
    let mixed = value.iter().any(u8::is_ascii_digit) && value.iter().any(u8::is_ascii_alphabetic);
    (n >= 40 && mixed).then_some(at + n - i)
}

fn find(s: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    s.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

/// One credential match: the rule and its byte range `start..end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub rule: &'static str,
    pub start: usize,
    pub end: usize,
}

/// Every credential match in `s`, in order and not overlapping.
///
/// Why: a caller that stores only where a match is needs its offsets, and Git blobs may
/// not be UTF-8.
/// What: scans left to right; at each position the first matching rule wins and the scan
/// resumes after its match. In UTF-8 text each span lies on char boundaries: a match
/// starts on an ASCII byte and ends after one, before one, or at the end of the text.
/// Test: `find_all_gives_rule_and_offsets_in_bytes_that_are_not_utf8`,
/// `redact_equals_the_loop_it_replaced`.
// #9: the Git scan needs match offsets, which `redact` does not return.
pub fn find_all(s: &[u8]) -> Vec<Span> {
    let mut spans = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let hit = RULES
            .iter()
            .find_map(|(id, m)| m(s, i).filter(|&n| n > 0).map(|n| (*id, n)));
        match hit {
            Some((rule, n)) => {
                spans.push(Span {
                    rule,
                    start: i,
                    end: i + n,
                });
                i += n;
            }
            None => i += 1,
        }
    }
    spans
}

/// Redacts every credential match in `text`; returns the new text and the rule ids hit.
///
/// What: each match of `find_all` becomes `[REDACTED:<rule-id>]`. Rule ids are
/// deduplicated in hit order.
/// Test: `redact_replaces_each_rule_family`, `redact_leaves_plain_text_alone`,
/// `redact_equals_the_loop_it_replaced`.
pub fn redact(text: &str) -> (String, Vec<&'static str>) {
    let s = text.as_bytes();
    let mut out = Vec::with_capacity(s.len());
    let mut hits: Vec<&'static str> = Vec::new();
    let mut at = 0;
    // #9: one matching loop, in `find_all`.
    for Span { rule, start, end } in find_all(s) {
        out.extend_from_slice(&s[at..start]);
        out.extend_from_slice(format!("[REDACTED:{rule}]").as_bytes());
        if !hits.contains(&rule) {
            hits.push(rule);
        }
        at = end;
    }
    out.extend_from_slice(&s[at..]);
    // Spans lie on char boundaries, so the rest is still UTF-8.
    (String::from_utf8_lossy(&out).into_owned(), hits)
}

/// Rule ids that match anywhere in `text`.
pub fn rules_matching(text: &str) -> Vec<&'static str> {
    redact(text).1
}

/// Builds a stored excerpt: redacted, then truncated to `EXCERPT_MAX` bytes on a char
/// boundary.
pub fn excerpt(text: &str) -> (Excerpt, Vec<&'static str>) {
    let (mut clean, rules) = redact(text);
    if clean.len() > EXCERPT_MAX {
        let mut cut = EXCERPT_MAX;
        while !clean.is_char_boundary(cut) {
            cut -= 1;
        }
        clean.truncate(cut);
    }
    (Excerpt(clean), rules)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Synthetic credential shapes, assembled from pieces so none is contiguous in the repo.
    pub(crate) fn samples() -> Vec<(&'static str, String)> {
        let filler = "Q7xK2mP9vL4nR8sT1wY6zA3bC5dE0fG";
        vec![
            ("aws_access_key", ["AK", "IA", "Z7Q2M4N6P8R0T1V3"].concat()),
            ("github_token", ["gh", "p_", filler].concat()),
            ("fireworks_api_key", ["f", "w_", filler].concat()),
            (
                "bedrock_api_key",
                ["AB", "SK", "QmVkcm9ja0FQSUtleS1", filler, "+/Zx=="].concat(),
            ),
            (
                "bedrock_api_key",
                [
                    "bedrock-api-",
                    "key-",
                    "YmVkcm9jay5hbWF6b25hd3MuY29t",
                    filler,
                    "&Version=1",
                ]
                .concat(),
            ),
            ("github_token", ["github", "_pat_", filler].concat()),
            ("sk_api_key", ["s", "k-ant-", filler].concat()),
            ("slack_token", ["xo", "xb-", "1234567890-abcdef"].concat()),
            (
                "private_key",
                [
                    "-----BEGIN RSA ",
                    "PRIVATE KEY-----\nMIIabc\n-----END RSA ",
                    "PRIVATE KEY-----",
                ]
                .concat(),
            ),
            ("jwt", ["ey", "JhbGciOi.eyJzdWIi.c2lnbmF0dXJl"].concat()),
            ("bearer", ["Bear", "er ", filler].concat()),
            (
                "url_userinfo",
                ["https:/", "/admin:hunter2@example.invalid"].concat(),
            ),
            (
                "assigned_secret",
                ["pass", "word=", filler, "9a8b7c6d5e"].concat(),
            ),
        ]
    }

    #[test]
    fn redact_replaces_each_rule_family() {
        for (rule, secret) in samples() {
            let text = format!("before {secret} after");
            let (clean, hits) = redact(&text);
            assert_eq!(hits, vec![rule], "secret for {rule}");
            assert!(clean.contains(&format!("[REDACTED:{rule}]")), "{clean}");
            assert!(
                clean.starts_with("before ") && clean.ends_with(" after"),
                "{clean}"
            );
        }
    }

    #[test]
    fn redact_leaves_plain_text_alone() {
        let plain = "cargo test -p agentdog; skipped 2 tests; key: short; sk-short; fw_short; \
                     ABSKshort; bedrock-api-key-short; dfw_Q7xK2mP9vL4nR8sT1wY6zA; caf\u{e9}";
        assert_eq!(redact(plain), (plain.to_string(), vec![]));
    }

    #[test]
    fn excerpt_truncates_after_redaction() {
        let long = "\u{e9}".repeat(200);
        let (e, rules) = excerpt(&long);
        assert!(e.0.len() <= EXCERPT_MAX && rules.is_empty());
        let secret = ["AK", "IA", "Z7Q2M4N6P8R0T1V3"].concat();
        let (e, rules) = excerpt(&format!("{}{secret}", "x ".repeat(80)));
        assert_eq!(rules, vec!["aws_access_key"]);
        assert!(!e.0.contains("Z7Q2"), "{}", e.0);
    }

    /// #9: the loop `redact` had before `find_all`, unchanged, as the reference.
    fn old_redact(text: &str) -> (String, Vec<&'static str>) {
        let s = text.as_bytes();
        let mut out = Vec::with_capacity(s.len());
        let mut hits: Vec<&'static str> = Vec::new();
        let mut i = 0;
        while i < s.len() {
            let hit = RULES
                .iter()
                .find_map(|(id, m)| m(s, i).filter(|&n| n > 0).map(|n| (*id, n)));
            match hit {
                Some((id, n)) => {
                    out.extend_from_slice(format!("[REDACTED:{id}]").as_bytes());
                    if !hits.contains(&id) {
                        hits.push(id);
                    }
                    i += n;
                }
                None => {
                    out.push(s[i]);
                    i += 1;
                }
            }
        }
        // Matches start and end on ASCII bytes, so UTF-8 boundaries are preserved.
        (String::from_utf8_lossy(&out).into_owned(), hits)
    }

    /// #9: checks one input against the old loop, and its spans; returns the spans.
    fn check_against_old(text: &str) -> Vec<Span> {
        assert_eq!(redact(text), old_redact(text), "input {text:?}");
        let spans = find_all(text.as_bytes());
        let mut at = 0;
        for s in &spans {
            assert!(at <= s.start && s.start < s.end, "{spans:?} in {text:?}");
            assert!(text.get(s.start..s.end).is_some(), "{s:?} in {text:?}");
            at = s.end;
        }
        spans
    }

    #[test]
    fn redact_equals_the_loop_it_replaced() {
        let secrets: Vec<String> = samples().into_iter().map(|(_, s)| s).collect();
        let glue = [
            "",
            " ",
            "\n",
            "|",
            "\u{e9}",
            "\u{65e5}\u{672c}",
            "\u{1f511}",
            "\u{0}",
            "x",
            "9",
            "-",
            "\"",
            "@",
            ":",
            "://",
            "://\u{e9}:\u{e9}",
            "key-",
            "token = ",
            "password=\"",
            "Bearer ",
            "-----BEGIN ",
            "-----BEGIN PRIVATE ",
            "KEY-----",
            "-----END ",
            "eyJ",
            "eyJaaaa.",
            "sk-",
            "ABSK",
            "&Version=",
        ];
        // xorshift64 with a fixed seed: the same inputs on every run.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        let mut piece = |text: &mut String| match next(4) {
            0 => text.push_str(&secrets[next(secrets.len())]),
            // A sample cut at either end; samples are ASCII.
            1 => {
                let s = &secrets[next(secrets.len())];
                let cut = next(s.len() + 1);
                text.push_str(if next(2) == 0 { &s[..cut] } else { &s[cut..] });
            }
            _ => text.push_str(glue[next(glue.len())]),
        };
        let mut seen: Vec<&str> = Vec::new();
        let mut adjacent = 0;
        assert!(check_against_old("").is_empty());
        for round in 0..4000 {
            let mut text = String::new();
            for _ in 0..=(round % 12) {
                piece(&mut text);
            }
            let spans = check_against_old(&text);
            adjacent += spans.windows(2).filter(|w| w[0].end == w[1].start).count();
            seen.extend(spans.iter().map(|s| s.rule));
        }
        // The inputs reach every rule and matches with nothing between them.
        for (rule, _) in RULES {
            assert!(seen.contains(&rule), "no generated match for {rule}");
        }
        assert!(adjacent > 0);
        let mut long = String::new();
        while long.len() < 200_000 {
            piece(&mut long);
        }
        check_against_old(&long);
        for hostile in ["key-", "eyJ-", "-----BEGIN ", "://a:", "bearer "] {
            check_against_old(&hostile.repeat(1000));
        }
    }

    #[test]
    fn find_all_gives_rule_and_offsets_in_bytes_that_are_not_utf8() {
        let mut blob: Vec<u8> = Vec::new();
        let mut want = Vec::new();
        for (rule, secret) in samples() {
            // Bytes that are not UTF-8 around each sample.
            blob.extend_from_slice(b"\xff\xfe ");
            let at = blob.len();
            blob.extend_from_slice(secret.as_bytes());
            blob.extend_from_slice(b" \x80\n");
            // Only the user and password part of a URL is the match.
            let (from, to) = match rule {
                "url_userinfo" => (secret.find("://").unwrap(), secret.find('@').unwrap()),
                _ => (0, secret.len()),
            };
            want.push(Span {
                rule,
                start: at + from,
                end: at + to,
            });
        }
        assert!(std::str::from_utf8(&blob).is_err());
        assert_eq!(find_all(&blob), want);
        assert!(find_all(b"").is_empty() && find_all(b"\xff\x00plain").is_empty());
    }
}
