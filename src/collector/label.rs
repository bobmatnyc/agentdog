//! Names that may leave this process: programs, models, providers.
//!
//! Why: such a name can hold a path, an address, an account number or a key, because the
//! program or the user chose it. A label must not.
//! Test: `labels_hold_no_path_address_or_key`.
// See #97

pub const OTHER: &str = "other";
pub const UNKNOWN: &str = "unknown";

/// Longest name in characters.
const LONGEST: usize = 64;

fn address(s: &str) -> bool {
    let bare = s.trim_matches(|c| c == '[' || c == ']');
    bare.parse::<std::net::IpAddr>().is_ok()
        || bare.parse::<std::net::SocketAddr>().is_ok()
        || s.parse::<std::net::SocketAddr>().is_ok()
}

/// Bounded and printable, or `None` when it may identify a person, a place or a key.
fn safe(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty()
        || s.contains(['@', '\\', '=', '~'])
        || s.contains("://")
        || s.split([' ', ',', '/'])
            .any(|w| address(w) || w.split_once(':').is_some_and(|(_, rest)| address(rest)))
        || !crate::redact::redact(s).1.is_empty()
    {
        return None;
    }
    let clean = |c: char| if c.is_control() { '?' } else { c };
    Some(s.chars().take(LONGEST).map(clean).collect())
}

/// A program name. Text from the first `/` on is cut: a Linux kernel thread has a number
/// there (`kworker/0:1`), and a program that renamed itself can have a path there.
pub fn program(s: &str) -> String {
    let head = s.split('/').next().unwrap_or("");
    safe(head).unwrap_or_else(|| OTHER.to_string())
}

/// A model name: at most `vendor/model`. A model file's path and a cloud resource name
/// with its account number are `other`. So is a model file, which the user named, and of
/// a fine-tuned model (`ft:base:organisation:project:id`) only `ft:base` is left.
pub fn model(s: &str) -> String {
    let s = s.trim();
    let lower = s.to_ascii_lowercase();
    if lower.contains(".gguf") {
        return OTHER.to_string();
    }
    // ASCII case does not move a position.
    let tuned = lower.starts_with("ft:").then_some(0);
    let s = match tuned.or_else(|| lower.find("/ft:").map(|i| i + 1)) {
        Some(at) => match s[at + 3..].find(':') {
            Some(end) => &s[..at + 3 + end],
            None => s,
        },
        None => s,
    };
    let odd = s.starts_with(['/', '.']) || s.matches('/').count() > 1 || s.starts_with("arn:");
    let long_number = s
        .split(|c: char| !c.is_ascii_digit())
        .any(|digits| digits.len() == 12);
    if odd || long_number {
        return OTHER.to_string();
    }
    safe(s).unwrap_or_else(|| OTHER.to_string())
}

/// A provider name in the spelling of the semantic conventions, where they have one.
/// Any other name comes from the user's own config, so it is `other`.
pub fn provider(s: &str) -> &'static str {
    match s {
        "openai" => "openai",
        "anthropic" => "anthropic",
        "azure" => "azure.ai.openai",
        "amazon-bedrock" | "aws.bedrock" => "aws.bedrock",
        "gcp.vertex_ai" => "gcp.vertex_ai",
        "ollama" | "oss" => "ollama",
        "lmstudio" => "lmstudio",
        "" => UNKNOWN,
        _ => OTHER,
    }
}
