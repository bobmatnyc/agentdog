//! Explanation provider configuration: a small TOML subset, names and references only.
//!
//! Why: the config selects a provider and names where its credential lives
//! (`api_key_env`, `api_key_keychain`); it never holds a secret value, so a key that
//! looks like one is refused. Format: `key = value` lines, an optional `[explain]`
//! header, `#` comments; values are quoted strings, integers, decimals, booleans or a
//! one-line array of quoted strings. See docs/agent/explain-config.md.
// See #3

use std::path::PathBuf;

use crate::redact::redact;

/// A selectable provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Off,
    OpenRouter,
    Fireworks,
    Bedrock,
    ClaudeCode,
    Codex,
}

impl Provider {
    pub fn parse(s: &str) -> Option<Provider> {
        Some(match s {
            "off" => Provider::Off,
            "openrouter" => Provider::OpenRouter,
            "fireworks" => Provider::Fireworks,
            "bedrock" => Provider::Bedrock,
            "claude-code" => Provider::ClaudeCode,
            "codex" => Provider::Codex,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Off => "off",
            Provider::OpenRouter => "openrouter",
            Provider::Fireworks => "fireworks",
            Provider::Bedrock => "bedrock",
            Provider::ClaudeCode => "claude-code",
            Provider::Codex => "codex",
        }
    }

    /// Default model id; every one is overridable with `model`.
    pub fn default_model(self) -> Option<&'static str> {
        match self {
            Provider::OpenRouter => Some("anthropic/claude-haiku-4.5"),
            Provider::Fireworks => Some("accounts/fireworks/models/llama-v3p3-70b-instruct"),
            Provider::Bedrock => Some("us.anthropic.claude-haiku-4-5-20251001-v1:0"),
            _ => None,
        }
    }

    /// Default credential environment variable for the HTTP providers.
    pub fn default_key_env(self) -> Option<&'static str> {
        match self {
            Provider::OpenRouter => Some("OPENROUTER_API_KEY"),
            Provider::Fireworks => Some("FIREWORKS_API_KEY"),
            Provider::Bedrock => Some("AWS_BEARER_TOKEN_BEDROCK"),
            _ => None,
        }
    }
}

/// The Bedrock limit stated in every Bedrock receipt. See #3.
pub const AWS_CHAIN_UNSUPPORTED: &str = "AWS credential chain (profiles, SigV4) not supported";

/// Where a credential is read from. Holds a name, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    Env(String),
    Keychain(String),
}

/// Parsed `[explain]` settings with defaults applied.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub provider: Provider,
    pub model: Option<String>,
    pub credential: Option<Credential>,
    pub endpoint: Option<String>,
    pub region: String,
    pub openrouter_zdr: bool,
    pub timeout_s: u64,
    pub max_output_tokens: u64,
    pub max_calls_per_run: u64,
    pub curl_path: Option<PathBuf>,
    pub claude_path: Option<PathBuf>,
    pub claude_pass_env: Vec<String>,
    pub claude_max_budget_usd: Option<String>,
    /// Set when the config asks for the AWS credential chain (`aws_profile`, or
    /// `bedrock_auth = "sigv4"`), which this cut does not support.
    pub aws_chain_requested: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            provider: Provider::Off,
            model: None,
            credential: None,
            endpoint: None,
            region: "us-east-1".to_string(),
            openrouter_zdr: true,
            timeout_s: 60,
            max_output_tokens: 600,
            max_calls_per_run: 1,
            curl_path: None,
            claude_path: None,
            claude_pass_env: Vec::new(),
            claude_max_budget_usd: None,
            aws_chain_requested: false,
        }
    }
}

impl Config {
    /// The model to request: configured, else the provider default.
    pub fn model(&self) -> Option<String> {
        self.model
            .clone()
            .or_else(|| self.provider.default_model().map(str::to_string))
    }

    /// The credential reference: configured, else the provider's default variable.
    pub fn credential(&self) -> Option<Credential> {
        self.credential.clone().or_else(|| {
            self.provider
                .default_key_env()
                .map(|n| Credential::Env(n.to_string()))
        })
    }
}

/// One parsed value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Val {
    Str(String),
    Num(String),
    Bool(bool),
    List(Vec<String>),
}

fn parse_quoted(s: &str) -> Option<(String, &str)> {
    let rest = s.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &rest[i + 1..])),
            '\\' => match chars.next()?.1 {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                _ => return None,
            },
            c if c.is_control() => return None,
            c => out.push(c),
        }
    }
    None
}

pub(crate) fn parse_value(s: &str) -> Option<Val> {
    let s = s.trim();
    if s.starts_with('"') {
        let (v, rest) = parse_quoted(s)?;
        return rest.trim().is_empty().then_some(Val::Str(v));
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        let mut items = Vec::new();
        let mut rest = inner.trim();
        while !rest.is_empty() {
            let (v, after) = parse_quoted(rest)?;
            items.push(v);
            rest = after.trim();
            rest = match rest.strip_prefix(',') {
                Some(r) => r.trim(),
                None if rest.is_empty() => rest,
                None => return None,
            };
        }
        return Some(Val::List(items));
    }
    match s {
        "true" => return Some(Val::Bool(true)),
        "false" => return Some(Val::Bool(false)),
        _ => {}
    }
    let numeric = !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && s.bytes().filter(|&b| b == b'.').count() <= 1
        && !s.starts_with('.')
        && !s.ends_with('.');
    numeric.then(|| Val::Num(s.to_string()))
}

/// Strips a `#` comment that sits outside quotes.
pub(crate) fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '#' if !quoted => return &line[..i],
            _ => {}
        }
    }
    line
}

fn env_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}

fn int(key: &str, v: &Val, lo: u64, hi: u64) -> Result<u64, String> {
    match v {
        Val::Num(n) => n
            .parse::<u64>()
            .ok()
            .filter(|n| (lo..=hi).contains(n))
            .ok_or_else(|| format!("{key}: expected an integer in {lo}..={hi}")),
        _ => Err(format!("{key}: expected an integer")),
    }
}

pub(crate) fn string(key: &str, v: &Val) -> Result<String, String> {
    match v {
        Val::Str(s) if !s.is_empty() && s.len() <= 512 => Ok(s.clone()),
        _ => Err(format!("{key}: expected a non-empty string")),
    }
}

pub(crate) fn abs_path(key: &str, v: &Val) -> Result<PathBuf, String> {
    let p = PathBuf::from(string(key, v)?);
    if p.is_absolute() {
        Ok(p)
    } else {
        Err(format!("{key}: expected an absolute path"))
    }
}

/// Parses config text.
///
/// What: applies each known key over the defaults. An unknown key, a repeated key, a
/// section other than `[explain]`, a malformed value, or any value that matches a
/// credential pattern is an error naming the line.
/// Test: `parse_reads_every_key`, `parse_rejects_bad_input`.
pub fn parse(text: &str) -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut seen: Vec<String> = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        let at = |m: String| format!("config line {}: {m}", n + 1);
        if line.is_empty() || line == "[explain]" {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| at("expected `key = value`".to_string()))?;
        let key = key.trim();
        let v = parse_value(value).ok_or_else(|| at(format!("{key}: malformed value")))?;
        if seen.iter().any(|k| k == key) {
            return Err(at(format!("{key}: repeated")));
        }
        seen.push(key.to_string());
        let text_of = |v: &Val| match v {
            Val::Str(s) => s.clone(),
            Val::List(l) => l.join(" "),
            _ => String::new(),
        };
        if !redact(&text_of(&v)).1.is_empty() {
            return Err(at(format!(
                "{key}: value looks like a credential; give a variable or keychain name"
            )));
        }
        match key {
            "provider" => {
                let s = string(key, &v).map_err(at)?;
                cfg.provider =
                    Provider::parse(&s).ok_or_else(|| at(format!("unknown provider `{s}`")))?;
            }
            "model" => cfg.model = Some(string(key, &v).map_err(at)?),
            "api_key_env" | "api_key_keychain" => {
                if cfg.credential.is_some() {
                    return Err(at("set only one of api_key_env, api_key_keychain".into()));
                }
                let s = string(key, &v).map_err(at)?;
                cfg.credential = Some(if key == "api_key_env" {
                    if !env_name_ok(&s) {
                        return Err(at(format!("{key}: expected a variable name like FOO_KEY")));
                    }
                    Credential::Env(s)
                } else {
                    Credential::Keychain(s)
                });
            }
            "endpoint" => {
                let s = string(key, &v).map_err(at)?;
                if !s.starts_with("https://") || s.contains(char::is_whitespace) {
                    return Err(at(format!("{key}: expected an https:// URL")));
                }
                cfg.endpoint = Some(s);
            }
            "region" => {
                let s = string(key, &v).map_err(at)?;
                let ok = s.len() <= 32
                    && s.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                if !ok {
                    return Err(at(format!("{key}: expected an AWS region like us-east-1")));
                }
                cfg.region = s;
            }
            "openrouter_zdr" => match v {
                Val::Bool(b) => cfg.openrouter_zdr = b,
                _ => return Err(at(format!("{key}: expected true or false"))),
            },
            "timeout_s" => cfg.timeout_s = int(key, &v, 1, 300).map_err(at)?,
            "max_output_tokens" => cfg.max_output_tokens = int(key, &v, 64, 4096).map_err(at)?,
            "max_calls_per_run" => cfg.max_calls_per_run = int(key, &v, 0, 10).map_err(at)?,
            "curl_path" => cfg.curl_path = Some(abs_path(key, &v).map_err(at)?),
            "claude_path" => cfg.claude_path = Some(abs_path(key, &v).map_err(at)?),
            "claude_pass_env" => match v {
                Val::List(names) if names.iter().all(|n| env_name_ok(n)) => {
                    cfg.claude_pass_env = names;
                }
                _ => return Err(at(format!("{key}: expected a list of variable names"))),
            },
            "claude_max_budget_usd" => match v {
                Val::Num(n) | Val::Str(n) if parse_value(&n) == Some(Val::Num(n.clone())) => {
                    cfg.claude_max_budget_usd = Some(n);
                }
                _ => return Err(at(format!("{key}: expected a decimal amount"))),
            },
            // #3: accepted so the adapter can report them as unsupported, not as typos.
            "aws_profile" => {
                string(key, &v).map_err(at)?;
                cfg.aws_chain_requested = true;
            }
            "bedrock_auth" => match string(key, &v).map_err(at)?.as_str() {
                "api_key" => {}
                "sigv4" => cfg.aws_chain_requested = true,
                _ => return Err(at(format!("{key}: expected \"api_key\" or \"sigv4\""))),
            },
            _ => return Err(at(format!("unknown key `{key}`"))),
        }
    }
    Ok(cfg)
}

/// #38: the names (never the values) of the keys a valid config sets, in file order.
/// `Err` is the same error `parse` gives.
/// Test: `keys_set_names_keys_of_a_valid_config_only`.
pub fn keys_set(text: &str) -> Result<Vec<String>, String> {
    parse(text)?;
    Ok(text
        .lines()
        .filter_map(|l| strip_comment(l).trim().split_once('='))
        .map(|(k, _)| k.trim().to_string())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_set_names_keys_of_a_valid_config_only() {
        let text = "[explain]\nprovider = \"off\" # c\n\ntimeout_s = 20\n";
        assert_eq!(keys_set(text).unwrap(), ["provider", "timeout_s"]);
        assert!(keys_set("bogus = 1\n").is_err());
    }

    #[test]
    fn parse_reads_every_key() {
        let text = r#"
# comment
[explain]
provider = "bedrock"   # trailing comment
model = "us.example.model-v1:0"
api_key_keychain = "agentdog-bedrock # not a comment"
region = "eu-west-1"
openrouter_zdr = false
timeout_s = 20
max_output_tokens = 300
max_calls_per_run = 2
curl_path = "/usr/bin/curl"
claude_path = "/opt/claude"
claude_pass_env = ["ANTHROPIC_API_KEY", "CLAUDE_CONFIG_DIR"]
claude_max_budget_usd = 0.25
endpoint = "https://example.invalid/v1/chat/completions"
"#;
        let c = parse(text).unwrap();
        assert_eq!(c.provider, Provider::Bedrock);
        assert_eq!(c.model(), Some("us.example.model-v1:0".to_string()));
        assert_eq!(
            c.credential(),
            Some(Credential::Keychain(
                "agentdog-bedrock # not a comment".into()
            ))
        );
        assert_eq!(c.region, "eu-west-1");
        assert!(!c.openrouter_zdr);
        assert_eq!(
            (c.timeout_s, c.max_output_tokens, c.max_calls_per_run),
            (20, 300, 2)
        );
        assert_eq!(c.claude_pass_env.len(), 2);
        assert_eq!(c.claude_max_budget_usd.as_deref(), Some("0.25"));
        assert_eq!(parse("").unwrap(), Config::default());
        let d = parse("provider = \"openrouter\"").unwrap();
        assert_eq!(
            d.credential(),
            Some(Credential::Env("OPENROUTER_API_KEY".into()))
        );
        assert_eq!(d.model().as_deref(), Some("anthropic/claude-haiku-4.5"));
    }

    #[test]
    fn parse_rejects_bad_input() {
        let secret = ["s", "k-or-v1-", "Q7xK2mP9vL4nR8sT1wY6zA3bC5dE0fG"].concat();
        let cases = [
            "provider = \"gpt\"".to_string(),
            "api_key = \"x\"".to_string(),
            "provider = off".to_string(),
            "timeout_s = 0".to_string(),
            "timeout_s = 9999".to_string(),
            "api_key_env = \"lower_case\"".to_string(),
            "api_key_env = \"A\"\napi_key_keychain = \"b\"".to_string(),
            "model = \"a\"\nmodel = \"b\"".to_string(),
            "endpoint = \"http://example.invalid\"".to_string(),
            "curl_path = \"curl\"".to_string(),
            "[other]".to_string(),
            "region = \"US EAST\"".to_string(),
            "bedrock_auth = \"iam\"".to_string(),
            format!("api_key_keychain = \"{secret}\""),
            format!("model = \"{secret}\""),
        ];
        for text in cases {
            assert!(parse(&text).is_err(), "accepted: {text}");
        }
    }

    /// #3: the credential refusal uses the redactor's rules, so every shape it knows,
    /// including the Fireworks and Bedrock keys, is refused as a config value.
    #[test]
    fn parse_refuses_every_redactor_shape() {
        for (rule, secret) in crate::redact::tests::samples() {
            let text = format!("model = \"{}\"", secret.replace('\n', " "));
            let err = parse(&text).unwrap_err();
            assert!(err.contains("looks like a credential"), "{rule}: {err}");
        }
    }
}
