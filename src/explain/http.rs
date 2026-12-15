//! HTTP providers over the system `curl`: one OpenAI-compatible client for OpenRouter
//! and Fireworks, and the Bedrock Runtime Converse API with a bearer API key.
//!
//! Why: no HTTP or TLS crate is approved, and the secret must stay off every argv.
//! `curl` gets only fixed flags on its command line; the URL, the `Authorization`
//! header and the request body travel in a curl config read from stdin (`--config -`).
//! `curl` is found at fixed system paths, never through `PATH`, unless `curl_path` names
//! one explicitly.
// See #3

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{Value, json};

use super::child::{self, ChildError};
use super::config::{Config, Credential, Provider};
use super::incident::{self, Incident};
use super::prompt::Prompt;
use super::{Call, Failure, Host, Kind, Transport, Usage, scrub};

/// Searched in order when `curl_path` is not configured. `PATH` is never consulted.
pub const SYSTEM_CURL: [&str; 2] = ["/usr/bin/curl", "/bin/curl"];
const OPENROUTER_URL: &str = "https://openrouter.ai/api/v1/chat/completions";
const FIREWORKS_URL: &str = "https://api.fireworks.ai/inference/v1/chat/completions";
const RESPONSE_MAX: usize = 1024 * 1024;
/// `--write-out` format: the HTTP status follows the body on its own marker line.
const WRITE_OUT: &str = "\\n@@agentdog-http-status:%{http_code}";
const STATUS_MARK: &str = "\n@@agentdog-http-status:";

fn executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Picks the curl executable: `configured` if set, else the first of `candidates`.
///
/// Test: `discover_curl_ignores_path`, `path_curl_is_never_used` (tests/explain.rs).
pub fn discover_curl(configured: Option<&Path>, candidates: &[&str]) -> Result<PathBuf, Failure> {
    if let Some(p) = configured {
        return if executable(p) {
            Ok(p.to_path_buf())
        } else {
            Err(Failure::new(
                Kind::TransportUnavailable,
                "configured curl_path is not an executable file",
            ))
        };
    }
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|p| executable(p))
        .ok_or_else(|| {
            Failure::new(
                Kind::TransportUnavailable,
                format!("curl not found at {}", candidates.join(" or ")),
            )
        })
}

/// First line of `<path> --version`, or `unknown`.
pub fn version_line(path: &Path) -> String {
    let mut cmd = Command::new(path);
    cmd.arg("--version").env_clear();
    child::run(cmd, b"", Duration::from_secs(10), 64 * 1024)
        .ok()
        .filter(|d| d.code == Some(0))
        .and_then(|d| String::from_utf8(d.stdout).ok())
        .and_then(|s| s.lines().next().map(|l| scrub(l, None)))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

/// Reads the configured credential through `host`, by reference only.
fn read_secret(cfg: &Config, host: &dyn Host) -> Result<String, Failure> {
    let missing = |d: String| Failure::new(Kind::CredentialMissing, d);
    let value = match cfg.credential() {
        None => return Err(missing("no credential reference configured".into())),
        Some(Credential::Env(name)) => host
            .env(&name)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| missing(format!("environment variable {name} is not set")))?,
        Some(Credential::Keychain(service)) => host.keychain(&service).map_err(missing)?,
    };
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(missing("credential value is malformed".into()));
    }
    Ok(value)
}

/// Quotes a value for a curl config file.
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Percent-encodes a Bedrock model id for the URL path.
fn path_segment(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"._~:-".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// URL and JSON body for one request.
fn request(cfg: &Config, model: &str, prompt: &Prompt) -> (String, String) {
    if cfg.provider == Provider::Bedrock {
        let url = format!(
            "https://bedrock-runtime.{}.amazonaws.com/model/{}/converse",
            cfg.region,
            path_segment(model)
        );
        let resource = model.rsplit('/').next().unwrap_or(model);
        let is_ergo = resource.starts_with("amazon.ergo-")
            || resource
                .split_once('.')
                .is_some_and(|(_, id)| id.starts_with("amazon.ergo-"));
        let mut inference = json!({"maxTokens": cfg.max_output_tokens});
        if !is_ergo {
            inference["temperature"] = json!(0);
        }
        let body = json!({
            "system": [{"text": prompt.system}],
            "messages": [{"role": "user", "content": [{"text": prompt.user}]}],
            "inferenceConfig": inference,
        });
        return (url, body.to_string());
    }
    let default = if cfg.provider == Provider::OpenRouter {
        OPENROUTER_URL
    } else {
        FIREWORKS_URL
    };
    let mut body = json!({
        "model": model,
        "messages": [
            {"role": "system", "content": prompt.system},
            {"role": "user", "content": prompt.user},
        ],
        "temperature": 0,
        "max_tokens": cfg.max_output_tokens,
        "stream": false,
        "response_format": {"type": "json_object"},
    });
    if cfg.provider == Provider::OpenRouter && cfg.openrouter_zdr {
        body["provider"] = json!({"zdr": true});
    }
    (
        cfg.endpoint.clone().unwrap_or_else(|| default.into()),
        body.to_string(),
    )
}

/// Maps a non-2xx status to a typed failure.
fn classify(status: u16, body: &str, secret: &str) -> Failure {
    let detail = format!("HTTP {status}: {}", scrub(body, Some(secret)));
    let lower = body.to_ascii_lowercase();
    let model_named = lower.contains("model")
        && [
            "not found",
            "invalid",
            "not a valid",
            "does not exist",
            "unknown",
            "no endpoints",
            "not supported",
        ]
        .iter()
        .any(|w| lower.contains(w));
    let kind = match status {
        401 | 403 => Kind::AuthDenied,
        429 => Kind::RateLimited,
        408 | 504 => Kind::Timeout,
        404 => Kind::UnknownModel,
        400 | 422 if model_named => Kind::UnknownModel,
        _ => Kind::ProviderError,
    };
    Failure {
        kind,
        detail: scrub(&detail, Some(secret)),
        plugins: None,
    }
}

/// The answer text, reported model and token usage of a 2xx body.
type Answer = (String, Option<String>, Usage);

/// Pulls the answer text, reported model and usage out of a 2xx body.
///
/// What (#43): usage comes from Bedrock Converse `usage.inputTokens`/`outputTokens`/
/// `cacheReadInputTokens`, or OpenAI-compatible `usage.prompt_tokens`/
/// `completion_tokens`/`prompt_tokens_details.cached_tokens`; see [`Usage::read`].
/// Test: `usage_is_reported_per_provider_in_json_and_text`.
fn answer(provider: Provider, body: &str) -> Option<Answer> {
    let v: Value = serde_json::from_str(body).ok()?;
    if provider == Provider::Bedrock {
        let text = v["output"]["message"]["content"]
            .as_array()?
            .iter()
            .find_map(|c| c["text"].as_str())?;
        let usage = Usage::read(
            &v,
            [
                "/usage/inputTokens",
                "/usage/outputTokens",
                "/usage/cacheReadInputTokens",
            ],
        );
        return Some((text.to_string(), None, usage));
    }
    let text = v["choices"][0]["message"]["content"].as_str()?;
    let usage = Usage::read(
        &v,
        [
            "/usage/prompt_tokens",
            "/usage/completion_tokens",
            "/usage/prompt_tokens_details/cached_tokens",
        ],
    );
    Some((
        text.to_string(),
        v["model"].as_str().map(str::to_string),
        usage,
    ))
}

/// Sends one request and returns the response body or a typed failure.
fn send(cfg: &Config, curl: &Path, url: &str, body: &str, secret: &str) -> Result<String, Failure> {
    let config = format!(
        "url = {}\nheader = {}\nheader = {}\ndata-binary = {}\n",
        quote(url),
        quote("Content-Type: application/json"),
        quote(&format!("Authorization: Bearer {secret}")),
        quote(body),
    );
    let mut cmd = Command::new(curl);
    cmd.args(["--disable", "--config", "-", "--silent", "--show-error"])
        // See #3: no `{}`/`[]` URL globbing of a configured endpoint.
        .arg("--globoff")
        .args(["--proto", "=https", "--proto-redir", "=https", "--tlsv1.2"])
        .args(["--max-time", &cfg.timeout_s.to_string()])
        .args(["--max-filesize", &RESPONSE_MAX.to_string()])
        .args(["--write-out", WRITE_OUT])
        .env_clear();
    let watchdog = Duration::from_secs(cfg.timeout_s + 2);
    let done =
        child::run(cmd, config.as_bytes(), watchdog, RESPONSE_MAX + 256).map_err(|e| match e {
            ChildError::Timeout => Failure::new(Kind::Timeout, "curl exceeded the time limit"),
            ChildError::OutputTooLarge => {
                Failure::new(Kind::InvalidResponse, "response larger than 1 MiB")
            }
            ChildError::Stopped => Failure::new(Kind::ProviderError, "curl stopped"),
            ChildError::Spawn(k) => Failure::new(
                Kind::TransportUnavailable,
                format!("curl did not start: {k}"),
            ),
        })?;
    match done.code {
        Some(0) => {}
        Some(28) => return Err(Failure::new(Kind::Timeout, "curl: operation timed out")),
        code => {
            let err = String::from_utf8_lossy(&done.stderr);
            let detail = format!(
                "curl exit {}: {}",
                code.unwrap_or(-1),
                scrub(&err, Some(secret))
            );
            return Err(Failure::new(Kind::ProviderError, detail));
        }
    }
    let out = String::from_utf8_lossy(&done.stdout);
    let (body, status) = out
        .rsplit_once(STATUS_MARK)
        .ok_or_else(|| Failure::new(Kind::InvalidResponse, "no HTTP status from curl"))?;
    let status: u16 = status.trim().parse().unwrap_or(0);
    if (200..300).contains(&status) {
        Ok(body.to_string())
    } else {
        Err(classify(status, body, secret))
    }
}

/// One explanation call through OpenRouter, Fireworks or Bedrock.
///
/// What: finds curl (fixed paths or `curl_path`), records its version, reads the
/// credential, posts the prompt and schema-checks the answer. The credential is read
/// only after a transport is found.
/// Test: (src/explain/tests.rs) `http_providers_return_schema_checked_explanation`,
/// `http_status_codes_map_to_typed_errors`, `canary_secret_never_on_argv_or_receipt`.
pub fn explain(cfg: &Config, prompt: &Prompt, incident: &Incident, host: &dyn Host) -> Call {
    let model = cfg.model().unwrap_or_default();
    let mut call = Call {
        model: Some(model.clone()),
        transport: None,
        policy: None,
        usage: Usage::default(),
        result: Err(Failure::new(Kind::ProviderError, "not attempted")),
    };
    let curl = match discover_curl(cfg.curl_path.as_deref(), &SYSTEM_CURL) {
        Ok(p) => p,
        Err(f) => {
            call.result = Err(f);
            return call;
        }
    };
    call.transport = Some(Transport {
        path: curl.display().to_string(),
        version: version_line(&curl),
    });
    call.result = (|| {
        let secret = read_secret(cfg, host)?;
        let (url, body) = request(cfg, &model, prompt);
        let response = send(cfg, &curl, &url, &body, &secret)?;
        let (text, reported, usage) = answer(cfg.provider, &response).ok_or_else(|| {
            Failure::new(
                Kind::InvalidResponse,
                "response lacks a message content string",
            )
        })?;
        if let Some(m) = reported {
            call.model = Some(scrub(&m, Some(&secret)));
        }
        // #43: the receipt records what the provider reported, never a default 0.
        call.usage = usage;
        incident::validate(&text, incident).map_err(|e| Failure::new(Kind::InvalidResponse, e))
    })();
    call
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_escapes_curl_config_specials() {
        assert_eq!(quote(r#"a"b\c"#), r#""a\"b\\c""#);
        assert_eq!(quote("x\ny"), "\"x\\ny\"");
    }

    #[test]
    fn bedrock_url_encodes_model_id() {
        let cfg = Config {
            provider: Provider::Bedrock,
            region: "us-west-2".into(),
            ..Config::default()
        };
        let p = Prompt {
            system: "s".into(),
            user: "u".into(),
        };
        let (url, body) = request(&cfg, "arn:aws:bedrock:x/y", &p);
        assert_eq!(
            url,
            "https://bedrock-runtime.us-west-2.amazonaws.com/model/arn:aws:bedrock:x%2Fy/converse"
        );
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["messages"][0]["content"][0]["text"], "u");
        assert_eq!(v["system"][0]["text"], "s");
        assert_eq!(v["inferenceConfig"]["temperature"], 0);
        for model in [
            "us.amazon.ergo-1.0",
            "amazon.ergo-1.0",
            "arn:aws:bedrock:x/inference-profile/us.amazon.ergo-1.0",
        ] {
            let (_, body) = request(&cfg, model, &p);
            let v: Value = serde_json::from_str(&body).unwrap();
            assert!(v["inferenceConfig"].get("temperature").is_none());
            assert_eq!(v["inferenceConfig"]["maxTokens"], cfg.max_output_tokens);
        }
    }

    #[test]
    fn openrouter_body_requests_zdr_by_default() {
        let p = Prompt {
            system: "s".into(),
            user: "u".into(),
        };
        let mut cfg = Config {
            provider: Provider::OpenRouter,
            ..Config::default()
        };
        let (url, body) = request(&cfg, "m", &p);
        assert_eq!(url, OPENROUTER_URL);
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["provider"]["zdr"],
            true
        );
        cfg.provider = Provider::Fireworks;
        let (url, body) = request(&cfg, "m", &p);
        assert_eq!(url, FIREWORKS_URL);
        assert!(
            serde_json::from_str::<Value>(&body)
                .unwrap()
                .get("provider")
                .is_none()
        );
    }

    #[test]
    fn discover_curl_ignores_path() {
        // A fake `curl` first on PATH is never used: discovery has no PATH input at all.
        let dir = std::env::temp_dir().join(format!("agentdog-curl-{}", std::process::id()));
        let path_dir = dir.join("path-bin");
        let system = dir.join("system-curl");
        std::fs::create_dir_all(&path_dir).unwrap();
        for p in [path_dir.join("curl"), system.clone()] {
            std::fs::write(&p, "#!/bin/sh\n").unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let missing = dir.join("absent").display().to_string();
        let sys = system.display().to_string();
        assert_eq!(discover_curl(None, &[&missing, &sys]).unwrap(), system);
        let none = discover_curl(None, &[&missing]).unwrap_err();
        assert_eq!(none.kind, Kind::TransportUnavailable);
        let fake = path_dir.join("curl");
        assert_eq!(discover_curl(Some(&fake), &[&sys]).unwrap(), fake);
        let bad = discover_curl(Some(&dir.join("absent")), &[&sys]).unwrap_err();
        assert_eq!(bad.kind, Kind::TransportUnavailable);
        assert_eq!(SYSTEM_CURL, ["/usr/bin/curl", "/bin/curl"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
