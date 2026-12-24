//! `agentdog explain`: optional, off-by-default explanation of one incident by a
//! configured provider, always returned with the deterministic evidence.
//!
//! Why: an explanation helps an operator read an incident, but inference must never be
//! required, implicit or a path for credentials to leak. The command runs only when an
//! operator invokes it; nothing in this crate calls it in the background.
//! What: read config and incident, redact, then either return `off`/`unavailable` without
//! touching the host, or make one bounded provider call and print a receipt.
//! Docs: docs/agent/explain-config.md.
// See #3
// #32: the local-only build compiles the hosted adapters out; the provider-call support
// they share (limiter, prompt, stream parsing) then has no caller.
#![cfg_attr(not(feature = "hosted-explain"), allow(dead_code))]

mod child;
#[cfg(feature = "hosted-explain")]
mod claude;
mod config;
#[cfg(any(feature = "cloud-account", feature = "hosted-explain"))]
mod http;
mod incident;
mod plugins;
mod policy;
mod prompt;
mod receipt;
mod stream;
mod withhold;

use std::io::Read;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

// #9: `git` uses the bounded child in every build, so the re-export is not feature-gated.
pub(crate) use child::{ChildError, run as run_bounded};
pub use config::Provider;
// #38: `first-run` names the keys a config sets in its payload.
pub(crate) use config::keys_set;
// #38: first-run validates a setup proposal with the config parser and makes its one
// setup call through the `claude -p` adapter.
#[cfg(feature = "hosted-explain")]
pub(crate) use claude::Outcome as SetupOutcome;
#[cfg(feature = "hosted-explain")]
pub(crate) use config::parse as parse_config;
// #26: the account cloud readers reuse the config value parser; #38: first-run reads
// the current value of a key it proposes to change. The watchdog config parser uses
// them in every build.
pub(crate) use config::{Val, abs_path, parse_value, string, strip_comment};
#[cfg(feature = "cloud-account")]
pub(crate) use http::{SYSTEM_CURL, discover_curl};
use incident::Explanation;
// The watchdog's tests check that its incident files parse as incident v1.
#[cfg(test)]
pub(crate) use incident::parse_incident;
pub use receipt::Receipt;
// #63: first-run's tests plant managed-policy files through the `Host` seam.
#[cfg(all(test, feature = "hosted-explain"))]
pub(crate) use policy::{Format as PolicyFormat, PolicyFile};

use crate::redact::redact;

/// Typed failure classes; each still yields a receipt with the evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Unavailable,
    TransportUnavailable,
    CredentialMissing,
    AuthDenied,
    RateLimited,
    Timeout,
    UnknownModel,
    ProviderError,
    InvalidResponse,
    ToolActivity,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Unavailable => "unavailable",
            Kind::TransportUnavailable => "transport_unavailable",
            Kind::CredentialMissing => "credential_missing",
            Kind::AuthDenied => "auth_denied",
            Kind::RateLimited => "rate_limited",
            Kind::Timeout => "timeout",
            Kind::UnknownModel => "unknown_model",
            Kind::ProviderError => "provider_error",
            Kind::InvalidResponse => "invalid_response",
            Kind::ToolActivity => "tool_activity",
        }
    }
}

/// A typed failure with a detail already scrubbed of secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub kind: Kind,
    pub detail: String,
    /// #15: the init event's plugins, set only when they are why the call was refused.
    pub plugins: Option<plugins::Plugins>,
}

impl Failure {
    pub fn new(kind: Kind, detail: impl Into<String>) -> Failure {
        Failure {
            kind,
            detail: scrub(&detail.into(), None),
            plugins: None,
        }
    }

    /// #15: the same failure, naming the init event's plugins in the receipt.
    pub fn with_plugins(self, plugins: plugins::Plugins) -> Failure {
        Failure {
            plugins: Some(plugins),
            ..self
        }
    }
}

/// Makes provider-supplied text safe for a receipt: the literal `secret` removed,
/// credential patterns redacted, controls flattened, length capped at 300 bytes.
pub fn scrub(text: &str, secret: Option<&str>) -> String {
    let mut s = text.to_string();
    if let Some(secret) = secret.filter(|s| !s.is_empty()) {
        s = s.replace(secret, "[REDACTED:credential]");
    }
    let s: String = redact(&s)
        .0
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut s = s.trim().to_string();
    if s.len() > 300 {
        let mut cut = 300;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

/// Everything the explain path reads from the host outside its own files.
///
/// Why: a seam so tests prove `off` reads nothing and credentials are read only by name.
pub trait Host {
    /// Reads an environment variable.
    fn env(&self, name: &str) -> Option<String>;
    /// Reads a macOS Keychain generic password by service name.
    fn keychain(&self, service: &str) -> Result<String, String>;
    /// Claude Code managed-policy paths for the pre-flight; a seam for tests. See #3.
    fn managed_policy(&self) -> Vec<policy::PolicyFile> {
        policy::system_files(self.env("USER").as_deref())
    }
    /// #63: the home directory a receipt withholds; `HOME` by default.
    fn home(&self) -> Option<String> {
        self.env("HOME")
    }
}

/// The real host: process environment and `/usr/bin/security`.
pub struct SystemHost;

impl Host for SystemHost {
    fn env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    // #63: `HOME`, else the account database's entry, so a run with no `HOME` still knows
    // which paths name the user. Deprecated before Rust 1.86 (the declared MSRV is 1.85).
    #[allow(deprecated)]
    fn home(&self) -> Option<String> {
        std::env::home_dir().map(|p| p.display().to_string())
    }

    fn keychain(&self, service: &str) -> Result<String, String> {
        if !cfg!(target_os = "macos") {
            return Err("keychain references are supported on macOS only".into());
        }
        let mut cmd = std::process::Command::new("/usr/bin/security");
        cmd.args(["find-generic-password", "-s", service, "-w"])
            .env_clear();
        let done = child::run(cmd, b"", Duration::from_secs(10), 16 * 1024)
            .map_err(|e| format!("security tool failed: {e:?}"))?;
        let value = String::from_utf8(done.stdout).unwrap_or_default();
        let value = value.trim_end_matches(['\n', '\r']);
        if done.code != Some(0) || value.is_empty() {
            return Err(format!("no keychain item for service `{service}`"));
        }
        Ok(value.to_string())
    }
}

/// Single-flight plus a per-run call budget.
#[derive(Default)]
pub struct Limiter {
    busy: Mutex<()>,
    used: AtomicU64,
}

impl Limiter {
    /// Runs `f` if no other call is in flight and the budget allows one more.
    fn call<T>(&self, max: u64, f: impl FnOnce() -> T) -> Result<T, Failure> {
        let _guard = self.busy.try_lock().map_err(|_| {
            Failure::new(
                Kind::RateLimited,
                "local limit: another explain call is in flight",
            )
        })?;
        if self.used.fetch_add(1, Ordering::SeqCst) >= max {
            return Err(Failure::new(
                Kind::RateLimited,
                format!("local limit: {max} provider call(s) per run"),
            ));
        }
        Ok(f())
    }
}

/// Executable path and version line of the transport that carried a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transport {
    pub path: String,
    pub version: String,
}

/// Token counts a provider reported for one call; `None` where it reported none.
///
/// Why (#43): the receipt must say what a call cost, and a missing count must never read
/// as 0.
/// What: [`Usage::read`] takes each count from one JSON pointer, only when the value is a
/// non-negative integer; a string, float or negative value stays `None`.
/// Test: `usage_is_reported_per_provider_in_json_and_text`,
/// `usage_is_unknown_when_absent_partial_malformed_or_failed`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub input: Option<u64>,
    pub output: Option<u64>,
    pub cached: Option<u64>,
}

impl Usage {
    /// Reads input, output and cached counts at the JSON pointers `[input, output, cached]`.
    pub(crate) fn read(v: &serde_json::Value, pointers: [&str; 3]) -> Usage {
        let at = |p: &str| v.pointer(p).and_then(serde_json::Value::as_u64);
        Usage {
            input: at(pointers[0]),
            output: at(pointers[1]),
            cached: at(pointers[2]),
        }
    }

    /// `true` only when both input and output were reported.
    pub fn reported(&self) -> bool {
        self.input.is_some() && self.output.is_some()
    }
}

/// What a provider adapter returns. `T` is the checked answer: an explanation, or
/// (#38) a first-run setup proposal.
#[derive(Debug)]
pub struct Call<T = Explanation> {
    pub model: Option<String>,
    pub transport: Option<Transport>,
    /// Claude Code managed-policy pre-flight rows; `None` for other providers.
    pub policy: Option<Vec<policy::Check>>,
    // #43: token counts the provider reported, whatever the result.
    pub usage: Usage,
    pub result: Result<T, Failure>,
}

/// Parsed `explain` arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub incident: PathBuf,
    pub provider: Option<String>,
    pub config: Option<PathBuf>,
    pub text: bool,
}

/// Parses arguments after `explain`; `Err` is a usage error.
pub fn parse(args: &[String]) -> Result<Options, ()> {
    let mut o = Options::default();
    let mut incident = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => o.text = false,
            "--text" => o.text = true,
            "--incident" if incident.is_none() => incident = Some(it.next().ok_or(())?.into()),
            "--provider" if o.provider.is_none() => o.provider = Some(it.next().ok_or(())?.clone()),
            "--config" if o.config.is_none() => o.config = Some(it.next().ok_or(())?.into()),
            _ => return Err(()),
        }
    }
    o.incident = incident.ok_or(())?;
    Ok(o)
}

/// Reads at most `max` bytes of a UTF-8 file.
pub(crate) fn read_small(path: &PathBuf, max: u64, what: &str) -> Result<String, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("{what}: {}", e.kind()))?;
    let mut text = String::new();
    f.take(max + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{what}: {}", e.kind()))?;
    if text.len() as u64 > max {
        return Err(format!("{what}: larger than {max} bytes"));
    }
    Ok(text)
}

/// Runs one explain request.
///
/// What: `Err` is a usage or config error (exit 2). Otherwise a receipt: `off` and
/// `codex` return before any credential, environment or process access; other providers
/// make at most `max_calls_per_run` bounded calls under the single-flight limiter.
/// Test: `off_reads_nothing_and_spawns_nothing`, `codex_is_unavailable_without_host_access`,
/// the provider tests in src/explain/tests.rs, and `path_curl_is_never_used` (tests/explain.rs).
pub fn run(opts: &Options, host: &dyn Host, limiter: &Limiter) -> Result<Receipt, String> {
    let mut cfg = match &opts.config {
        Some(p) => config::parse(&read_small(p, 64 * 1024, "config")?)?,
        None => config::Config::default(),
    };
    if let Some(name) = &opts.provider {
        cfg.provider = Provider::parse(name).ok_or_else(|| format!("unknown provider `{name}`"))?;
    }
    if let Some(refusal) = local_build_refusal(cfg.provider) {
        return Err(refusal);
    }
    let incident = incident::parse_incident(&read_small(
        &opts.incident,
        incident::INCIDENT_MAX_BYTES,
        "incident",
    )?)?;
    let mut receipt = Receipt::new(&incident, cfg.provider);
    match cfg.provider {
        Provider::Off => return Ok(receipt),
        Provider::Codex => {
            receipt.outcome = Err(Failure::new(
                Kind::Unavailable,
                "codex headless cannot remove its shell tool, so the adapter is disabled",
            ));
            return Ok(receipt);
        }
        Provider::Bedrock if cfg.aws_chain_requested => {
            receipt.outcome = Err(Failure::new(
                Kind::Unavailable,
                config::AWS_CHAIN_UNSUPPORTED,
            ));
            return Ok(receipt);
        }
        _ => {}
    }
    let prompt = prompt::build(&incident)?;
    receipt.model = cfg.model();
    let start = Instant::now();
    let call = limiter.call(cfg.max_calls_per_run, || {
        hosted_call(&cfg, &prompt, &incident, host)
    });
    receipt.latency_ms = Some(start.elapsed().as_millis());
    match call {
        Ok(call) => {
            // #63: no home directory or user name in the receipt's host paths.
            let call = withhold::call(call, &withhold::Owner::from_host(host));
            receipt.model = call.model.or(receipt.model);
            receipt.transport = call.transport;
            receipt.managed_policy = call.policy;
            // #43: a failed call reports no usage; only a checked answer carries counts.
            if call.result.is_ok() {
                receipt.usage = call.usage;
            }
            receipt.outcome = call.result.map(Some);
        }
        Err(f) => receipt.outcome = Err(f),
    }
    Ok(receipt)
}

/// #38: first-run's one setup call through the `claude -p` adapter.
///
/// Why: the accept path must carry exactly the shown payload and keep every safeguard
/// of `explain`: managed-policy pre-flight, no tools, scrubbed environment, timeout, no
/// retry, and the call budget.
/// What: parses `config_text` (the `--config` file, already validated; `None` gives the
/// defaults) for `claude_path`, `model`, `timeout_s`, `claude_pass_env` and
/// `claude_max_budget_usd`, forces the provider to Claude Code, then runs one
/// [`claude::run`] under a fresh [`Limiter`] capped at one call. `system` goes to
/// `--system-prompt`, `user` to stdin byte for byte.
/// The call's transport, policy paths and failure detail then pass through
/// [`withhold::call`] (#63).
/// Test: `assist_yes_makes_one_call_with_the_printed_payload` (tests/first_run.rs),
/// `assist_report_withholds_home_and_user` (src/first_run/assist.rs).
#[cfg(feature = "hosted-explain")]
pub(crate) fn setup_call<T>(
    config_text: Option<&str>,
    system: &str,
    user: &str,
    host: &dyn Host,
    check: &dyn Fn(&str) -> Result<T, String>,
) -> SetupOutcome<T> {
    let mut cfg = config_text
        .and_then(|t| config::parse(t).ok())
        .unwrap_or_default();
    cfg.provider = Provider::ClaudeCode;
    let limiter = Limiter::default();
    match limiter.call(1, || claude::run(&cfg, system, user, host, check)) {
        // #63: the assist report prints this call's paths and detail; withhold the home
        // directory and user name as the explain receipt does.
        Ok(out) => SetupOutcome {
            call: withhold::call(out.call, &withhold::Owner::from_host(host)),
            ..out
        },
        // Unreachable with a fresh limiter; typed all the same.
        Err(f) => SetupOutcome {
            call: Call {
                model: None,
                transport: None,
                policy: None,
                usage: Usage::default(),
                result: Err(f),
            },
            started: false,
        },
    }
}

/// Makes the one hosted provider call.
#[cfg(feature = "hosted-explain")]
fn hosted_call(
    cfg: &config::Config,
    prompt: &prompt::Prompt,
    incident: &incident::Incident,
    host: &dyn Host,
) -> Call {
    match cfg.provider {
        Provider::ClaudeCode => claude::explain(cfg, prompt, incident, host),
        _ => http::explain(cfg, prompt, incident, host),
    }
}

/// Unreachable in the local-only build: `local_build_refusal` stops every hosted
/// provider first. Kept so `run` reads the same in both builds.
#[cfg(not(feature = "hosted-explain"))]
fn hosted_call(
    cfg: &config::Config,
    _prompt: &prompt::Prompt,
    _incident: &incident::Incident,
    _host: &dyn Host,
) -> Call {
    Call {
        model: None,
        transport: None,
        policy: None,
        usage: Usage::default(),
        result: Err(Failure::new(
            Kind::Unavailable,
            local_build_refusal(cfg.provider).unwrap_or_default(),
        )),
    }
}

/// #32: the local-only build refuses a provider that would call a hosted model.
///
/// Why: that build promises no network call except to loopback; the adapters are
/// compiled out, so a configured hosted provider is a config error, not a silent `off`.
/// What: `Some(reason)` for every provider except `off` and `codex` (which never calls
/// out) when built without `hosted-explain`; always `None` with it.
/// Test: `local_build_refuses_hosted_providers`, `local_binary_has_no_hosted_path`
/// (tests/models.rs).
fn local_build_refusal(provider: Provider) -> Option<String> {
    if cfg!(feature = "hosted-explain") || matches!(provider, Provider::Off | Provider::Codex) {
        return None;
    }
    Some(format!(
        "provider `{}` calls a hosted model, and this local-only build has no hosted \
         providers (built without the `hosted-explain` feature)",
        provider.as_str()
    ))
}

#[cfg(test)]
mod tests;
