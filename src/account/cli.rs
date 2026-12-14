//! Read-only cloud CLI runner: tool discovery, the subcommand allowlist, a cleared
//! environment, bounded output, error mapping and id redaction.
//!
//! Why: the cloud CLIs pick an identity from the shell (`AWS_PROFILE`, access keys,
//! `CLOUDSDK_CORE_PROJECT`) and can call write APIs. Every spawn here passes the
//! allowlist, gets an empty environment rebuilt from `KEEP_ENV`, and names its identity
//! on argv. Every string taken from CLI output is cleaned before it is stored or printed.
// #26: read-only Bedrock and Vertex usage and cost receipts.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::report::{Fail, Status, Transport};
use crate::explain::{ChildError, run_bounded, scrub};

/// Read-only verbs each tool may run, as the leading argv words. See #26.
pub const ALLOWED: [(&str, &[&str]); 8] = [
    ("aws", &["cloudwatch", "list-metrics"]),
    ("aws", &["cloudwatch", "get-metric-data"]),
    ("aws", &["ce", "get-cost-and-usage"]),
    ("aws", &["--version"]),
    ("gcloud", &["auth", "print-access-token"]),
    ("gcloud", &["--version"]),
    ("bq", &["query"]),
    ("curl", &["--version"]),
];

/// The only argv `curl` gets for a fetch: GET, https only, request read from stdin.
pub const CURL_FETCH: [&str; 15] = [
    "--disable",
    "--config",
    "-",
    "--proto",
    "=https",
    "--silent",
    "--show-error",
    "--globoff",
    "--tlsv1.2",
    "--max-time",
    "30",
    "--max-filesize",
    "4194304",
    "--write-out",
    "\\n%{http_code}",
];

/// `bq` flags that would write a table; refused even under `query`.
const BQ_WRITE_FLAGS: [&str; 4] = [
    "--destination_table",
    "--replace",
    "--append_table",
    "--dry_run=false",
];

/// Variables copied from agentdog's environment into the child; nothing else passes.
pub const KEEP_ENV: [&str; 7] = [
    "PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "USER", "LOGNAME",
];
/// Fixed settings: no pager, no interactive prompt.
const SET_ENV: [(&str, &str); 2] = [("AWS_PAGER", ""), ("CLOUDSDK_CORE_DISABLE_PROMPTS", "1")];

const OUTPUT_MAX: usize = 4 * 1024 * 1024;

/// True when `argv` for `tool` starts with an allowlisted verb and writes nothing.
///
/// Test: `allowlist_admits_read_verbs_only`, `argv_uses_only_allowlisted_subcommands`
/// (tests/account.rs).
pub fn allowed(tool: &str, argv: &[String]) -> bool {
    if tool == "curl" && argv.iter().map(String::as_str).eq(CURL_FETCH) {
        return true;
    }
    if tool == "bq"
        && argv
            .iter()
            .any(|a| BQ_WRITE_FLAGS.iter().any(|w| a.starts_with(w)))
    {
        return false;
    }
    ALLOWED.iter().any(|(t, verb)| {
        *t == tool
            && argv.len() >= verb.len()
            && argv.iter().zip(verb.iter()).all(|(a, v)| a == v)
            && (verb[0] != "--version" || argv.len() == 1)
    })
}

/// Removes account and project ids from CLI text. See #26.
#[derive(Debug, Clone, Default)]
pub struct Ids {
    /// The named GCP project id, removed wherever it appears.
    pub project: Option<String>,
    /// The named gcloud account email, removed wherever it appears.
    pub account: Option<String>,
    /// A credential read from a CLI, removed wherever it appears.
    pub secret: Option<String>,
}

impl Ids {
    /// Named account and project, email addresses and long digit runs replaced,
    /// credentials redacted, length capped.
    ///
    /// What: the account goes first, then every email (so a service-account address
    /// holding the project id goes whole), then the project id, then digit ids.
    /// Test: `clean_removes_account_and_project_ids`, `gcloud_account_email_is_redacted`,
    /// `project_number_in_error_body_is_redacted` (tests/account.rs).
    pub fn clean(&self, text: &str) -> String {
        // #26: cap first, so a multi-MiB error body costs at most 4 KiB of work.
        let mut s = cap(text);
        // #26: gcloud echoes the account in credential errors.
        if let Some(a) = self.account.as_deref().filter(|a| !a.is_empty()) {
            s = s.replace(a, "[REDACTED:account]");
        }
        s = mask_emails(&s);
        if let Some(p) = self.project.as_deref().filter(|p| !p.is_empty()) {
            s = s.replace(p, "[REDACTED:project]");
        }
        scrub(&mask_account_ids(&s), self.secret.as_deref())
    }
}

/// Most bytes of CLI text kept for cleaning; the receipt keeps 300 of them.
const CLEAN_MAX: usize = 4096;

/// The first `CLEAN_MAX` bytes of `text`, cut on a char boundary, with a marker when cut.
///
/// Test: `clean_is_linear_on_a_megabyte`.
fn cap(text: &str) -> String {
    if text.len() <= CLEAN_MAX {
        return text.to_string();
    }
    let mut cut = CLEAN_MAX;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}\u{2026}[truncated]", &text[..cut])
}

/// True when `out` ends with `suffix`, ASCII case-insensitively; no allocation.
fn ends_with_ci(out: &str, suffix: &[u8]) -> bool {
    let b = out.as_bytes();
    b.len() >= suffix.len() && b[b.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Replaces every `local@domain.tld` address with `[REDACTED:email]`. See #26.
fn mask_emails(s: &str) -> String {
    let b = s.as_bytes();
    let local = |c: u8| c.is_ascii_alphanumeric() || b"._%+-".contains(&c);
    let domain = |c: u8| c.is_ascii_alphanumeric() || b".-".contains(&c);
    let mut out = String::with_capacity(s.len());
    let mut done = 0;
    for (at, _) in s.match_indices('@') {
        if at < done {
            continue;
        }
        let start = b[done..at]
            .iter()
            .rposition(|&c| !local(c))
            .map_or(done, |p| done + p + 1);
        let end = at + 1 + b[at + 1..].iter().take_while(|&&c| domain(c)).count();
        let host = s[at + 1..end].trim_end_matches('.');
        if start < at && host.contains('.') && !host.starts_with('.') {
            out.push_str(&s[done..start]);
            out.push_str("[REDACTED:email]");
            done = at + 1 + host.len();
        }
    }
    out.push_str(&s[done..]);
    out
}

/// Masks digit ids: a 12-digit run (an AWS account id) as `account_id`, any other run of
/// 10 or more digits (a GCP project number), and any number right after `project ` or
/// `projects/`, as `id`. See #26.
fn mask_account_ids(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut digits = String::new();
    // #26: linear: the look-behind reads a fixed-size tail, only when digits are pending.
    let flush = |digits: &mut String, out: &mut String| {
        if digits.is_empty() {
            return;
        }
        let after_project = ends_with_ci(out, b"project ") || ends_with_ci(out, b"projects/");
        if digits.len() == 12 {
            out.push_str("[REDACTED:account_id]");
        } else if digits.len() >= 10 || after_project {
            out.push_str("[REDACTED:id]");
        } else {
            out.push_str(digits);
        }
        digits.clear();
    };
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
        } else {
            flush(&mut digits, &mut out);
            out.push(c);
        }
    }
    flush(&mut digits, &mut out);
    out
}

fn executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Identity-binding variables a reader may set on a child; nothing else is added. See #26.
pub const BOUND_ENV: [&str; 2] = ["CLOUDSDK_ACTIVE_CONFIG_NAME", "CLOUDSDK_CORE_ACCOUNT"];

/// A resolved CLI and the identity variables bound to every run of it.
#[derive(Debug, Clone)]
pub struct Exe {
    pub tool: &'static str,
    pub path: PathBuf,
    /// Set after the cleared environment; names must be in [`BOUND_ENV`].
    pub env: Vec<(&'static str, String)>,
}

/// `configured`, else the first absolute `PATH` entry holding `tool`; canonicalized.
///
/// What: a missing or non-executable tool is `transport_unavailable`.
pub fn discover(tool: &'static str, configured: Option<&Path>) -> Result<Exe, Fail> {
    let found = match configured {
        Some(p) => executable(p).then(|| p.to_path_buf()),
        None => std::env::var("PATH").ok().and_then(|path| {
            path.split(':')
                .filter(|d| d.starts_with('/'))
                .map(|d| Path::new(d).join(tool))
                .find(|p| executable(p))
        }),
    };
    let path = found
        .and_then(|p| std::fs::canonicalize(p).ok())
        .ok_or_else(|| {
            let how = if configured.is_some() {
                format!("configured {tool}_path is not an executable file")
            } else {
                format!("{tool} not found on PATH (set {tool}_path)")
            };
            Fail::new(Status::TransportUnavailable, how)
        })?;
    Ok(Exe {
        tool,
        path,
        env: Vec::new(),
    })
}

/// Bounded output of one finished CLI run.
pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Runs `exe` with `argv` after the allowlist check, in a cleared environment.
///
/// Test: `inherited_aws_profile_is_ignored`, `missing_cli_is_transport_unavailable`
/// (tests/account.rs).
pub fn run(exe: &Exe, argv: &[String], stdin: &[u8]) -> Result<Output, Fail> {
    if !allowed(exe.tool, argv) {
        return Err(Fail::new(
            Status::CliError,
            format!("{} argv is not on the read-only allowlist", exe.tool),
        ));
    }
    let mut cmd = Command::new(&exe.path);
    cmd.args(argv).env_clear();
    for name in KEEP_ENV {
        if let Some(v) = std::env::var_os(name) {
            cmd.env(name, v);
        }
    }
    cmd.envs(SET_ENV);
    for (name, value) in &exe.env {
        if !BOUND_ENV.contains(name) {
            return Err(Fail::new(
                Status::CliError,
                format!("{name} is not a bound variable"),
            ));
        }
        cmd.env(name, value);
    }
    let done = run_bounded(cmd, stdin, Duration::from_secs(90), OUTPUT_MAX).map_err(|e| {
        let (status, detail) = match e {
            ChildError::Spawn(k) => (Status::TransportUnavailable, format!("cannot start: {k}")),
            ChildError::Timeout => (Status::CliError, "timed out after 90 s".to_string()),
            ChildError::OutputTooLarge => (Status::CliError, "output over 4 MiB".to_string()),
            ChildError::Stopped => (Status::CliError, "stopped".to_string()),
        };
        Fail::new(status, format!("{}: {detail}", exe.tool))
    })?;
    Ok(Output {
        code: done.code,
        stdout: String::from_utf8_lossy(&done.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&done.stderr).into_owned(),
    })
}

/// Runs and requires exit 0; any other exit is mapped by [`classify`].
pub fn run_ok(exe: &Exe, argv: &[String], ids: &Ids) -> Result<String, Fail> {
    let out = run(exe, argv, b"")?;
    if out.code == Some(0) {
        Ok(out.stdout)
    } else {
        Err(classify(exe.tool, out.code, &out.stderr, ids))
    }
}

/// Maps a failed run to a status from the CLIs' documented exit codes and messages.
///
/// What: aws exit 253 (configuration or credential problem) and missing, expired or
/// unknown credentials are `credential_missing`; AccessDenied and permission errors are
/// `access_denied`; anything else is `cli_error`. The detail is the cleaned stderr.
/// Test: `classify_maps_documented_patterns`.
pub fn classify(tool: &str, code: Option<i32>, stderr: &str, ids: &Ids) -> Fail {
    const MISSING: [&str; 14] = [
        "does not have any valid credentials",
        "could not be found",
        "unable to locate credentials",
        "error loading sso token",
        "token has expired",
        "expiredtoken",
        "refresh failed",
        "invalidclienttokenid",
        "unrecognizedclientexception",
        "reauthentication",
        "no active account",
        "do not currently have an active account",
        "gcloud auth login",
        "could not automatically determine credentials",
    ];
    const DENIED: [&str; 5] = [
        "accessdenied",
        "access denied",
        "unauthorizedoperation",
        "permission_denied",
        "permission denied",
    ];
    let lower = stderr.to_ascii_lowercase();
    let status =
        if (tool == "aws" && code == Some(253)) || MISSING.iter().any(|m| lower.contains(m)) {
            Status::CredentialMissing
        } else if DENIED.iter().any(|m| lower.contains(m)) {
            Status::AccessDenied
        } else {
            Status::CliError
        };
    let code = code.map_or("signal".to_string(), |c| c.to_string());
    Fail::new(
        status,
        ids.clean(&format!("{tool} exit {code}: {}", stderr.trim())),
    )
}

/// Path and first version line of `exe`, cleaned; `None` when it prints none.
pub fn transport(exe: &Exe, ids: &Ids) -> Transport {
    let argv = ["--version".to_string()];
    let version = run(exe, &argv, b"").ok().and_then(|o| {
        let text = if o.stdout.trim().is_empty() {
            o.stderr
        } else {
            o.stdout
        };
        text.lines()
            .next()
            .map(|l| ids.clean(l))
            .filter(|l| !l.is_empty())
    });
    Transport {
        tool: exe.tool,
        // The resolved local path is agentdog's own lookup, not CLI output.
        path: exe.path.to_string_lossy().into_owned(),
        version,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn allowlist_admits_read_verbs_only() {
        let ok: [(&str, &[&str]); 7] = [
            ("aws", &["cloudwatch", "list-metrics", "--profile", "p"]),
            ("aws", &["cloudwatch", "get-metric-data", "--region", "r"]),
            ("aws", &["ce", "get-cost-and-usage"]),
            ("gcloud", &["auth", "print-access-token", "--project", "p"]),
            ("bq", &["query", "--use_legacy_sql=false", "SELECT 1"]),
            ("aws", &["--version"]),
            ("curl", &CURL_FETCH),
        ];
        for (tool, words) in ok {
            assert!(allowed(tool, &argv(words)), "{tool} {words:?}");
        }
        let refused: [(&str, &[&str]); 10] = [
            ("aws", &["cloudwatch", "put-metric-data"]),
            ("aws", &["bedrock-runtime", "invoke-model"]),
            ("aws", &["ce", "create-anomaly-monitor"]),
            ("aws", &["s3", "rm"]),
            ("aws", &["--version", "cloudwatch"]),
            ("gcloud", &["auth", "login"]),
            ("gcloud", &["ai", "endpoints", "predict"]),
            ("bq", &["query", "--destination_table=d.t", "SELECT 1"]),
            ("bq", &["rm", "d.t"]),
            ("curl", &["--data", "x", "https://example.invalid"]),
        ];
        for (tool, words) in refused {
            assert!(!allowed(tool, &argv(words)), "{tool} {words:?}");
        }
    }

    #[test]
    fn clean_removes_account_and_project_ids() {
        let account = ["4821", "0937", "5516"].concat();
        let ids = Ids {
            project: Some("demo-proj-alpha".into()),
            account: Some("reader@example.com".into()),
            secret: Some("tok-value".into()),
        };
        let text = format!(
            "arn:aws:bedrock:us-east-1:{account}:inference-profile/x in demo-proj-alpha tok-value 1234567890123 \
             [reader@example.com] sa@demo-proj-alpha.iam.gserviceaccount.com Project 7 projects/42 v1.2.3456"
        );
        let clean = ids.clean(&text);
        assert!(!clean.contains(&account) && !clean.contains("demo-proj-alpha"));
        assert!(!clean.contains("tok-value"), "{clean}");
        assert!(clean.contains("[REDACTED:account_id]") && clean.contains("[REDACTED:project]"));
        assert!(
            !clean.contains("1234567890123") && !clean.contains("42"),
            "{clean}"
        );
        assert!(
            !clean.contains('@') && clean.contains("[REDACTED:account]"),
            "{clean}"
        );
        assert!(
            !clean.contains("demo-proj") && !clean.contains("Project 7"),
            "{clean}"
        );
        assert!(clean.ends_with("v1.2.3456"), "short numbers stay: {clean}");
        assert_eq!(
            mask_emails("a@b, x@@y, @z.com, me@host.io."),
            "a@b, x@@y, @z.com, [REDACTED:email]."
        );
    }

    /// #26: one MiB of digits and `projects/` runs cleans in well under a second, and
    /// the masking pass alone is linear on the full MiB.
    #[test]
    fn clean_is_linear_on_a_megabyte() {
        let unit = "projects/1234 Project 99 id 98765432101 x ";
        let big = unit.repeat((1 << 20) / unit.len() + 1);
        assert!(big.len() >= 1 << 20);
        let ids = Ids {
            project: Some("demo-proj-alpha".into()),
            ..Ids::default()
        };
        let start = std::time::Instant::now();
        let clean = ids.clean(&big);
        let took = start.elapsed();
        assert!(
            took < std::time::Duration::from_secs(1),
            "clean took {took:?}"
        );
        assert!(
            clean.starts_with("projects/[REDACTED:id] Project [REDACTED:id] id [REDACTED:id]"),
            "{clean}"
        );
        let start = std::time::Instant::now();
        let masked = mask_account_ids(&big);
        let took = start.elapsed();
        assert!(
            took < std::time::Duration::from_secs(1),
            "mask took {took:?}"
        );
        assert!(!masked.contains("1234") && !masked.contains("98765432101"));
        let capped = cap(&"\u{e9}".repeat(3000));
        assert!(capped.ends_with("\u{2026}[truncated]") && capped.len() <= CLEAN_MAX + 16);
    }

    #[test]
    fn classify_maps_documented_patterns() {
        let ids = Ids::default();
        let cases = [
            ("aws", Some(253), "anything", Status::CredentialMissing),
            (
                "aws",
                Some(255),
                "The config profile (x) could not be found",
                Status::CredentialMissing,
            ),
            (
                "aws",
                Some(254),
                "An error occurred (AccessDeniedException) when calling",
                Status::AccessDenied,
            ),
            ("aws", Some(254), "ThrottlingException", Status::CliError),
            (
                "gcloud",
                Some(1),
                "ERROR: Reauthentication failed.",
                Status::CredentialMissing,
            ),
            ("bq", Some(1), "Access Denied: Table", Status::AccessDenied),
            ("gcloud", None, "", Status::CliError),
        ];
        for (tool, code, stderr, want) in cases {
            assert_eq!(classify(tool, code, stderr, &ids).status, want, "{stderr}");
        }
    }
}
