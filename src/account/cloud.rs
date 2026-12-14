//! `agentdog account bedrock|vertex`: arguments, the `[account]` config section, the
//! time window and the explicit-identity check that runs before any CLI.
//!
//! Why: usage and cost must come from an account the operator named, never from the
//! shell's default profile or project. With no identity named the command reports
//! `credential_missing` and starts no process. Docs: docs/agent/account.md.
// #26: read-only Bedrock and Vertex usage and cost receipts.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use super::cli::Ids;
use super::report::{Cost, Fail, Figure, Report, Status};
use super::{bedrock, vertex};
use crate::explain::{Val, abs_path, parse_value, read_small, string, strip_comment};
use crate::redact::redact;
use crate::time::rfc3339;

/// A cloud with a usage reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cloud {
    Bedrock,
    Vertex,
}

/// Parsed `account bedrock|vertex` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub cloud: Cloud,
    pub since: Window,
    pub text: bool,
    pub aws_profile: Option<String>,
    pub gcp_project: Option<String>,
    pub gcloud_config: Option<String>,
    pub gcloud_account: Option<String>,
    pub config: Option<PathBuf>,
}

/// A look-back window such as `24h` or `7d`, 1 hour to 31 days.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    pub label: String,
    pub secs: u64,
}

impl Window {
    /// Parses `<N>h` or `<N>d`.
    ///
    /// Test: `window_parses_hours_and_days`.
    pub fn parse(s: &str) -> Option<Window> {
        // #26: strip_suffix, not a byte split, so a multibyte last char is an error.
        let (n, unit) = match (s.strip_suffix('h'), s.strip_suffix('d')) {
            (Some(n), _) => (n, 3600u64),
            (_, Some(n)) => (n, 86_400u64),
            _ => return None,
        };
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let secs = n.parse::<u64>().ok()?.checked_mul(unit)?;
        (3600..=31 * 86_400).contains(&secs).then(|| Window {
            label: s.to_string(),
            secs,
        })
    }
}

impl Default for Window {
    fn default() -> Window {
        Window {
            label: "24h".into(),
            secs: 86_400,
        }
    }
}

/// Parses arguments after `account bedrock|vertex`; `Err` is a usage error.
pub fn parse(cloud: Cloud, args: &[String]) -> Result<Options, ()> {
    let mut o = Options {
        cloud,
        since: Window::default(),
        text: false,
        aws_profile: None,
        gcp_project: None,
        gcloud_config: None,
        gcloud_account: None,
        config: None,
    };
    let mut since = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut next = || it.next().cloned().ok_or(());
        match a.as_str() {
            "--json" => o.text = false,
            "--text" => o.text = true,
            "--since" if !since => {
                o.since = Window::parse(&next()?).ok_or(())?;
                since = true;
            }
            "--aws-profile" if o.aws_profile.is_none() && cloud == Cloud::Bedrock => {
                o.aws_profile = Some(next()?).filter(|p| profile_ok(p));
                o.aws_profile.as_ref().ok_or(())?;
            }
            "--gcp-project" if o.gcp_project.is_none() && cloud == Cloud::Vertex => {
                o.gcp_project = Some(next()?).filter(|p| project_ok(p));
                o.gcp_project.as_ref().ok_or(())?;
            }
            // #26: the gcloud identity is named too, never taken from the active config.
            "--gcloud-config" if o.gcloud_config.is_none() && cloud == Cloud::Vertex => {
                o.gcloud_config = Some(next()?).filter(|p| config_name_ok(p));
                o.gcloud_config.as_ref().ok_or(())?;
            }
            "--gcloud-account" if o.gcloud_account.is_none() && cloud == Cloud::Vertex => {
                o.gcloud_account = Some(next()?).filter(|p| account_ok(p));
                o.gcloud_account.as_ref().ok_or(())?;
            }
            "--config" if o.config.is_none() => o.config = Some(next()?.into()),
            _ => return Err(()),
        }
    }
    Ok(o)
}

/// AWS profile names: 1-64 of `[A-Za-z0-9._+@-]`.
fn profile_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+@-".contains(&b))
}

/// GCP project ids: 6-63 of `[a-z0-9-.:]`, starting with a letter.
fn project_ok(s: &str) -> bool {
    (6..=63).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.:".contains(&b))
}

/// gcloud configuration names: 1-64 of `[a-z0-9-]`, starting with a letter.
fn config_name_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// gcloud account emails, user or service account: 3-254 plain characters with one `@`.
fn account_ok(s: &str) -> bool {
    (3..=254).contains(&s.len())
        && s.bytes().filter(|&b| b == b'@').count() == 1
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._%+-@".contains(&b))
}

/// The named Google identity: a project plus a gcloud configuration and/or account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gcp {
    pub project: String,
    pub config: Option<String>,
    pub account: Option<String>,
}

/// The `[account]` section of an agentdog config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub aws_profile: Option<String>,
    pub aws_region: String,
    pub gcp_project: Option<String>,
    pub gcp_project_label: Option<String>,
    pub gcloud_config: Option<String>,
    pub gcloud_account: Option<String>,
    pub vertex_billing_view: Option<String>,
    pub aws_path: Option<PathBuf>,
    pub gcloud_path: Option<PathBuf>,
    pub bq_path: Option<PathBuf>,
    pub curl_path: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            aws_profile: None,
            aws_region: "us-east-1".into(),
            gcp_project: None,
            gcp_project_label: None,
            gcloud_config: None,
            gcloud_account: None,
            vertex_billing_view: None,
            aws_path: None,
            gcloud_path: None,
            bq_path: None,
            curl_path: None,
        }
    }
}

/// BigQuery `project.dataset.view` with plain name characters only.
fn view_ok(s: &str) -> bool {
    s.split('.').count() == 3
        && s.split('.').all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

/// Parses the `[account]` section; other sections are skipped.
///
/// What: same value syntax as the explain config. An unknown or repeated key in
/// `[account]`, a malformed value, or a credential-shaped value is an error.
/// Test: `config_reads_account_section_only`, `config_rejects_bad_values`.
pub fn parse_config(text: &str) -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut seen: Vec<String> = Vec::new();
    let mut inside = false;
    for (n, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        let at = |m: String| format!("config line {}: {m}", n + 1);
        if line.starts_with('[') {
            inside = line == "[account]";
            continue;
        }
        if line.is_empty() || !inside {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| at("expected `key = value`".into()))?;
        let key = key.trim();
        let v = parse_value(value).ok_or_else(|| at(format!("{key}: malformed value")))?;
        if seen.iter().any(|k| k == key) {
            return Err(at(format!("{key}: repeated")));
        }
        seen.push(key.to_string());
        if matches!(&v, Val::Str(s) if !redact(s).1.is_empty()) {
            return Err(at(format!("{key}: value looks like a credential")));
        }
        let checked = |ok: fn(&str) -> bool, what: &str| -> Result<String, String> {
            let s = string(key, &v).map_err(at)?;
            ok(&s)
                .then_some(s)
                .ok_or_else(|| at(format!("{key}: expected {what}")))
        };
        match key {
            "aws_profile" => cfg.aws_profile = Some(checked(profile_ok, "a profile name")?),
            "aws_region" => {
                cfg.aws_region = checked(
                    |s| {
                        s.len() <= 32
                            && s.bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    },
                    "an AWS region like us-east-1",
                )?;
            }
            "gcloud_config" => {
                cfg.gcloud_config = Some(checked(config_name_ok, "a gcloud configuration name")?);
            }
            "gcloud_account" => {
                cfg.gcloud_account = Some(checked(account_ok, "a gcloud account email")?);
            }
            "gcp_project" => cfg.gcp_project = Some(checked(project_ok, "a project id")?),
            "gcp_project_label" => {
                cfg.gcp_project_label = Some(checked(profile_ok, "a short label")?);
            }
            "vertex_billing_view" => {
                cfg.vertex_billing_view = Some(checked(view_ok, "project.dataset.view")?);
            }
            "aws_path" => cfg.aws_path = Some(abs_path(key, &v).map_err(at)?),
            "gcloud_path" => cfg.gcloud_path = Some(abs_path(key, &v).map_err(at)?),
            "bq_path" => cfg.bq_path = Some(abs_path(key, &v).map_err(at)?),
            "curl_path" => cfg.curl_path = Some(abs_path(key, &v).map_err(at)?),
            _ => return Err(at(format!("unknown key `{key}`"))),
        }
    }
    Ok(cfg)
}

/// What a provider reader needs.
pub struct Ctx<'a> {
    pub cfg: &'a Config,
    pub window: &'a Window,
    pub now: SystemTime,
    pub ids: Ids,
}

impl Ctx<'_> {
    /// RFC 3339 start and end of the usage window.
    pub fn span(&self) -> (String, String) {
        let start = self.now - Duration::from_secs(self.window.secs);
        (rfc3339(start), rfc3339(self.now))
    }

    /// `[start, end)` calendar dates (UTC) covering the window, for day-granular cost.
    pub fn days(&self) -> (String, String) {
        let start = self.now - Duration::from_secs(self.window.secs);
        let end = self.now + Duration::from_secs(86_400);
        (
            rfc3339(start)[..10].to_string(),
            rfc3339(end)[..10].to_string(),
        )
    }
}

/// An empty report for `provider`, before any reading.
pub fn blank(provider: &'static str, ctx: &Ctx, cost_source: &'static str) -> Report {
    let (start, end) = ctx.span();
    Report {
        provider,
        identity: None,
        since: ctx.window.label.clone(),
        start,
        end,
        transports: Vec::new(),
        usage_status: Status::NoData,
        usage_detail: None,
        models: Vec::new(),
        cost: Cost {
            figure: Figure::no_data(None),
            currency: None,
            source: cost_source,
            services: Vec::new(),
            period: None,
            provider_estimated: None,
            basis: None,
        },
        limits: Vec::new(),
    }
}

/// Runs one `account bedrock|vertex` request.
///
/// What: `Err` is a usage or config error (exit 2). The identity comes from the flag,
/// else the config; with none, the report is `credential_missing` and no process starts.
/// Test: `no_identity_is_credential_missing_without_spawning` (tests/account.rs).
pub fn run(opts: &Options) -> Result<Report, String> {
    let cfg = match &opts.config {
        Some(p) => parse_config(&read_small(p, 64 * 1024, "config")?)?,
        None => Config::default(),
    };
    let mut ctx = Ctx {
        cfg: &cfg,
        window: &opts.since,
        now: SystemTime::now(),
        ids: Ids::default(),
    };
    let missing = |what: &str| {
        Fail::new(
            Status::CredentialMissing,
            format!(
                "no {what} named; pass --{} or set it in [account]",
                what.replace('_', "-")
            ),
        )
    };
    Ok(match opts.cloud {
        Cloud::Bedrock => match opts.aws_profile.clone().or_else(|| cfg.aws_profile.clone()) {
            Some(profile) => bedrock::run(&ctx, &profile),
            None => {
                let mut r = blank("bedrock", &ctx, "aws_cost_explorer");
                r.fail_all(&missing("aws_profile"));
                r
            }
        },
        Cloud::Vertex => {
            let project = opts.gcp_project.clone().or_else(|| cfg.gcp_project.clone());
            let config = opts
                .gcloud_config
                .clone()
                .or_else(|| cfg.gcloud_config.clone());
            let account = opts
                .gcloud_account
                .clone()
                .or_else(|| cfg.gcloud_account.clone());
            match project {
                // #26: a project alone does not pick the Google identity; gcloud would use
                // its active account. Both a project and a gcloud config or account are
                // required before any process starts.
                Some(project) if config.is_some() || account.is_some() => {
                    ctx.ids.project = Some(project.clone());
                    ctx.ids.account = account.clone();
                    vertex::run(
                        &ctx,
                        &Gcp {
                            project,
                            config,
                            account,
                        },
                    )
                }
                found => {
                    let mut r = blank("vertex", &ctx, "none");
                    r.fail_all(&if found.is_none() {
                        missing("gcp_project")
                    } else {
                        Fail::new(
                            Status::CredentialMissing,
                            "no gcloud identity named; pass --gcloud-config or \
                             --gcloud-account, or set gcloud_config or gcloud_account",
                        )
                    });
                    r
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_parses_hours_and_days() {
        assert_eq!(Window::parse("24h").unwrap().secs, 86_400);
        assert_eq!(Window::parse("7d").unwrap().secs, 7 * 86_400);
        assert_eq!(Window::parse("31d").unwrap().secs, 31 * 86_400);
        for bad in [
            "", "h", "0h", "32d", "-1h", "+2h", "1w", "1.5h", "24", "5\u{e9}", "\u{e9}h",
        ] {
            assert_eq!(Window::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn parse_accepts_identity_flags_per_cloud() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let o = parse(
            Cloud::Bedrock,
            &s(&["--aws-profile", "dev", "--since", "7d", "--text"]),
        )
        .unwrap();
        assert_eq!(o.aws_profile.as_deref(), Some("dev"));
        assert!(o.text && o.since.secs == 7 * 86_400);
        assert!(parse(Cloud::Bedrock, &s(&["--gcp-project", "proj-one"])).is_err());
        assert!(parse(Cloud::Vertex, &s(&["--aws-profile", "dev"])).is_err());
        let v = parse(
            Cloud::Vertex,
            &s(&[
                "--gcloud-config",
                "ro-billing",
                "--gcloud-account",
                "me@example.com",
            ]),
        )
        .unwrap();
        assert_eq!(v.gcloud_config.as_deref(), Some("ro-billing"));
        assert!(parse(Cloud::Bedrock, &s(&["--gcloud-config", "ro"])).is_err());
        assert!(parse(Cloud::Vertex, &s(&["--gcloud-account", "no-at-sign"])).is_err());
        assert!(parse(Cloud::Vertex, &s(&["--gcloud-config", "Bad Name"])).is_err());
        assert!(parse(Cloud::Vertex, &s(&["--gcp-project", "Bad Id"])).is_err());
        assert!(parse(Cloud::Bedrock, &s(&["--since", "1y"])).is_err());
        assert!(parse(Cloud::Bedrock, &s(&["--aws-profile"])).is_err());
    }

    #[test]
    fn config_reads_account_section_only() {
        let text = "[explain]\nprovider = \"off\"\nmodel = \"x\"\n\n[account]\n\
                    aws_profile = \"billing-ro\"\naws_region = \"us-west-2\"\n\
                    gcp_project = \"proj-one\"\ngcp_project_label = \"personal\"\n\
                    vertex_billing_view = \"proj-one.billing.vertex_v\"\n\
                    aws_path = \"/opt/aws\"\n";
        let cfg = parse_config(text).unwrap();
        assert_eq!(cfg.aws_profile.as_deref(), Some("billing-ro"));
        assert_eq!(cfg.aws_region, "us-west-2");
        assert_eq!(cfg.gcp_project_label.as_deref(), Some("personal"));
        assert_eq!(
            cfg.vertex_billing_view.as_deref(),
            Some("proj-one.billing.vertex_v")
        );
        assert_eq!(cfg.aws_path, Some(PathBuf::from("/opt/aws")));
        assert_eq!(
            parse_config("aws_profile = \"x\"\n").unwrap(),
            Config::default()
        );
    }

    #[test]
    fn config_rejects_bad_values() {
        let secret = ["AK", "IA", "Z7Q2M4N6P8R0T1V3"].concat();
        for bad in [
            "[account]\nfoo = \"x\"".to_string(),
            "[account]\naws_profile = \"a\"\naws_profile = \"b\"".to_string(),
            "[account]\naws_profile = \"has space\"".to_string(),
            "[account]\nvertex_billing_view = \"a.b\"".to_string(),
            "[account]\nvertex_billing_view = \"a.b.c`; DROP\"".to_string(),
            "[account]\naws_path = \"aws\"".to_string(),
            format!("[account]\naws_profile = \"{secret}\""),
        ] {
            assert!(parse_config(&bad).is_err(), "accepted: {bad}");
        }
    }
}
