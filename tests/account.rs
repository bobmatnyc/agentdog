//! End-to-end tests of `agentdog account bedrock|vertex` with fake `aws`, `gcloud`, `bq`
//! and `curl` scripts. No test runs a real cloud CLI or makes a network request.
// #26: read-only Bedrock and Vertex usage and cost receipts.
// #32: `account` exists only in the cloud build; tests/models.rs covers its absence.
#![cfg(feature = "cloud-account")]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Tmp {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "agentdog-acct-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Tmp(std::fs::canonicalize(&p).unwrap())
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).unwrap_or_default()
    }

    fn script(&self, name: &str, body: &str) -> PathBuf {
        let p = self.write(name, &format!("#!/bin/sh\n{body}\n"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// PATH with the fakes first and the system tools the scripts use.
    fn path(&self) -> String {
        format!("{}:/usr/bin:/bin", self.0.display())
    }

    /// Fake CLIs that log argv and environment, then answer from files in this dir.
    /// `fail.<tool>` holds stderr to print with exit code from `code.<tool>`.
    fn fakes(&self) {
        let d = self.0.display();
        let log = |tool: &str| {
            format!(
                "printf '%s\\n' \"$@\" >> {d}/argv.{tool}; echo @@end >> {d}/argv.{tool}\n\
                 /usr/bin/env >> {d}/env.{tool}; echo @@end >> {d}/env.{tool}\n\
                 if [ -f {d}/fail.{tool} ]; then /bin/cat {d}/fail.{tool} >&2; exit $(/bin/cat {d}/code.{tool}); fi"
            )
        };
        self.script(
            "aws",
            &format!(
                "if [ \"$1\" = --version ]; then echo 'aws-cli/2.0.0-fake'; exit 0; fi\n{}\n\
                 case \"$1 $2\" in\n\
                 'cloudwatch list-metrics') /bin/cat {d}/list.json;;\n\
                 'cloudwatch get-metric-data') /bin/cat {d}/data.json;;\n\
                 'ce get-cost-and-usage') /bin/cat {d}/ce.json;;\n\
                 *) exit 99;;\nesac",
                log("aws")
            ),
        );
        self.script(
            "gcloud",
            &format!(
                "if [ \"$1\" = --version ]; then echo 'Google Cloud SDK 0.0-fake'; exit 0; fi\n{}\n\
                 echo faketokenvalue",
                log("gcloud")
            ),
        );
        self.script("bq", &format!("{}\n/bin/cat {d}/bq.json", log("bq")));
        self.script(
            "curl",
            &format!(
                "if [ \"$1\" = --version ]; then echo 'curl 0.0-fake'; exit 0; fi\n{}\n\
                 /bin/cat > {d}/stdin.now; /bin/cat {d}/stdin.now >> {d}/stdin.curl\n\
                 if /usr/bin/grep -q model_invocation_count {d}/stdin.now; then /bin/cat {d}/inv.json; \
                 else /bin/cat {d}/tok.json; fi\n\
                 printf '\\n%s' \"$(/bin/cat {d}/http.code 2>/dev/null || echo 200)\"",
                log("curl")
            ),
        );
    }

    /// An `[account]` config for Vertex naming the fake curl and bq.
    fn vertex_config(&self, extra: &str) -> PathBuf {
        let d = self.0.display();
        self.write(
            "agentdog.toml",
            &format!(
                "[account]\ngcp_project = \"{PROJECT}\"\ngcp_project_label = \"personal\"\n\
                 gcloud_config = \"ro-billing\"\n\
                 curl_path = \"{d}/curl\"\nbq_path = \"{d}/bq\"\n{extra}"
            ),
        )
    }

    /// Argv of each logged invocation of `tool`.
    fn calls(&self, tool: &str) -> Vec<Vec<String>> {
        self.read(&format!("argv.{tool}"))
            .split("@@end\n")
            .filter(|c| !c.is_empty())
            .map(|c| c.lines().map(str::to_string).collect())
            .collect()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PROJECT: &str = "demo-proj-alpha";

/// A 12-digit AWS account id assembled from parts, so none sits in the source.
fn account_id() -> String {
    ["4821", "0937", "5516"].concat()
}

/// Runs `agentdog account <args>` with only `vars` in its environment.
fn account(args: &[&str], vars: &[(&str, &str)]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_agentdog"))
        .env_clear()
        .envs(vars.iter().copied())
        .arg("account")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn json(out: &str) -> Value {
    serde_json::from_str(out).unwrap_or_else(|e| panic!("{e}: {out}"))
}

fn list_metrics(models: &[&str]) -> String {
    let rows: Vec<String> = models
        .iter()
        .flat_map(|m| {
            ["Invocations", "InputTokenCount", "OutputTokenCount"].map(|n| {
                format!(
                    r#"{{"Namespace":"AWS/Bedrock","MetricName":"{n}","Dimensions":[{{"Name":"ModelId","Value":"{m}"}}]}}"#
                )
            })
        })
        .collect();
    format!(r#"{{"Metrics":[{}]}}"#, rows.join(","))
}

fn ce(groups: &str) -> String {
    format!(r#"{{"ResultsByTime":[{{"Estimated":false,"Total":{{}},"Groups":[{groups}]}}]}}"#)
}

const BEDROCK_COST: &str = r#"{"Keys":["Amazon Bedrock"],"Metrics":{"UnblendedCost":{"Amount":"1.5","Unit":"USD"}}},
  {"Keys":["Amazon Elastic Compute Cloud - Compute"],"Metrics":{"UnblendedCost":{"Amount":"40","Unit":"USD"}}}"#;

#[test]
fn bedrock_ok_reports_usage_and_cost() {
    let t = Tmp::new("ok");
    t.fakes();
    t.write("list.json", &list_metrics(&["model-b", "model-a"]));
    t.write(
        "data.json",
        r#"{"MetricDataResults":[
          {"Id":"m0_inv","Values":[3.0,4.0]},{"Id":"m0_in","Values":[700.0]},{"Id":"m0_out","Values":[90.0]},
          {"Id":"m1_inv","Values":[1.0]},{"Id":"m1_in","Values":[10.0]},{"Id":"m1_out","Values":[5.0]}]}"#,
    );
    t.write("ce.json", &ce(BEDROCK_COST));
    let (code, out, err) = account(
        &["bedrock", "--aws-profile", "billing-ro"],
        &[("PATH", &t.path())],
    );
    assert_eq!(code, 0, "{err}");
    let v = json(&out);
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(v["identity"]["label"], "billing-ro");
    let m = &v["usage"]["models"];
    assert_eq!(m[0]["model"], "model-a");
    assert_eq!(m[0]["invocations"]["value"], 7);
    assert_eq!(m[0]["input_tokens"]["value"], 700);
    assert_eq!(m[1]["output_tokens"]["status"], "ok");
    assert_eq!(v["cost"]["amount"], 1.5);
    assert_eq!(v["cost"]["currency"], "USD");
    assert_eq!(v["cost"]["basis"], "before_credits");
    assert_eq!(v["cost"]["services"], serde_json::json!(["Amazon Bedrock"]));
    let aws = t.0.join("aws");
    assert_eq!(v["transports"][0]["path"], aws.to_str().unwrap());
    assert_eq!(v["transports"][0]["version"], "aws-cli/2.0.0-fake");
    let ce_call = &t.calls("aws")[2];
    assert!(
        ce_call.windows(2).any(|w| w
            == [
                "--filter",
                r#"{"Dimensions":{"Key":"RECORD_TYPE","Values":["Usage"]}}"#
            ]),
        "{ce_call:?}"
    );
    let (_, text, _) = account(
        &["bedrock", "--aws-profile", "billing-ro", "--text"],
        &[("PATH", &t.path())],
    );
    assert!(text.contains("cost       1.5 USD before credits"), "{text}");
    assert!(
        ce_call.windows(2).any(|w| w == ["--region", "us-east-1"]),
        "{ce_call:?}"
    );
}

#[test]
fn bedrock_no_data_is_distinct_from_zero() {
    let t = Tmp::new("nodata");
    t.fakes();
    t.write("list.json", &list_metrics(&["model-a"]));
    t.write(
        "data.json",
        r#"{"MetricDataResults":[{"Id":"m0_inv","Values":[0.0]},{"Id":"m0_in","Values":[]},{"Id":"m0_out","Values":[]}]}"#,
    );
    t.write("ce.json", &ce(""));
    let path = t.path();
    let (_, out, _) = account(&["bedrock", "--aws-profile", "dev"], &[("PATH", &path)]);
    let v = json(&out);
    let m = &v["usage"]["models"][0];
    assert_eq!(
        (&m["invocations"]["status"], &m["invocations"]["value"]),
        (&"zero".into(), &0.into())
    );
    assert_eq!(m["input_tokens"]["status"], "no_data");
    assert_eq!(m["input_tokens"]["value"], Value::Null);
    assert_eq!(v["usage"]["status"], "zero");
    assert_eq!(v["cost"]["status"], "no_data");
    assert_eq!(v["cost"]["amount"], Value::Null);
    let (_, text, _) = account(
        &["bedrock", "--aws-profile", "dev", "--text"],
        &[("PATH", &path)],
    );
    assert!(
        text.contains("invocations 0  input no_data  output no_data"),
        "{text}"
    );
    assert!(text.contains("cost       no_data"), "{text}");
    // No metrics at all: usage is no_data, never an empty zero.
    t.write("list.json", r#"{"Metrics":[]}"#);
    let (_, out, _) = account(&["bedrock", "--aws-profile", "dev"], &[("PATH", &path)]);
    assert_eq!(json(&out)["usage"]["status"], "no_data");
}

#[test]
fn no_identity_is_credential_missing_without_spawning() {
    let t = Tmp::new("noid");
    t.fakes();
    let path = t.path();
    let shell = [
        ("PATH", path.as_str()),
        ("AWS_PROFILE", "shell-default"),
        ("AWS_DEFAULT_PROFILE", "shell-default"),
        ("CLOUDSDK_CORE_PROJECT", "shell-project"),
        ("GOOGLE_CLOUD_PROJECT", "shell-project"),
    ];
    for cloud in ["bedrock", "vertex"] {
        let (code, out, _) = account(&[cloud, "--json"], &shell);
        assert_eq!(code, 0);
        let v = json(&out);
        assert_eq!(v["status"], "credential_missing", "{v}");
        assert_eq!(v["usage"]["status"], "credential_missing");
        assert_eq!(v["cost"]["status"], "credential_missing");
        assert_eq!(v["identity"], Value::Null);
        assert!(!out.contains("shell-"), "{out}");
    }
    for tool in ["aws", "gcloud", "bq", "curl"] {
        assert!(t.calls(tool).is_empty(), "{tool} was spawned");
    }
}

/// #26: a project alone does not pick the Google identity, so nothing runs.
#[test]
fn vertex_project_without_gcloud_identity_spawns_nothing() {
    let t = Tmp::new("nogid");
    t.fakes();
    let d = t.0.display();
    // A gcloud that would answer as some signed-in account if it were run.
    t.write("inv.json", "{}");
    t.write("tok.json", "{}");
    let cfg = t.write(
        "agentdog.toml",
        &format!("[account]\ngcp_project = \"{PROJECT}\"\ncurl_path = \"{d}/curl\"\n"),
    );
    let path = t.path();
    let dir = d.to_string();
    let shell = [
        ("PATH", path.as_str()),
        ("CLOUDSDK_ACTIVE_CONFIG_NAME", "signed-in"),
        ("CLOUDSDK_CORE_ACCOUNT", "someone@example.com"),
        ("CLOUDSDK_CONFIG", dir.as_str()),
    ];
    // Every variant names the fake curl, so a regression of the gate stays offline.
    let tools = t.write(
        "tools.toml",
        &format!("[account]\ncurl_path = \"{d}/curl\"\nbq_path = \"{d}/bq\"\n"),
    );
    for args in [
        vec![
            "vertex",
            "--gcp-project",
            PROJECT,
            "--config",
            tools.to_str().unwrap(),
        ],
        vec!["vertex", "--config", cfg.to_str().unwrap()],
    ] {
        let (code, out, _) = account(&args, &shell);
        assert_eq!(code, 0);
        let v = json(&out);
        assert_eq!(v["status"], "credential_missing", "{v}");
        assert!(
            v["usage"]["detail"]
                .as_str()
                .unwrap()
                .contains("--gcloud-config"),
            "{v}"
        );
        assert!(!out.contains("someone@") && !out.contains("signed-in"));
    }
    for tool in ["gcloud", "bq", "curl"] {
        assert!(t.calls(tool).is_empty(), "{tool} was spawned");
    }
    // Naming an account by flag is enough; it is bound on argv and in the env.
    let (_, out, _) = account(
        &[
            "vertex",
            "--config",
            cfg.to_str().unwrap(),
            "--gcloud-account",
            "reader@example.com",
        ],
        &shell,
    );
    assert_eq!(json(&out)["usage"]["status"], "no_data", "{out}");
    assert!(!out.contains("reader@example.com"), "{out}");
    let call = &t.calls("gcloud")[0];
    assert!(
        call.windows(2)
            .any(|w| w == ["--account", "reader@example.com"]),
        "{call:?}"
    );
    let genv = t.read("env.gcloud");
    assert!(
        genv.contains("CLOUDSDK_CORE_ACCOUNT=reader@example.com\n"),
        "{genv}"
    );
    assert!(
        !genv.contains("signed-in") && !genv.contains("CLOUDSDK_CONFIG="),
        "{genv}"
    );
}

#[test]
fn missing_cli_is_transport_unavailable() {
    let t = Tmp::new("nocli");
    let path = t.0.display().to_string();
    let (_, out, _) = account(&["bedrock", "--aws-profile", "dev"], &[("PATH", &path)]);
    let v = json(&out);
    assert_eq!(v["usage"]["status"], "transport_unavailable", "{v}");
    assert_eq!(v["cost"]["status"], "transport_unavailable");
    assert_eq!(v["cost"]["amount"], Value::Null);
    let (_, out, _) = account(
        &["vertex", "--gcp-project", PROJECT, "--gcloud-config", "ro"],
        &[("PATH", &path)],
    );
    assert_eq!(json(&out)["usage"]["status"], "transport_unavailable");
}

#[test]
fn inherited_aws_profile_is_ignored() {
    let t = Tmp::new("inherit");
    t.fakes();
    t.write("list.json", r#"{"Metrics":[]}"#);
    t.write("ce.json", &ce(""));
    let key = ["AK", "IA", "Z7Q2M4N6P8R0T1V3"].concat();
    let path = t.path();
    let shadow = t.write("shadow-config", "[default]\n");
    let shadow = shadow.to_str().unwrap();
    // #26: every inherited AWS credential or profile override is set in the parent.
    let (_, out, _) = account(
        &["bedrock", "--aws-profile", "named-ro"],
        &[
            ("PATH", &path),
            ("AWS_PROFILE", "shell-default"),
            ("AWS_DEFAULT_PROFILE", "shell-default"),
            ("AWS_ACCESS_KEY_ID", &key),
            ("AWS_SECRET_ACCESS_KEY", "plainwordsecretvalue"),
            ("AWS_SESSION_TOKEN", "plainwordsessionvalue"),
            ("AWS_CONFIG_FILE", shadow),
            ("AWS_SHARED_CREDENTIALS_FILE", shadow),
            ("AWS_REGION", "eu-west-1"),
        ],
    );
    assert_eq!(json(&out)["identity"]["label"], "named-ro");
    let calls = t.calls("aws");
    assert_eq!(calls.len(), 2);
    for c in &calls {
        assert!(
            c.windows(2).any(|w| w == ["--profile", "named-ro"]),
            "{c:?}"
        );
    }
    let env = t.read("env.aws");
    // The only AWS_ variable a child sees is the pager setting agentdog adds.
    let aws_vars: Vec<&str> = env.lines().filter(|l| l.starts_with("AWS_")).collect();
    assert_eq!(aws_vars, vec!["AWS_PAGER="; calls.len()], "{env}");
    assert!(!env.contains(&key) && !env.contains("plainword") && !env.contains(shadow));
    // Vertex: the shell's project is ignored; the named one goes on argv.
    t.write("inv.json", "{}");
    t.write("tok.json", "{}");
    let cfg = t.vertex_config("");
    let (_, out, _) = account(
        &["vertex", "--config", cfg.to_str().unwrap()],
        &[
            ("PATH", &path),
            ("CLOUDSDK_CORE_PROJECT", "shell-project"),
            ("CLOUDSDK_ACTIVE_CONFIG_NAME", "shell-config"),
            ("CLOUDSDK_CORE_ACCOUNT", "shell@example.com"),
        ],
    );
    let v = json(&out);
    assert_eq!(v["usage"]["status"], "no_data", "{out}");
    assert_eq!(
        v["identity"]["label"],
        "personal via gcloud configuration ro-billing"
    );
    let call = &t.calls("gcloud")[0];
    assert!(
        call.windows(2).any(|w| w == ["--project", PROJECT]),
        "{call:?}"
    );
    assert!(
        call.windows(2)
            .any(|w| w == ["--configuration", "ro-billing"]),
        "{call:?}"
    );
    let genv = t.read("env.gcloud");
    let cloudsdk: Vec<&str> = genv
        .lines()
        .filter(|l| l.starts_with("CLOUDSDK_"))
        .collect();
    let mut cloudsdk = cloudsdk;
    cloudsdk.sort();
    assert_eq!(
        cloudsdk,
        [
            "CLOUDSDK_ACTIVE_CONFIG_NAME=ro-billing",
            "CLOUDSDK_CORE_DISABLE_PROMPTS=1"
        ],
        "{genv}"
    );
    assert!(
        t.read("stdin.curl")
            .contains(&format!("/v3/projects/{PROJECT}/timeSeries?"))
    );
}

#[test]
fn account_and_project_ids_are_redacted() {
    let t = Tmp::new("redact");
    t.fakes();
    let acct = account_id();
    let arn = format!("arn:aws:bedrock:us-east-1:{acct}:application-inference-profile/p1");
    t.write("list.json", &list_metrics(&[&arn]));
    t.write(
        "data.json",
        r#"{"MetricDataResults":[{"Id":"m0_inv","Values":[2.0]},{"Id":"m0_in","Values":[1.0]},{"Id":"m0_out","Values":[1.0]}]}"#,
    );
    // Cost Explorer refuses: the error names the account.
    t.write(
        "fail.aws.ce",
        &format!("An error occurred (AccessDeniedException): User: arn:aws:iam::{acct}:user/x is not authorized"),
    );
    let d = t.0.display();
    t.script(
        "aws-wrap",
        &format!(
            "if [ \"$1\" = ce ]; then /bin/cat {d}/fail.aws.ce >&2; exit 254; fi\nexec {d}/aws \"$@\""
        ),
    );
    let cfg = t.write(
        "aws.toml",
        &format!("[account]\naws_path = \"{d}/aws-wrap\"\n"),
    );
    let path = t.path();
    for fmt in ["--json", "--text"] {
        let (_, out, err) = account(
            &[
                "bedrock",
                "--aws-profile",
                "dev",
                "--config",
                cfg.to_str().unwrap(),
                fmt,
            ],
            &[("PATH", &path)],
        );
        assert!(!out.contains(&acct) && !err.contains(&acct), "{out}");
        assert!(out.contains("[REDACTED:account_id]"), "{out}");
        if fmt == "--json" {
            let v = json(&out);
            assert_eq!(v["cost"]["status"], "access_denied", "{v}");
            assert_eq!(v["usage"]["status"], "ok");
        }
    }
    // Vertex: the project id in a Monitoring error body never reaches the output.
    t.write(
        "inv.json",
        &format!(r#"{{"error":{{"message":"projects/{PROJECT} denied"}}}}"#),
    );
    t.write("tok.json", "{}");
    t.write("http.code", "403");
    let cfg = t.vertex_config("");
    let (_, out, _) = account(
        &["vertex", "--config", cfg.to_str().unwrap()],
        &[("PATH", &path)],
    );
    let v = json(&out);
    assert_eq!(v["usage"]["status"], "access_denied", "{v}");
    assert_eq!(
        v["identity"]["label"],
        "personal via gcloud configuration ro-billing"
    );
    assert!(
        !out.contains(PROJECT) && out.contains("[REDACTED:project]"),
        "{out}"
    );
    assert!(!out.contains("faketokenvalue"));
}

#[test]
fn vertex_reads_usage_and_cost_only_from_named_view() {
    let t = Tmp::new("vertex");
    t.fakes();
    t.write(
        "inv.json",
        r#"{"timeSeries":[{"resource":{"labels":{"model_user_id":"gem-flash"}},"metric":{"labels":{}},
            "points":[{"value":{"int64Value":"12"}}]}]}"#,
    );
    t.write(
        "tok.json",
        r#"{"timeSeries":[
          {"resource":{"labels":{"model_user_id":"gem-flash"}},"metric":{"labels":{"type":"input"}},"points":[{"value":{"int64Value":"900"}}]},
          {"resource":{"labels":{"model_user_id":"gem-flash"}},"metric":{"labels":{"type":"output"}},"points":[{"value":{"int64Value":"0"}}]}]}"#,
    );
    let path = t.path();
    let cfg = t.vertex_config("");
    let (_, out, _) = account(
        &["vertex", "--config", cfg.to_str().unwrap()],
        &[("PATH", &path)],
    );
    let v = json(&out);
    let m = &v["usage"]["models"][0];
    assert_eq!(
        (&m["invocations"]["value"], &m["input_tokens"]["value"]),
        (&12.into(), &900.into())
    );
    assert_eq!(m["output_tokens"]["status"], "zero");
    assert_eq!(v["cost"]["status"], "no_data", "{v}");
    assert_eq!(v["cost"]["amount"], Value::Null);
    assert_eq!(v["cost"]["source"], "none");
    assert_eq!(v["cost"]["basis"], Value::Null);
    assert!(t.calls("bq").is_empty(), "bq ran without a view");
    t.write(
        "bq.json",
        r#"[{"cost":"2.25","currency":"USD","line_items":"4"}]"#,
    );
    let cfg = t.vertex_config(&format!(
        "vertex_billing_view = \"{PROJECT}.billing.vertex_v\"\n"
    ));
    let (_, out, _) = account(
        &["vertex", "--config", cfg.to_str().unwrap()],
        &[("PATH", &path)],
    );
    let v = json(&out);
    assert_eq!(v["cost"]["status"], "ok", "{v}");
    assert_eq!(v["cost"]["amount"], 2.25);
    assert_eq!(v["cost"]["source"], "bigquery_billing_export");
    assert_eq!(v["cost"]["basis"], "before_credits");
    // #26: bq gets the same named gcloud identity through the cleared environment.
    let benv = t.read("env.bq");
    assert!(
        benv.contains("CLOUDSDK_ACTIVE_CONFIG_NAME=ro-billing\n"),
        "{benv}"
    );
    assert!(t.calls("bq")[0].contains(&format!("--project_id={PROJECT}")));
    assert!(!out.contains(PROJECT), "{out}");
}

/// Every spawned CLI ran an allowlisted read verb; curl ran only the fixed GET argv.
#[test]
fn argv_uses_only_allowlisted_subcommands() {
    let t = Tmp::new("allow");
    t.fakes();
    t.write("list.json", &list_metrics(&["model-a"]));
    t.write("data.json", r#"{"MetricDataResults":[]}"#);
    t.write("ce.json", &ce(BEDROCK_COST));
    t.write("inv.json", "{}");
    t.write("tok.json", "{}");
    t.write(
        "bq.json",
        r#"[{"cost":null,"currency":null,"line_items":"0"}]"#,
    );
    let path = t.path();
    account(&["bedrock", "--aws-profile", "dev"], &[("PATH", &path)]);
    let cfg = t.vertex_config(&format!("vertex_billing_view = \"{PROJECT}.billing.v\"\n"));
    account(
        &["vertex", "--config", cfg.to_str().unwrap()],
        &[("PATH", &path)],
    );
    let allowed: [(&str, &[&str]); 5] = [
        ("aws", &["cloudwatch", "list-metrics"]),
        ("aws", &["cloudwatch", "get-metric-data"]),
        ("aws", &["ce", "get-cost-and-usage"]),
        ("gcloud", &["auth", "print-access-token"]),
        ("bq", &["query"]),
    ];
    let mut seen = 0;
    for tool in ["aws", "gcloud", "bq"] {
        for call in t.calls(tool) {
            seen += 1;
            let ok = allowed.iter().any(|(t, verb)| {
                *t == tool
                    && call.starts_with(&verb.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            });
            assert!(ok, "{tool} {call:?}");
            for word in &call {
                let w = word.to_ascii_lowercase();
                for bad in [
                    "invoke",
                    "put-",
                    "create",
                    "delete",
                    "destination_table",
                    "converse",
                ] {
                    assert!(!w.contains(bad), "{tool} {call:?}");
                }
            }
        }
    }
    assert_eq!(seen, 5, "aws x3, gcloud x1, bq x1");
    let curl = t.calls("curl");
    assert_eq!(curl.len(), 2);
    let fixed = [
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
    for c in &curl {
        assert_eq!(c, &fixed, "{c:?}");
    }
    let stdin = t.read("stdin.curl");
    for line in stdin.lines() {
        assert!(
            line.starts_with("url = \"https://monitoring.googleapis.com/v3/projects/")
                || line.starts_with("header = "),
            "unexpected curl config line {line}"
        );
    }
}

/// #26: the named gcloud account, and any other email gcloud prints, never reach output.
#[test]
fn gcloud_account_email_is_redacted() {
    let t = Tmp::new("email");
    t.fakes();
    t.write(
        "fail.gcloud",
        "ERROR: (gcloud.auth.print-access-token) Your current active account \
         [reader@example.com] does not have any valid credentials\n\
         Please run: gcloud auth login other.person@corp.example\n",
    );
    t.write("code.gcloud", "1");
    let cfg = t.vertex_config("");
    let path = t.path();
    for fmt in ["--json", "--text"] {
        let (code, out, err) = account(
            &[
                "vertex",
                "--config",
                cfg.to_str().unwrap(),
                "--gcloud-account",
                "reader@example.com",
                fmt,
            ],
            &[("PATH", &path)],
        );
        assert_eq!(code, 0, "{err}");
        for leak in ["reader@", "example.com", "other.person", "corp.example"] {
            assert!(
                !out.contains(leak) && !err.contains(leak),
                "{leak} in {out}{err}"
            );
        }
        assert!(
            out.contains("[REDACTED:account]") && out.contains("[REDACTED:email]"),
            "{out}"
        );
        if fmt == "--json" {
            assert_eq!(json(&out)["usage"]["status"], "credential_missing", "{out}");
        }
    }
}

/// #26: an 11-digit project number in a Monitoring 403 body is masked.
#[test]
fn project_number_in_error_body_is_redacted() {
    let t = Tmp::new("projnum");
    t.fakes();
    let number = ["9876", "5432", "101"].concat();
    let short = ["43", "21"].concat();
    t.write(
        "inv.json",
        &format!(
            r#"{{"error":{{"code":403,"message":"Permission denied on project {number} (projects/{short}/locations/us)"}}}}"#
        ),
    );
    t.write("tok.json", "{}");
    t.write("http.code", "403");
    let cfg = t.vertex_config("");
    let path = t.path();
    for fmt in ["--json", "--text"] {
        let (_, out, err) = account(
            &["vertex", "--config", cfg.to_str().unwrap(), fmt],
            &[("PATH", &path)],
        );
        assert!(!out.contains(&number) && !err.contains(&number), "{out}");
        assert!(!out.contains(&format!("projects/{short}")), "{out}");
        assert!(out.contains("[REDACTED:id]"), "{out}");
        if fmt == "--json" {
            assert_eq!(json(&out)["usage"]["status"], "access_denied", "{out}");
        }
    }
}

/// #26: a 1.5 MiB HTTP 502 body full of digit runs and `projects/` finishes quickly,
/// and the kept text is still redacted. Bound: the whole process within 10 s (about
/// 0.6 s alone, 3.5 s under a parallel suite), killed at the bound so a regression
/// cannot hang the suite. Masking time alone is bounded by `clean_is_linear_on_a_megabyte`.
#[test]
fn huge_error_body_is_capped_and_redacted_quickly() {
    let t = Tmp::new("bigbody");
    t.fakes();
    let number = ["9876", "5432", "101"].concat();
    let unit = format!("projects/4321 project {number} id {number} abcdef ");
    let body = format!(
        "projects/{} denied for project {number}; {}",
        ["43", "21"].concat(),
        unit.repeat((3 << 19) / unit.len() + 1)
    );
    assert!(body.len() >= 3 << 19);
    t.write("inv.json", &body);
    t.write("tok.json", "{}");
    t.write("http.code", "502");
    let cfg = t.vertex_config("");
    let path = t.path();
    let start = std::time::Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentdog"))
        .env_clear()
        .env("PATH", &path)
        .args(["account", "vertex", "--config", cfg.to_str().unwrap()])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let bound = std::time::Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > bound {
            let _ = child.kill();
            let _ = child.wait();
            panic!("agentdog account vertex still running after {bound:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let took = start.elapsed();
    let out = child.wait_with_output().unwrap();
    let out = String::from_utf8_lossy(&out.stdout).into_owned();
    eprintln!("huge_error_body run took {took:?}");
    let v = json(&out);
    assert_eq!(v["usage"]["status"], "cli_error", "{v}");
    let detail = v["usage"]["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("monitoring HTTP 502: projects/[REDACTED:id] denied"),
        "{detail}"
    );
    assert!(
        !out.contains(&number) && !out.contains("projects/4321"),
        "{out}"
    );
    assert!(detail.len() <= 300, "{}", detail.len());
}

/// #26: bq runs only after gcloud proved the named identity; otherwise billing is skipped.
#[test]
fn vertex_skips_billing_when_identity_unconfirmed() {
    let t = Tmp::new("skipbq");
    t.fakes();
    t.write(
        "bq.json",
        r#"[{"cost":"1","currency":"USD","line_items":"1"}]"#,
    );
    let view = format!("vertex_billing_view = \"{PROJECT}.billing.v\"\n");
    let path = t.path();
    // Token step refused (access_denied), then expired login (credential_missing).
    for (stderr, want) in [
        (
            "ERROR: PERMISSION_DENIED: caller lacks permission",
            "access_denied",
        ),
        ("ERROR: Reauthentication failed.", "credential_missing"),
    ] {
        t.write("fail.gcloud", stderr);
        t.write("code.gcloud", "1");
        let cfg = t.vertex_config(&view);
        let (_, out, _) = account(
            &["vertex", "--config", cfg.to_str().unwrap()],
            &[("PATH", &path)],
        );
        let v = json(&out);
        assert_eq!(v["usage"]["status"], want, "{v}");
        assert_eq!(v["cost"]["status"], want, "{v}");
        assert!(
            v["cost"]["detail"].as_str().unwrap().starts_with("skipped"),
            "{v}"
        );
        assert_eq!(v["cost"]["amount"], Value::Null);
    }
    // gcloud missing: transport_unavailable, and bq still does not run.
    // #28: PATH is the fakes dir only; ubuntu runners ship a real gcloud in /usr/bin.
    std::fs::remove_file(t.0.join("gcloud")).unwrap();
    let cfg = t.vertex_config(&view);
    let fakes_only = t.0.display().to_string();
    let (_, out, _) = account(
        &["vertex", "--config", cfg.to_str().unwrap()],
        &[("PATH", &fakes_only)],
    );
    assert_eq!(
        json(&out)["cost"]["status"],
        "transport_unavailable",
        "{out}"
    );
    assert!(
        t.calls("bq").is_empty(),
        "bq ran without a confirmed identity"
    );
}

/// #26: more than 100 models is reported, never dropped silently.
#[test]
fn bedrock_truncation_is_reported() {
    let t = Tmp::new("trunc");
    t.fakes();
    let names: Vec<String> = (0..101).map(|i| format!("model-{i:03}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    t.write("list.json", &list_metrics(&refs));
    t.write(
        "data.json",
        r#"{"MetricDataResults":[{"Id":"m0_inv","Values":[1.0]}]}"#,
    );
    t.write("ce.json", &ce(""));
    let path = t.path();
    let (_, out, _) = account(&["bedrock", "--aws-profile", "dev"], &[("PATH", &path)]);
    let v = json(&out);
    assert_eq!(v["usage"]["models"].as_array().unwrap().len(), 100);
    assert_eq!(v["usage"]["status"], "ok");
    assert_eq!(
        v["usage"]["detail"], "truncated at 100 models; 1 of 101 not read",
        "{v}"
    );
    let (_, text, _) = account(
        &["bedrock", "--aws-profile", "dev", "--text"],
        &[("PATH", &path)],
    );
    assert!(
        text.contains("usage      ok: truncated at 100 models; 1 of 101 not read"),
        "{text}"
    );
}

#[test]
fn usage_errors_exit_two_and_openrouter_is_unchanged() {
    for args in [
        &["bedrock", "--since", "1y"][..],
        &["bedrock", "--since", "5\u{e9}"],
        &["bedrock", "--gcp-project", PROJECT],
        &["vertex", "--aws-profile", "dev"],
        &["bedrock", "--aws-profile", "has space"],
        &["nimbus"],
        &["openrouter", "--json"],
    ] {
        let (code, out, _) = account(args, &[]);
        assert_eq!(code, 2, "{args:?}");
        assert!(out.is_empty());
    }
    let (code, _, err) = account(&["openrouter"], &[]);
    assert_eq!(code, 1);
    assert!(
        err.contains("AGENTDOG_OPENROUTER_ACTIVITY_KEY is missing"),
        "{err}"
    );
}
