//! Vertex AI usage from Cloud Monitoring publisher-model metrics, and cost only from a
//! named BigQuery billing-export view.
//!
//! Why: `gcloud monitoring` has no time-series read verb, so the Monitoring API
//! `projects.timeSeries.list` (a GET) is read with the system `curl`, using a token
//! from `gcloud auth print-access-token`. The token and the URL, which holds the project
//! id, travel on curl's stdin, never on argv. Without `vertex_billing_view` the cost is
//! `no_data`: there is no estimate.
// #26: read-only Bedrock and Vertex usage and cost receipts.

use std::collections::BTreeMap;

use serde_json::Value;

use super::cli::{self, CURL_FETCH, Exe, Ids};
use super::cloud::{Ctx, Gcp, blank};
use super::report::{Fail, Figure, ModelRow, Report, Status};
use crate::explain::{SYSTEM_CURL, discover_curl};

// #26: NEEDS VERIFICATION on the first live run. Names from the Google Cloud metrics
// list (aiplatform): metric types under `publisher/online_serving/`, monitored resource
// `aiplatform.googleapis.com/PublisherModel` with resource label `model_user_id`, and
// the token metric's `type` label holding `input` / `output`.
const INVOCATIONS: &str =
    "aiplatform.googleapis.com/publisher/online_serving/model_invocation_count";
const TOKENS: &str = "aiplatform.googleapis.com/publisher/online_serving/token_count";
const RESOURCE: &str = "aiplatform.googleapis.com/PublisherModel";
const MODEL_LABEL: &str = "model_user_id";
const MONITORING: &str = "https://monitoring.googleapis.com/v3/projects/";
// #26: NEEDS VERIFICATION: standard billing export columns and the service description.
const VERTEX_SERVICE: &str = "Vertex AI";
const MAX_PAGES: usize = 10;

fn s(v: &str) -> String {
    v.to_string()
}

/// Binds the named gcloud configuration and/or account to every run of `exe`, so the
/// active gcloud config is never used. `bq` reads the same variables. See #26.
// #26: NEEDS VERIFICATION on the first live run that `bq` honours
// CLOUDSDK_ACTIVE_CONFIG_NAME / CLOUDSDK_CORE_ACCOUNT as gcloud does.
fn bind(mut exe: Exe, gcp: &Gcp) -> Exe {
    if let Some(c) = &gcp.config {
        exe.env.push(("CLOUDSDK_ACTIVE_CONFIG_NAME", c.clone()));
    }
    if let Some(a) = &gcp.account {
        exe.env.push(("CLOUDSDK_CORE_ACCOUNT", a.clone()));
    }
    exe
}

/// `--configuration` / `--account` flags for gcloud.
fn identity_flags(gcp: &Gcp) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(c) = &gcp.config {
        v.extend([s("--configuration"), c.clone()]);
    }
    if let Some(a) = &gcp.account {
        v.extend([s("--account"), a.clone()]);
    }
    v
}

/// Usage and cost for the named project and gcloud identity.
pub fn run(ctx: &Ctx, gcp: &Gcp) -> Report {
    let source = if ctx.cfg.vertex_billing_view.is_some() {
        "bigquery_billing_export"
    } else {
        "none"
    };
    let mut r = blank("vertex", ctx, source);
    let label = ctx.cfg.gcp_project_label.clone();
    let label = label.unwrap_or_else(|| s("named"));
    let how = match &gcp.config {
        Some(c) => format!("gcloud configuration {c}"),
        None => s("named gcloud account"),
    };
    r.identity = Some(("gcp_project", ctx.ids.clean(&format!("{label} via {how}"))));
    r.limits = vec![
        "metric names need verification on the first live run",
        "cost is read only from a configured billing-export view; no estimate",
    ];
    let mut ids = ctx.ids.clone();
    let mut authed = false;
    match usage(ctx, gcp, &mut ids, &mut r, &mut authed) {
        Ok(rows) => {
            r.models = rows;
            r.settle_usage();
        }
        Err(f) => r.fail_usage(&f),
    }
    r.cost.figure = match &ctx.cfg.vertex_billing_view {
        None => Figure::no_data(Some("no vertex_billing_view configured")),
        // #26: bq's identity binding is unverified, so bq runs only after gcloud proved
        // the named identity by issuing a token that Monitoring accepted.
        Some(_) if !authed || r.usage_status == Status::CredentialMissing => {
            let status = if r.usage_status == Status::NoData {
                Status::CliError
            } else {
                r.usage_status
            };
            Figure::fail(&Fail::new(
                status,
                "skipped: the named gcloud identity was not confirmed",
            ))
        }
        Some(view) => match billed(ctx, gcp, view, &ids, &mut r) {
            Ok((fig, currency)) => {
                r.cost.currency = currency;
                r.cost.basis = Some("before_credits");
                fig
            }
            Err(f) => Figure::fail(&f),
        },
    };
    r
}

fn usage(
    ctx: &Ctx,
    gcp: &Gcp,
    ids: &mut Ids,
    r: &mut Report,
    authed: &mut bool,
) -> Result<Vec<ModelRow>, Fail> {
    let project = gcp.project.as_str();
    let gcloud = bind(
        cli::discover("gcloud", ctx.cfg.gcloud_path.as_deref())?,
        gcp,
    );
    r.transports.push(cli::transport(&gcloud, ids));
    let curl = match &ctx.cfg.curl_path {
        Some(p) => cli::discover("curl", Some(p))?,
        None => Exe {
            tool: "curl",
            path: discover_curl(None, &SYSTEM_CURL)
                .map_err(|f| Fail::new(Status::TransportUnavailable, f.detail))?,
            env: Vec::new(),
        },
    };
    r.transports.push(cli::transport(&curl, ids));
    let mut argv = vec![
        s("auth"),
        s("print-access-token"),
        s("--project"),
        s(project),
        s("--quiet"),
    ];
    argv.extend(identity_flags(gcp));
    let token = cli::run_ok(&gcloud, &argv, ids)?.trim().to_string();
    let token_ok = !token.is_empty()
        && token.len() <= 4096
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-~+/=".contains(&b));
    if !token_ok {
        return Err(Fail::new(
            Status::CliError,
            "gcloud printed no usable access token",
        ));
    }
    ids.secret = Some(token.clone());
    *authed = true;
    let inv = series(
        ctx,
        project,
        &token,
        &curl,
        ids,
        INVOCATIONS,
        &[MODEL_LABEL],
    )?;
    let tok = series(
        ctx,
        project,
        &token,
        &curl,
        ids,
        TOKENS,
        &[MODEL_LABEL, "type"],
    )?;
    let mut models: Vec<&String> = inv.keys().chain(tok.keys()).map(|(m, _)| m).collect();
    models.sort();
    models.dedup();
    let fig = |map: &BTreeMap<(String, String), Vec<f64>>, m: &str, t: &str| {
        Figure::sum(
            map.get(&(m.to_string(), t.to_string()))
                .map_or(&[][..], Vec::as_slice),
        )
    };
    Ok(models
        .into_iter()
        .map(|m| ModelRow {
            model: m.clone(),
            invocations: fig(&inv, m, ""),
            input_tokens: fig(&tok, m, "input"),
            output_tokens: fig(&tok, m, "output"),
        })
        .collect())
}

/// Percent-encodes a query parameter value.
fn enc(v: &str) -> String {
    v.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Reads one metric, summed per model (and per `type` label when grouped by it).
fn series(
    ctx: &Ctx,
    project: &str,
    token: &str,
    curl: &Exe,
    ids: &Ids,
    metric: &str,
    group: &[&str],
) -> Result<BTreeMap<(String, String), Vec<f64>>, Fail> {
    let (start, end) = ctx.span();
    let filter = format!("metric.type=\"{metric}\" AND resource.type=\"{RESOURCE}\"");
    let fields: Vec<String> = group
        .iter()
        .map(|g| {
            if *g == MODEL_LABEL {
                format!("resource.labels.{g}")
            } else {
                format!("metric.labels.{g}")
            }
        })
        .collect();
    let mut query = format!(
        "filter={}&interval.startTime={}&interval.endTime={}&aggregation.alignmentPeriod={}s\
         &aggregation.perSeriesAligner=ALIGN_SUM&aggregation.crossSeriesReducer=REDUCE_SUM",
        enc(&filter),
        enc(&start),
        enc(&end),
        ctx.window.secs
    );
    for f in &fields {
        query += &format!("&aggregation.groupByFields={}", enc(f));
    }
    let mut out = BTreeMap::new();
    let mut page: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut url = format!("{MONITORING}{project}/timeSeries?{query}");
        if let Some(p) = page.take() {
            url += &format!("&pageToken={}", enc(&p));
        }
        let body = fetch(curl, &url, token, project, ids)?;
        page = add_series(&body, &mut out, ids)
            .ok_or_else(|| Fail::new(Status::CliError, "monitoring: unexpected response"))?;
        if page.is_none() {
            return Ok(out);
        }
    }
    Err(Fail::new(
        Status::CliError,
        "monitoring: more than 10 pages",
    ))
}

/// One GET through curl; the request is a curl config on stdin.
fn fetch(curl: &Exe, url: &str, token: &str, project: &str, ids: &Ids) -> Result<String, Fail> {
    // Every value here was validated to plain characters, so no quoting is needed.
    let config = format!(
        "url = \"{url}\"\nheader = \"Authorization: Bearer {token}\"\n\
         header = \"x-goog-user-project: {project}\"\n"
    );
    let argv: Vec<String> = CURL_FETCH.iter().map(|a| s(a)).collect();
    let out = cli::run(curl, &argv, config.as_bytes())?;
    if out.code != Some(0) {
        return Err(Fail::new(
            Status::CliError,
            ids.clean(&format!("curl exit {:?}: {}", out.code, out.stderr.trim())),
        ));
    }
    let split = out
        .stdout
        .rfind('\n')
        .ok_or_else(|| Fail::new(Status::CliError, "monitoring: no HTTP status"))?;
    let (body, code) = (&out.stdout[..split], &out.stdout[split + 1..]);
    let status = match code {
        "200" => return Ok(body.to_string()),
        "401" => Status::CredentialMissing,
        "403" => Status::AccessDenied,
        _ => Status::CliError,
    };
    Err(Fail::new(
        status,
        ids.clean(&format!("monitoring HTTP {code}: {body}")),
    ))
}

/// Adds a page's points keyed by (model, type label); returns the next page token.
///
/// Test: `series_sum_points_per_model_and_type`.
fn add_series(
    body: &str,
    out: &mut BTreeMap<(String, String), Vec<f64>>,
    ids: &Ids,
) -> Option<Option<String>> {
    let v: Value = serde_json::from_str(body).ok()?;
    let empty = Vec::new();
    for ts in v["timeSeries"].as_array().unwrap_or(&empty) {
        let model = ids.clean(ts["resource"]["labels"][MODEL_LABEL].as_str()?);
        let kind = ts["metric"]["labels"]["type"].as_str().unwrap_or("");
        let entry = out.entry((model, ids.clean(kind))).or_default();
        for p in ts["points"].as_array()? {
            let val = &p["value"];
            let n = match (&val["int64Value"], &val["doubleValue"]) {
                (Value::String(i), _) => i.parse::<f64>().ok()?,
                (_, d) => d.as_f64()?,
            };
            if !n.is_finite() || n < 0.0 {
                return None;
            }
            entry.push(n);
        }
    }
    let token = v["nextPageToken"].as_str().filter(|t| !t.is_empty());
    Some(token.map(str::to_string))
}

/// Sums Vertex AI cost from the billing-export view with one read-only `bq query`.
fn billed(
    ctx: &Ctx,
    gcp: &Gcp,
    view: &str,
    ids: &Ids,
    r: &mut Report,
) -> Result<(Figure, Option<String>), Fail> {
    let project = gcp.project.as_str();
    let bq = bind(cli::discover("bq", ctx.cfg.bq_path.as_deref())?, gcp);
    r.transports.push(super::report::Transport {
        tool: "bq",
        path: bq.path.to_string_lossy().into_owned(),
        version: None,
    });
    let (start, end) = ctx.span();
    let sql = format!(
        "SELECT SUM(cost) AS cost, ANY_VALUE(currency) AS currency, COUNT(*) AS line_items \
         FROM `{view}` WHERE service.description = '{VERTEX_SERVICE}' \
         AND usage_start_time >= TIMESTAMP('{start}') AND usage_start_time < TIMESTAMP('{end}')"
    );
    r.cost.period = Some((start, end));
    let argv = vec![
        s("query"),
        s("--headless"),
        s("--quiet"),
        s("--format=json"),
        s("--use_legacy_sql=false"),
        s("--max_rows=10"),
        format!("--project_id={project}"),
        sql,
    ];
    let out = cli::run_ok(&bq, &argv, ids)?;
    billing_row(&out, ids).ok_or_else(|| Fail::new(Status::CliError, "bq: unexpected output"))
}

/// Reads `[{"cost":..,"currency":..,"line_items":..}]`; no line items is `no_data`.
///
/// Test: `billing_row_separates_no_data_from_zero`.
fn billing_row(out: &str, ids: &Ids) -> Option<(Figure, Option<String>)> {
    let v: Value = serde_json::from_str(&out[out.find('[')?..]).ok()?;
    let row = v.as_array()?.first()?;
    let num = |x: &Value| match x {
        Value::String(s) => s.parse::<f64>().ok(),
        x => x.as_f64(),
    };
    if num(&row["line_items"])? == 0.0 || row["cost"].is_null() {
        return Some((Figure::no_data(Some("no Vertex AI rows in the view")), None));
    }
    let cost = num(&row["cost"]).filter(|c| c.is_finite())?;
    Some((
        Figure::sum(&[cost]),
        row["currency"].as_str().map(|c| ids.clean(c)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn series_sum_points_per_model_and_type() {
        let body = r#"{"timeSeries":[
          {"metric":{"labels":{"type":"input"}},"resource":{"labels":{"model_user_id":"gem-a"}},
           "points":[{"value":{"int64Value":"40"}},{"value":{"int64Value":"2"}}]},
          {"metric":{"labels":{"type":"output"}},"resource":{"labels":{"model_user_id":"gem-a"}},
           "points":[{"value":{"int64Value":"0"}}]}],"nextPageToken":"p2"}"#;
        let mut out = BTreeMap::new();
        let next = add_series(body, &mut out, &Ids::default()).unwrap();
        assert_eq!(next.as_deref(), Some("p2"));
        let key = |t: &str| (s("gem-a"), s(t));
        assert_eq!(Figure::sum(&out[&key("input")]).value, Some(42.0));
        assert_eq!(Figure::sum(&out[&key("output")]).status, Status::Zero);
        let mut none = BTreeMap::new();
        assert_eq!(add_series("{}", &mut none, &Ids::default()), Some(None));
        assert!(none.is_empty());
    }

    #[test]
    fn billing_row_separates_no_data_from_zero() {
        let ids = Ids::default();
        let ok = billing_row(
            r#"[{"cost":"1.5","currency":"USD","line_items":"3"}]"#,
            &ids,
        );
        assert_eq!(ok.as_ref().unwrap().0.value, Some(1.5));
        let zero = billing_row(r#"[{"cost":"0","currency":"USD","line_items":"2"}]"#, &ids);
        assert_eq!(zero.unwrap().0.status, Status::Zero);
        let none = billing_row(r#"[{"cost":null,"currency":null,"line_items":"0"}]"#, &ids);
        assert_eq!(none.unwrap().0.status, Status::NoData);
        assert!(billing_row("garbage", &ids).is_none());
    }

    #[test]
    fn enc_escapes_reserved_bytes() {
        assert_eq!(enc("a b=\"c\"/"), "a%20b%3D%22c%22%2F");
    }
}
