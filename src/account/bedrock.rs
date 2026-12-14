//! Bedrock usage from CloudWatch `AWS/Bedrock` and billed cost from Cost Explorer,
//! through `aws` with an explicit `--profile`.
//!
//! What: `cloudwatch list-metrics` finds the `ModelId` values, one
//! `cloudwatch get-metric-data` sums `Invocations`, `InputTokenCount` and
//! `OutputTokenCount` per model over the window (period = window, statistic Sum), and
//! `ce get-cost-and-usage` (region us-east-1, monthly granularity, grouped by SERVICE)
//! keeps only services whose name contains "Bedrock". Metric names: AWS Bedrock runtime
//! metrics documentation.
// #26: read-only Bedrock and Vertex usage and cost receipts.

use serde_json::{Value, json};

use super::cli::{self, Exe, Ids};
use super::cloud::{Ctx, blank};
use super::report::{Fail, Figure, ModelRow, Report, Status};

const NAMESPACE: &str = "AWS/Bedrock";
/// (query id suffix, CloudWatch metric name).
const METRICS: [(&str, &str); 3] = [
    ("inv", "Invocations"),
    ("in", "InputTokenCount"),
    ("out", "OutputTokenCount"),
];
/// 100 models x 3 metrics stays under get-metric-data's 500-query limit.
const MAX_MODELS: usize = 100;
/// Cost Explorer's API endpoint region.
const CE_REGION: &str = "us-east-1";
const MAX_PAGES: usize = 10;

fn s(v: &str) -> String {
    v.to_string()
}

/// Usage and cost for `profile`.
pub fn run(ctx: &Ctx, profile: &str) -> Report {
    let mut r = blank("bedrock", ctx, "aws_cost_explorer");
    r.identity = Some(("aws_profile", ctx.ids.clean(profile)));
    r.limits = vec![
        "usage lists models with CloudWatch metrics in the last 14 days",
        "cost is billed usage before credits, by UTC calendar day, from Cost Explorer; no estimate",
    ];
    let exe = match cli::discover("aws", ctx.cfg.aws_path.as_deref()) {
        Ok(e) => e,
        Err(f) => {
            r.fail_all(&f);
            return r;
        }
    };
    r.transports.push(cli::transport(&exe, &ctx.ids));
    let common = |region: &str| {
        vec![
            s("--profile"),
            s(profile),
            s("--region"),
            s(region),
            s("--output"),
            s("json"),
            s("--cli-connect-timeout"),
            s("10"),
            s("--cli-read-timeout"),
            s("30"),
        ]
    };
    match usage(&exe, ctx, &common(&ctx.cfg.aws_region)) {
        Ok((rows, detail)) => {
            r.models = rows;
            r.settle_usage();
            r.usage_detail = detail;
        }
        Err(f) => r.fail_usage(&f),
    }
    if matches!(
        r.usage_status,
        Status::CredentialMissing | Status::TransportUnavailable
    ) {
        // The same profile would fail Cost Explorer too; skip a billed API call.
        r.cost.figure = Figure::fail(&Fail::new(r.usage_status, "skipped: usage read failed"));
        return r;
    }
    let (start, end) = ctx.days();
    r.cost.period = Some((start.clone(), end.clone()));
    match cost(&exe, &ctx.ids, &common(CE_REGION), &start, &end) {
        Ok(c) => {
            r.cost.figure = c.figure;
            r.cost.currency = c.currency;
            r.cost.services = c.services;
            r.cost.provider_estimated = Some(c.estimated);
            r.cost.basis = Some("before_credits");
        }
        Err(f) => r.cost.figure = Figure::fail(&f),
    }
    r
}

/// Rows per model, and a detail when the model list was truncated.
fn usage(exe: &Exe, ctx: &Ctx, common: &[String]) -> Result<(Vec<ModelRow>, Option<String>), Fail> {
    let mut argv = vec![
        s("cloudwatch"),
        s("list-metrics"),
        s("--namespace"),
        s(NAMESPACE),
    ];
    argv.extend_from_slice(common);
    let (models, found) = model_ids(&cli::run_ok(exe, &argv, &ctx.ids)?)
        .ok_or_else(|| Fail::new(Status::CliError, "list-metrics: unexpected output"))?;
    // #26: never drop models silently; the detail says how many were left out.
    let detail = (found > models.len()).then(|| {
        format!(
            "truncated at {MAX_MODELS} models; {} of {found} not read",
            found - models.len()
        )
    });
    if models.is_empty() {
        return Ok((Vec::new(), None));
    }
    let (start, end) = ctx.span();
    let mut argv = vec![
        s("cloudwatch"),
        s("get-metric-data"),
        s("--metric-data-queries"),
        queries(&models, ctx.window.secs).to_string(),
        s("--start-time"),
        start,
        s("--end-time"),
        end,
    ];
    argv.extend_from_slice(common);
    let out = cli::run_ok(exe, &argv, &ctx.ids)?;
    let sums = metric_values(&out)
        .ok_or_else(|| Fail::new(Status::CliError, "get-metric-data: unexpected output"))?;
    let fig = |id: String| Figure::sum(sums.get(&id).map_or(&[][..], Vec::as_slice));
    let rows = models
        .iter()
        .enumerate()
        .map(|(i, m)| ModelRow {
            model: ctx.ids.clean(m),
            invocations: fig(format!("m{i}_inv")),
            input_tokens: fig(format!("m{i}_in")),
            output_tokens: fig(format!("m{i}_out")),
        })
        .collect();
    Ok((rows, detail))
}

/// Sorted distinct `ModelId` values of the three metrics with only that dimension, cut
/// to `MAX_MODELS`, and the count found before the cut.
///
/// Test: `model_ids_keep_single_model_dimension`, `model_ids_report_truncation`.
fn model_ids(out: &str) -> Option<(Vec<String>, usize)> {
    let v: Value = serde_json::from_str(out).ok()?;
    let mut ids: Vec<String> = v["Metrics"]
        .as_array()?
        .iter()
        .filter(|m| METRICS.iter().any(|(_, n)| m["MetricName"] == *n))
        .filter_map(|m| match m["Dimensions"].as_array()?.as_slice() {
            [d] if d["Name"] == "ModelId" => d["Value"].as_str().map(str::to_string),
            _ => None,
        })
        .collect();
    ids.sort();
    ids.dedup();
    let found = ids.len();
    ids.truncate(MAX_MODELS);
    Some((ids, found))
}

/// get-metric-data queries: ids `m<i>_<inv|in|out>`, Sum over one window-long period.
fn queries(models: &[String], period: u64) -> Value {
    let q: Vec<Value> = models
        .iter()
        .enumerate()
        .flat_map(|(i, model)| {
            METRICS.iter().map(move |(suffix, name)| {
                json!({
                    "Id": format!("m{i}_{suffix}"),
                    "MetricStat": {
                        "Metric": {
                            "Namespace": NAMESPACE,
                            "MetricName": name,
                            "Dimensions": [{"Name": "ModelId", "Value": model}],
                        },
                        "Period": period,
                        "Stat": "Sum",
                    },
                    "ReturnData": true,
                })
            })
        })
        .collect();
    Value::Array(q)
}

/// Values per query id; the CLI may split one id across pages, so values append.
///
/// Test: `metric_values_keep_empty_series_distinct`.
fn metric_values(out: &str) -> Option<std::collections::HashMap<String, Vec<f64>>> {
    let v: Value = serde_json::from_str(out).ok()?;
    let mut map = std::collections::HashMap::<String, Vec<f64>>::new();
    for r in v["MetricDataResults"].as_array()? {
        let id = r["Id"].as_str()?.to_string();
        let vals = r["Values"].as_array()?;
        let entry = map.entry(id).or_default();
        for x in vals {
            entry.push(x.as_f64().filter(|f| f.is_finite() && *f >= 0.0)?);
        }
    }
    Some(map)
}

struct CostRead {
    figure: Figure,
    currency: Option<String>,
    services: Vec<String>,
    estimated: bool,
}

fn cost(exe: &Exe, ids: &Ids, common: &[String], start: &str, end: &str) -> Result<CostRead, Fail> {
    let mut acc = CostAcc::default();
    let mut token: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut argv = vec![
            s("ce"),
            s("get-cost-and-usage"),
            s("--time-period"),
            format!("Start={start},End={end}"),
            s("--granularity"),
            s("MONTHLY"),
            s("--metrics"),
            s("UnblendedCost"),
            s("--group-by"),
            s("Type=DIMENSION,Key=SERVICE"),
            // #26: usage line items only, so credits, refunds and tax are left out and
            // the figure is labelled before credits.
            s("--filter"),
            s(r#"{"Dimensions":{"Key":"RECORD_TYPE","Values":["Usage"]}}"#),
        ];
        if let Some(t) = token.take() {
            argv.extend([s("--next-page-token"), t]);
        }
        argv.extend_from_slice(common);
        let out = cli::run_ok(exe, &argv, ids)?;
        token = acc
            .page(&out, ids)
            .ok_or_else(|| Fail::new(Status::CliError, "get-cost-and-usage: unexpected output"))?;
        if token.is_none() {
            return acc.finish();
        }
    }
    Err(Fail::new(
        Status::CliError,
        "get-cost-and-usage: more than 10 pages",
    ))
}

#[derive(Default)]
struct CostAcc {
    amounts: Vec<f64>,
    currency: Option<String>,
    services: Vec<String>,
    estimated: bool,
}

impl CostAcc {
    /// Adds one page's Bedrock groups; returns the next page token.
    ///
    /// Test: `cost_keeps_bedrock_services_only`.
    fn page(&mut self, out: &str, ids: &Ids) -> Option<Option<String>> {
        let v: Value = serde_json::from_str(out).ok()?;
        for period in v["ResultsByTime"].as_array()? {
            self.estimated |= period["Estimated"].as_bool().unwrap_or(false);
            for g in period["Groups"].as_array().map_or(&[][..], Vec::as_slice) {
                let name = g["Keys"][0].as_str()?;
                if !name.to_ascii_lowercase().contains("bedrock") {
                    continue;
                }
                let m = &g["Metrics"]["UnblendedCost"];
                let amount: f64 = m["Amount"].as_str()?.parse().ok()?;
                if !amount.is_finite() {
                    return None;
                }
                let unit = ids.clean(m["Unit"].as_str()?);
                if self.currency.get_or_insert_with(|| unit.clone()) != &unit {
                    return None;
                }
                self.amounts.push(amount);
                let name = ids.clean(name);
                if !self.services.contains(&name) {
                    self.services.push(name);
                }
            }
        }
        Some(v["NextPageToken"].as_str().map(str::to_string))
    }

    fn finish(mut self) -> Result<CostRead, Fail> {
        self.services.sort();
        let figure = if self.amounts.is_empty() {
            Figure::no_data(Some("Cost Explorer returned no Bedrock service rows"))
        } else {
            Figure::sum(&self.amounts)
        };
        Ok(CostRead {
            figure,
            currency: self.currency,
            services: self.services,
            estimated: self.estimated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_ids_keep_single_model_dimension() {
        let out = r#"{"Metrics":[
          {"Namespace":"AWS/Bedrock","MetricName":"Invocations","Dimensions":[{"Name":"ModelId","Value":"b-model"}]},
          {"Namespace":"AWS/Bedrock","MetricName":"InputTokenCount","Dimensions":[{"Name":"ModelId","Value":"a-model"}]},
          {"Namespace":"AWS/Bedrock","MetricName":"Invocations","Dimensions":[{"Name":"ModelId","Value":"b-model"}]},
          {"Namespace":"AWS/Bedrock","MetricName":"InvocationLatency","Dimensions":[{"Name":"ModelId","Value":"c-model"}]},
          {"Namespace":"AWS/Bedrock","MetricName":"Invocations","Dimensions":[]}]}"#;
        assert_eq!(
            model_ids(out).unwrap(),
            (vec![s("a-model"), s("b-model")], 2)
        );
        assert_eq!(model_ids(r#"{"Metrics":[]}"#).unwrap(), (Vec::new(), 0));
    }

    #[test]
    fn model_ids_report_truncation() {
        let rows: Vec<String> = (0..105)
            .map(|i| format!(r#"{{"MetricName":"Invocations","Dimensions":[{{"Name":"ModelId","Value":"m{i:03}"}}]}}"#))
            .collect();
        let (ids, found) = model_ids(&format!(r#"{{"Metrics":[{}]}}"#, rows.join(","))).unwrap();
        assert_eq!((ids.len(), found), (MAX_MODELS, 105));
        assert!(model_ids("not json").is_none());
    }

    #[test]
    fn metric_values_keep_empty_series_distinct() {
        let out = r#"{"MetricDataResults":[
          {"Id":"m0_inv","Values":[2.0,3.0]},{"Id":"m0_in","Values":[]},
          {"Id":"m0_out","Values":[0.0]},{"Id":"m0_inv","Values":[1.0]}]}"#;
        let m = metric_values(out).unwrap();
        assert_eq!(Figure::sum(&m["m0_inv"]).value, Some(6.0));
        assert_eq!(Figure::sum(&m["m0_in"]).status, Status::NoData);
        assert_eq!(Figure::sum(&m["m0_out"]).status, Status::Zero);
        assert_eq!(queries(&["x".into()], 3600).as_array().unwrap().len(), 3);
    }

    #[test]
    fn cost_keeps_bedrock_services_only() {
        let page = r#"{"ResultsByTime":[{"Estimated":true,"Groups":[
          {"Keys":["Amazon Bedrock"],"Metrics":{"UnblendedCost":{"Amount":"1.25","Unit":"USD"}}},
          {"Keys":["Claude (Amazon Bedrock Edition)"],"Metrics":{"UnblendedCost":{"Amount":"0.75","Unit":"USD"}}},
          {"Keys":["Amazon Simple Storage Service"],"Metrics":{"UnblendedCost":{"Amount":"9","Unit":"USD"}}}]}],
          "NextPageToken":"t2"}"#;
        let mut acc = CostAcc::default();
        assert_eq!(
            acc.page(page, &Ids::default()).unwrap().as_deref(),
            Some("t2")
        );
        let c = acc.finish().unwrap();
        assert_eq!((c.figure.status, c.figure.value), (Status::Ok, Some(2.0)));
        assert_eq!(c.services.len(), 2);
        assert!(c.estimated);
        let mut none = CostAcc::default();
        none.page(r#"{"ResultsByTime":[{"Groups":[]}]}"#, &Ids::default())
            .unwrap();
        assert_eq!(none.finish().unwrap().figure.status, Status::NoData);
    }
}
