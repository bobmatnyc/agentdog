# `agentdog account`

Reads model usage and cost from a provider account, only when an operator runs the command. Nothing in Agentdog calls it in the background.

```sh
agentdog account openrouter
agentdog account bedrock --aws-profile NAME [--since WINDOW] [--config FILE] [--json | --text]
agentdog account vertex --gcp-project ID (--gcloud-config NAME | --gcloud-account EMAIL)
                       [--since WINDOW] [--config FILE] [--json | --text]
```

`openrouter` is described in the [AI threat guide](ai-threats.md). The rest of this page covers `bedrock` and `vertex`.

`--since` takes `<N>h` or `<N>d`, from 1 hour to 31 days; the default is `24h`. Output is JSON by default. Exit code 0 means a report was printed, including one whose status is a failure. Exit code 2 means a usage or config error.

## Identity

The command uses only an identity you name, by flag or by the same key in the config file. A flag overrides the config. Agentdog never uses the shell's default identity. If the identity is incomplete, the report status is `credential_missing` and no CLI starts.

- Bedrock needs `--aws-profile`. The profile goes on every `aws` call as `--profile`.
- Vertex needs `--gcp-project` and a Google identity: `--gcloud-config` (a gcloud named configuration) or `--gcloud-account`, or both. A project alone does not choose the account, so without a named configuration or account gcloud would use its active account. Every `gcloud` call gets `--project`, `--configuration` and `--account` as named. `gcloud` and `bq` also get `CLOUDSDK_ACTIVE_CONFIG_NAME` and `CLOUDSDK_CORE_ACCOUNT` set to the named values. The report shows the configuration name, never the account email.

Each CLI runs with an empty environment. Agentdog copies back only `PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`, `USER` and `LOGNAME`, and sets `AWS_PAGER=""` and `CLOUDSDK_CORE_DISABLE_PROMPTS=1`. Agentdog never passes `AWS_PROFILE`, `AWS_DEFAULT_PROFILE`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_REGION`, an inherited `CLOUDSDK_*` variable (including `CLOUDSDK_CONFIG`) or `GOOGLE_*` to the CLI. The aws and gcloud config files are read from their default locations under `HOME`.

## Config file

The command reads only the `[account]` section and ignores other sections. The value syntax is the same as in the [explain config](explain-config.md). An unknown or repeated key is an error, and so is a value that looks like a credential.

| Key | Meaning | Default |
| --- | --- | --- |
| `aws_profile` | AWS CLI profile name | unset |
| `aws_region` | region for the CloudWatch reads | `us-east-1` |
| `gcp_project` | GCP project id | unset |
| `gcp_project_label` | label shown in the report in place of the project id | `named` |
| `gcloud_config` | gcloud named configuration to run as | unset |
| `gcloud_account` | gcloud account email to run as | unset |
| `vertex_billing_view` | BigQuery billing-export table or view, `project.dataset.view` | unset |
| `aws_path`, `gcloud_path`, `bq_path`, `curl_path` | absolute path of each tool | first absolute `PATH` entry; `curl` uses `/usr/bin/curl`, then `/bin/curl` |

```toml
[account]
aws_profile = "billing-readonly"
gcp_project = "my-project-id"
gcp_project_label = "personal"
gcloud_config = "billing-readonly"
vertex_billing_view = "my-project-id.billing_export.gcp_billing_export_v1_XXXX"
```

## What is read

All calls are read-only. A fixed allowlist is checked before each process starts. No inference call and no write API is ever made.

| Provider | Figure | Source |
| --- | --- | --- |
| Bedrock | invocations, input and output tokens per model | `aws cloudwatch list-metrics` and `get-metric-data`, namespace `AWS/Bedrock`, metrics `Invocations`, `InputTokenCount`, `OutputTokenCount`, dimension `ModelId`, statistic Sum |
| Bedrock | billed cost, before credits | `aws ce get-cost-and-usage`, region `us-east-1`, `UnblendedCost` filtered to `RECORD_TYPE = Usage` and grouped by SERVICE. Only services whose name contains "Bedrock" are kept, including Marketplace model editions. |
| Vertex | invocations and tokens per model | Cloud Monitoring `projects.timeSeries.list` for `aiplatform.googleapis.com/publisher/online_serving/model_invocation_count` and `token_count`, resource `aiplatform.googleapis.com/PublisherModel`, grouped by `model_user_id` |
| Vertex | billed cost, before credits | `bq query` (a single `SELECT`) on `vertex_billing_view`: `SUM(cost)` of rows where `service.description = 'Vertex AI'`. The `credits` column is not subtracted. Without a view the cost is `no_data`. |

`gcloud monitoring` has no verb that reads time series. Agentdog therefore gets a token with `gcloud auth print-access-token` and sends one GET through `curl`. The URL and the token go to `curl` on stdin, not on its command line. The Vertex metric names and the billing-export column names have not yet been checked against a live account.

Bedrock usage lists only models that have CloudWatch metrics from the last 14 days. At most 100 models are read. When there are more, `usage.detail` says so, for example "truncated at 100 models; 3 of 103 not read".

Vertex runs `bq` only after gcloud has issued a token for the named identity and Monitoring has not rejected it as a credential. Otherwise the cost is reported with the usage failure status and a "skipped" detail. Cost is reported per UTC calendar day: the query covers the start day through today. `provider_estimated` is `true` when Cost Explorer marks part of the amount as not final. Agentdog computes no cost of its own.

Both cost sources leave credits out: Bedrock reads usage line items only, so credits, refunds and tax are excluded, and the Vertex query does not subtract the `credits` column. The JSON therefore carries `cost.basis: "before_credits"`, and the text reads `cost 1.5 USD before credits`. When there is no cost source, `basis` is `null`. Agentdog has not yet confirmed on a live run that `bq` uses `CLOUDSDK_ACTIVE_CONFIG_NAME` and `CLOUDSDK_CORE_ACCOUNT` the way gcloud does.

## Statuses

Each figure and section carries a status. The report's top-level `status` is the most severe one.

| `status` | Meaning |
| --- | --- |
| `ok` | the provider reported a non-zero value |
| `zero` | the provider reported a value of 0 |
| `no_data` | the provider reported nothing for the window, or there is no cost source. `value` is `null` and never `0`. |
| `credential_missing` | no identity named, aws exit 253, or a missing, unknown or expired credential (for example "could not be found", "Unable to locate credentials", "Reauthentication", HTTP 401) |
| `transport_unavailable` | `aws`, `gcloud`, `bq` or `curl` not found or not startable |
| `access_denied` | AccessDenied, permission denied, or HTTP 403 |
| `cli_error` | any other CLI failure, timeout (90 s), output over 4 MiB, or unexpected output |

## Privacy

Every string taken from CLI output is cleaned before it is stored or printed:

- The named gcloud account becomes `[REDACTED:account]`, and any other email address becomes `[REDACTED:email]`.
- The named project id becomes `[REDACTED:project]`.
- A 12-digit run, such as an AWS account id, becomes `[REDACTED:account_id]`.
- Any other run of 10 or more digits, such as a GCP project number, becomes `[REDACTED:id]`. So does any number right after `project ` or `projects/`.
- Credentials are redacted.

The report names the identity only by the profile name or `gcp_project_label`.
