# `agentdog collect`

`agentdog collect` reads host metrics every 5 s, counts the requests of the local agent clients, and serves both on this host's loopback address. It runs in the foreground until SIGTERM or SIGINT, as a process of its own: `agentdog run` and its watchdog do not depend on it. It starts no child process, writes no file and has no settings file.

```sh
agentdog collect [--port N]    # default 18463
```

Exit codes: 0 after SIGTERM or SIGINT, 1 when the port is taken (no other port is tried), 2 for a usage error.

After a start, the first interval is complete after 5 s. The last 2 minutes are kept in memory. After a restart every counter begins at 0 with a new start time; use logged while it was stopped is not counted.

## Who can read it

The listener is on `127.0.0.1` only, so every user of this host can read it and no other host can. It answers `GET` only, and only when `Host` names a loopback address, so a web page that points its own name here gets 403. No answer holds a prompt, a response, a path, a session or request id, a process id or a remote address. `/v1/sample` holds the first part of the host's name, so that a reader can check which host answered.

From another machine, read it through ssh, at most once a minute. `-C` compresses the answer:

```sh
ssh -C HOST curl -sS --max-time 5 http://127.0.0.1:18463/v1/sample
```

## `/v1/sample`

The last 60 s as up to 12 points of 5 s, in one compact JSON object. This is a reading with 2 of the 12 points, on 2 cores:

```json
{
  "now": 86400.123,
  "age": 1.502,
  "host": "example",
  "history": {
    "time": [-5, 0],
    "cpu": [11.5, 12.25],
    "gpu": [3, null],
    "ram": [61.07, 61.1],
    "rx": [1204.8, 980],
    "tx": [310.4, 295.2],
    "read": [0, 40960],
    "write": [8192, 16384],
    "tokens_in": [0, 2400],
    "tokens_out": [0, 61.6]
  },
  "core_history": [[12, 11], [14.5, 10]],
  "core_load": [14.5, 10],
  "cores": 2,
  "cpu": 12.25,
  "ram": 61.1,
  "gpu": null,
  "available": 13366000000,
  "capacity": 34359738368,
  "free": 210000000000,
  "disk_percent": 57.42,
  "apps": [["browser", 14.2], ["not visible to this user", 6.1]],
  "app_trends": {"browser": [[-5, 12.8], [0, 14.2]], "not visible to this user": [[-5, 5.9], [0, 6.1]]},
  "app_peaks": {"browser": 14.2, "not visible to this user": 6.1},
  "ai_events": [[86400.123, "Claude", 12000, 308]],
  "model_receipts": [[86400.123, "Claude", 12000, 308, "example-model", 11000, 900]],
  "sources": ["Claude"],
  "events": [],
  "flags": [],
  "baseline_ready": true,
  "loaded_models": null
}
```

- `now` is the end of the newest interval, in seconds since boot with sleep included. `age` is how old that is. The times in `history` and `app_trends` are relative to `now`; those in `ai_events` and `model_receipts` are on its scale.
- `cpu`, `ram`, `gpu` and `disk_percent` are percent. An app's CPU is percent of one core. `rx`, `tx`, `read`, `write` are bytes per second, and `tokens_in`, `tokens_out` tokens per second. `available`, `capacity` and `free` are bytes.
- Numbers have at most two decimals, times up to three. A value above 0 reads at least 0.01. Bytes and tokens in counts are whole.
- `apps` has the 5 largest programs and one entry `not visible to this user`: the host's CPU less that of every process this user may read. It also holds processes that began or ended within the interval.
- `model_receipts` has one row per request of the last 2 minutes, at most 256: time, client, input, output, model, cache read, cache write. Its time is that of the log record. A request without a token count is not in the list: this format has no null there. `agentdog_gen_ai_requests_without_usage_total` counts it.
- `ai_events` has the input and output tokens of each interval and client. Use that is found late is added to the interval of its record, here and in `tokens_in` and `tokens_out`, as long as that interval is kept. It gives no peak in the present.
- `tokens_in` and `tokens_out` are `null` for an interval in which use can have been missed, and for one with a request that did not give its use. `agentdog_metric_state` gives the reason; see [Inference](#inference).
- `null` in a series, or for `gpu`, is a value that could not be read, never a 0.

When a value that a reader needs cannot be read, the answer is 503 with its name and the reason, here on a host whose memory counters fail:

```text
{"error":"unavailable","field":"ram","reason":"read_error"}
```

The field `history` has the reason `starting` before the first complete interval and `stale` when the newest one is older than 15 s.

## What is not measured

A value that is not there is `unsupported`, `permission_denied` or `read_error`, never 0. On `/metrics` it can also be `starting`, before there is a first value, or `stale`: when the newest look at the host is older than 15 s, the page gives no value except the start time and the sample's age. `agentdog_metric_state` on `/metrics` gives the present state of each family.

| Value | macOS | Linux |
| --- | --- | --- |
| GPU use | measured where the driver reports it | unsupported |
| CPU of other users' processes | in `not visible to this user` | measured, unless `/proc` hides them |
| Network and disk bytes | hardware links and disk drivers | hardware devices; unsupported in a container without one |
| Request duration | unsupported: the logs have none | the same |
| API errors, Claude | counted where the log marks them | the same |
| API errors, Codex | unsupported: the log marks none | the same |
| Models loaded in a local server | not asked | the same |

What is counted, and how:

- **CPU:** time waiting for I/O counts as idle. Ticks of 32 bits (macOS) may wrap.
- **Network:** only hardware links, so that a byte through a bridge or tunnel counts once and loopback does not count: on macOS the interfaces `en0`, `en1` and so on, on Linux those with a device behind them.
- **Disks:** on Linux whole hardware disks, without partitions, loop, RAID and mapper devices. On macOS every disk driver; a mounted disk image is one too, so its bytes also count on the disk that holds it.
- **Main volume:** `/` on Linux and `/System/Volumes/Data` on macOS, with all volumes that share its space.
- **Resets:** when a counter goes back, or a device comes or goes, that interval has no rate, and the device adds nothing to the total. An interval with a sleep in it has no point.

## Inference

Requests come from the logs that [`agentdog models`](models.md) reads, with the same record rules. At the start only the sizes of the logs changed in the last day are noted. New lines count from then on, once per request although the logs repeat it, and a record older than the start is a copy and does not count.

The newest 8,192 requests are remembered, to tell a copy in a resumed session's new file from a new request. A record that is no newer than the newest forgotten one and is not remembered can be a copy: it is not counted, but shown in `agentdog_collector_log_requests_too_old_total`.

A folder that cannot be listed, or a log that cannot be read, is tried again and counted in `agentdog_collector_log_read_errors_total`. What was read of a file stays known. A file is forgotten after two sweeps in a row that listed its folder and did not find it, so while its folder fails, it is not.

How soon a change shows:

| Change | Shows within | In a large tree |
| --- | --- | --- |
| New lines in one of the 256 logs that grew last | 5 s | the same |
| New log in a folder that is new or changed in the last day | 15 s | the same up to 12,000 such folders |
| New log in another folder | 15 s up to 3,000 folders | 5 s more per 1,000 folders: 60 s for 12,000 |
| New lines in another log | 60 s up to about 12,000 folder entries | 1 min more per 12,000 entries |

A new log changes its folder's modification time, so one call per folder finds it. New lines in an old log do not, so only a sweep through all folders finds them. The work per tick has a bound, which keeps the cost of a large tree low and makes the sweep longer.

While use can be missed, `tokens_in` and `tokens_out` are `null`, also when this lasts, and the request, token and error families have one of these states. Their values are still given; they are a lower bound.

| State | Reason |
| --- | --- |
| `searching` | The first search for the logs is not over. |
| `behind` | A folder or an old log waits longer than 15 s or 60 s for its look, or new lines wait to be read. In a tree above the sizes in the table this is the normal state. |
| `unreadable` | A folder or a log cannot be read. |
| `limit` | More than 250,000 logs changed since the day before the start, or there are more than 60,000 folders. |

The folders come from `CLAUDE_CONFIG_DIR`, `CODEX_HOME` and `HOME`. A service that launchd or systemd starts does not see what a shell profile sets, so set the first two in the service's own definition if you use them.

- Input tokens include those read from and written to the cache, for both clients.
- The Claude log names no provider. It is `aws.bedrock` or `gcp.vertex_ai` where the message id says so, else `anthropic`.
- Codex names its provider and model at the start of a session or turn. In a session that was open before the start, the provider is `unknown`, and the model is until the next turn.
- An older Codex version logs only a running total. There, each increase counts as one request, known by its time and total.
- A model name that is a path, an address or a cloud resource name is `other`. So is a `.gguf` file, and a provider that the user named. Of a fine-tuned model only `ft:` and the base model are left.
- A line over 1 MiB is passed over and counted. At most 4 MiB are read every 5 s; `agentdog_collector_log_bytes_behind` shows what is left for the next interval.

## `/metrics`

Prometheus text format 0.0.4. Names follow the OpenTelemetry semantic conventions (system v1.46.0, generative AI v0.1.0) where they have one; the others begin with `agentdog_`. Counters run from `process_start_time_seconds` and are exact.

```yaml
scrape_configs:
  - job_name: agentdog
    scrape_interval: 60s
    static_configs:
      - targets: ["127.0.0.1:18463"]
```

One line for load, memory and disk (the last two as a share of 1):

```sh
curl -sS --max-time 5 http://127.0.0.1:18463/metrics | awk '/^(agentdog_system_load_average_1m|agentdog_system_memory_utilization_ratio|system_filesystem_utilization_ratio) / {printf "%s=%.2f ", $1, $2} END {print ""}'
```

| Family | Labels |
| --- | --- |
| `process_start_time_seconds` | |
| `system_cpu_time_seconds_total` | `cpu_logical_number` (the first 256), `cpu_mode` |
| `agentdog_system_cpu_utilization_ratio` | |
| `system_cpu_logical_count` | |
| `agentdog_system_load_average_1m` | |
| `agentdog_system_load_average_5m` | |
| `agentdog_system_load_average_15m` | |
| `system_memory_limit_bytes` | |
| `agentdog_system_memory_available_bytes` | |
| `agentdog_system_memory_utilization_ratio` | |
| `system_filesystem_usage_bytes` | `system_filesystem_state` |
| `system_filesystem_utilization_ratio` | |
| `system_disk_io_bytes_total` | `disk_io_direction` |
| `system_network_io_bytes_total` | `network_io_direction` |
| `system_uptime_seconds` | |
| `hw_gpu_utilization_ratio` | |
| `agentdog_app_cpu_utilization_ratio` | `process_executable_name`: the 20 largest, `all others`, `not visible to this user` |
| `agentdog_gen_ai_requests_total` | `agentdog_client`, `gen_ai_provider_name`, `gen_ai_request_model` (at most 64 sets, then `other`) |
| `agentdog_gen_ai_requests_without_usage_total` | the same |
| `gen_ai_client_inference_usage_input_tokens_total` | the same |
| `gen_ai_client_inference_usage_output_tokens_total` | the same |
| `agentdog_gen_ai_cache_read_input_tokens_total` | the same |
| `agentdog_gen_ai_cache_creation_input_tokens_total` | the same |
| `agentdog_gen_ai_errors_total` | `agentdog_client`, `error_type` from a fixed list |
| `gen_ai_client_inference_duration_seconds` | always unsupported |
| `agentdog_inference_source_state` | `agentdog_client`, `state` |
| `agentdog_collector_sample_age_seconds` | |
| `agentdog_collector_log_bytes_behind` | |
| `agentdog_collector_log_search_complete` | |
| `agentdog_collector_intervals_dropped_total` | |
| `agentdog_collector_log_lines_skipped_total` | |
| `agentdog_collector_log_files_skipped_total` | |
| `agentdog_collector_log_read_errors_total` | |
| `agentdog_collector_log_requests_too_old_total` | |
| `agentdog_collector_log_calls_total` | `call`: `stat` or `list` |

`agentdog_metric_state` has one line per family above, with the labels `metric` and `state`. A family that cannot be read has only that line; the one exception is a lower bound, as said under [Inference](#inference). A token family has no line for a model whose requests never gave that count.
