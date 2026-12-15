# `agentdog explain`

Explains one incident with an optional provider and always prints the incident's redacted evidence.

```sh
agentdog explain --incident FILE [--provider NAME] [--config FILE] [--json | --text]
```

Inference is off by default. With no `--config`, or with `provider = "off"`, the command prints the evidence with status `off`. It starts no process, makes no network request and reads no environment variable or keychain item. Explain runs only when an operator invokes this command; nothing in Agentdog calls it in the background.

Exit codes: 0 for a receipt, including a typed provider failure; 2 for a usage, incident or config error, with the reason on stderr.

The local-only build (`--no-default-features`) has no hosted providers: the `hosted-explain` feature that holds the HTTP and `claude -p` adapters is compiled out. There, `off` and `codex` behave as below, and any other provider is refused with exit 2. See the [product requirements](../PRD.md#local-only-build).

## Providers

| `provider` | Adapter | Default model (configurable) | Default credential reference |
| --- | --- | --- | --- |
| `off` | none | – | – |
| `openrouter` | OpenAI-compatible chat completions, `https://openrouter.ai/api/v1/chat/completions`, with `provider.zdr = true` | `anthropic/claude-haiku-4.5` | `api_key_env = "OPENROUTER_API_KEY"` |
| `fireworks` | OpenAI-compatible chat completions, `https://api.fireworks.ai/inference/v1/chat/completions` | `accounts/fireworks/models/llama-v3p3-70b-instruct` | `api_key_env = "FIREWORKS_API_KEY"` |
| `bedrock` | Bedrock Runtime Converse, `https://bedrock-runtime.<region>.amazonaws.com/model/<model>/converse`, bearer API key | `us.anthropic.claude-haiku-4-5-20251001-v1:0` | `api_key_env = "AWS_BEARER_TOKEN_BEDROCK"` |
| `claude-code` | `claude -p` with its own login | the CLI's default | none |
| `codex` | returns `unavailable` because Codex headless retains its shell tool | – | – |

The default model ids are starting points. Check them against the provider's current catalog and set `model` explicitly.

## Config file

A small TOML subset: `key = value` lines, an optional `[explain]` header and `#` comments. Values are quoted strings, integers, decimals, `true`/`false`, or a one-line list of quoted strings. An unknown or repeated key is an error. A value that matches a credential pattern is refused: the file holds names, never secrets.

| Key | Meaning | Default |
| --- | --- | --- |
| `provider` | one of the names above | `off` |
| `model` | model, deployment or inference-profile id | per provider |
| `api_key_env` | name of the environment variable holding the key | per provider |
| `api_key_keychain` | macOS Keychain generic-password service name, read with `/usr/bin/security find-generic-password -s <name> -w` | unset |
| `endpoint` | `https://` URL replacing the OpenRouter or Fireworks endpoint | unset |
| `region` | AWS region for Bedrock | `us-east-1` |
| `openrouter_zdr` | send `provider: {zdr: true}` to OpenRouter | `true` |
| `timeout_s` | time limit per call, 1–300 | `60` |
| `max_output_tokens` | answer budget, 64–4096 | `600` |
| `max_calls_per_run` | provider calls per run, 0–10 | `1` |
| `bedrock_auth` | `api_key` only; `sigv4` is refused as `unavailable` | `api_key` |
| `aws_profile` | accepted only to report `unavailable`: the AWS credential chain is not supported | unset |
| `curl_path` | absolute path of the `curl` to use | `/usr/bin/curl`, then `/bin/curl` |
| `claude_path` | absolute path of `claude` | first `claude` on `PATH` |
| `claude_pass_env` | extra variable names passed to `claude`, for example `["ANTHROPIC_API_KEY"]` | none |
| `claude_max_budget_usd` | passed as `--max-budget-usd` | unset |

Examples, one per provider:

```toml
[explain]
provider = "openrouter"
model = "anthropic/claude-haiku-4.5"
api_key_env = "OPENROUTER_API_KEY"
```

```toml
[explain]
provider = "fireworks"
model = "accounts/fireworks/models/llama-v3p3-70b-instruct"
api_key_keychain = "agentdog-fireworks"   # macOS only
```

```toml
[explain]
provider = "bedrock"
region = "us-east-1"
model = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
api_key_env = "AWS_BEARER_TOKEN_BEDROCK"
```

```toml
[explain]
provider = "claude-code"
claude_path = "/usr/local/bin/claude"
timeout_s = 90
```

## Transport and credentials

HTTP providers run the system `curl`. Agentdog looks for it at `/usr/bin/curl`, then `/bin/curl`, and never searches `PATH`; set `curl_path` to use another. A missing `curl` is `transport_unavailable`. The receipt records the `curl` path and the first line of `curl --version`.

`curl`'s command line holds only fixed flags: `--disable` (no `.curlrc`), `--config -`, `--silent --show-error`, `--globoff`, `--proto =https`, `--tlsv1.2`, `--max-time`, `--max-filesize` and `--write-out` for the status code. The URL, the `Authorization: Bearer` header and the JSON body are written to `curl`'s stdin as a curl config. `curl` runs with an empty environment. The credential is read only after `curl` is found, and never appears in argv, the config file, receipts or errors; provider error text is redacted and any copy of the key is removed.

Bedrock requires a bearer API key from `AWS_BEARER_TOKEN_BEDROCK` or a configured reference. Named AWS profiles, SSO and SigV4 are unsupported. A config that sets `aws_profile` or `bedrock_auth = "sigv4"` gets status `unavailable` with the reason "AWS credential chain (profiles, SigV4) not supported", before any credential is read. Every Bedrock receipt carries `auth: "bedrock_api_key"` and that sentence under `limits`.

## Claude Code

`claude` runs as `claude -p --output-format stream-json --verbose --include-hook-events --include-partial-messages --tools "" --strict-mcp-config --mcp-config '{"mcpServers":{}}' --setting-sources "" --no-session-persistence --safe-mode --disable-slash-commands --permission-mode dontAsk --system-prompt <fixed text>`, plus `--model` and `--max-budget-usd` when set. Every flag is listed by `claude --help` 2.1.346. The prompt goes on stdin. It runs in a new empty 0700 directory, removed afterwards, with an environment rebuilt from `PATH`, `HOME`, `LANG`, `LC_ALL`, `TERM`, `USER`, `LOGNAME`, `TMPDIR`, `CLAUDE_CONFIG_DIR` and `claude_pass_env`, plus `DISABLE_AUTOUPDATER=1` and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`. The process group is killed at `timeout_s`. The receipt records `claude --version`.

Admin-managed policy settings and the hooks of managed plugins still apply under `--safe-mode`, so the adapter fails closed in two steps.

1. Before `claude` starts, Agentdog checks the managed-policy paths with lstat and a bounded read. On macOS these are `/Library/Application Support/ClaudeCode/managed-settings.json`, `managed-mcp.json` and the `managed-settings.d/*.json` drop-ins in the same folder, `/Library/Managed Preferences/com.anthropic.claudecode.plist`, and `/Library/Managed Preferences/<user>/com.anthropic.claudecode.plist`. Plists are read through `/usr/bin/plutil -convert json`. On Linux these are `/etc/claude-code/managed-settings.json`, `managed-mcp.json` and `managed-settings.d/*.json`. A file that names `hooks`, `enabledPlugins`, `extraKnownMarketplaces`, `mcpServers` or `managedMcpServers` at any depth, or that cannot be read or parsed, gives status `unavailable` with the reason "managed policy may run hooks/plugins", and `claude` is not started. The receipt's `managed_policy` lists each path as `absent`, `present_clean` or `present_blocking`.
2. While `claude` runs, each stdout line is checked. The first event must be `{"type":"system","subtype":"init"}` with empty `tools` and `mcp_servers` lists and a `plugins` list that holds only the recorded built-ins (`cc-plugin-agents-md`, `cc-plugin-privacy`, `cc-plugin-plugin-authoring`, `cc-plugin-verbs`, each as `{"name": N, "path": "builtin", "source": "N@builtin"}`). A missing or unrecognised init event, an init event that fails these rules, or any hook event, kills the process group and gives `unavailable`. A tool event (a `tool_use` content block start, a tool result, or any event type naming a tool) kills the group at once and gives `tool_activity`. Other events are discarded; only the final `result` event is kept. A result without `num_turns`, with more than one turn, or with a permission denial is `invalid_response` or `tool_activity`.

Agentdog stops Claude Code if it cannot verify the event format. Organization settings delivered remotely are not visible to step 1; step 2 catches their hooks, plugins and MCP servers when the CLI reports them on the stream. The CLI sends the evidence to whichever backend its login uses.

## Incident v1

```json
{"v": 1, "id": "inc-1", "kind": "disk.reserve_low", "observed_at": "2026-12-14T07:00:00Z",
 "evidence": [{"id": "ev1", "source": "statvfs:/", "excerpt": "2.1 GiB free"}]}
```

`id`, `kind` and evidence ids use 1–64 of `[A-Za-z0-9._:-]`; 1–16 evidence entries with unique ids; excerpts up to 4096 bytes. Unknown fields are refused. Every `source` and `excerpt` passes the credential redactor before it reaches a prompt or receipt, and excerpts are cut to 1024 bytes. Sample incidents are available in [fixtures/incidents](../../fixtures/incidents/).

## Explanation v1 and the receipt

The prompt template is [explain.md](explain.md), compiled into the binary. The model must answer with one JSON object holding exactly `summary`, `likely_cause`, `suggested_checks` (up to 8), `confidence` (`low`, `medium` or `high`) and `evidence_refs` (at least one id from the incident). Anything else is `invalid_response`.

The receipt holds `status`, `provider`, `model`, `agentdog.version` and `agentdog.build_sha`, `transport` (path and version line), `auth` and `limits` (Bedrock: `bedrock_api_key` and the credential-chain limit; otherwise `null` and `[]`), `managed_policy` (Claude Code only; otherwise `null`), `latency_ms`, `explanation` or `error` (`kind`, `detail`, and `plugins` on a plugin refusal), the incident header with the redaction rules hit, and the redacted `evidence`.

`usage` holds the tokens the provider reported: `{"status", "input", "output", "cached"}`. `status` is `reported` only when both input and output were reported; otherwise it is `unknown`, and a count the provider did not send as a non-negative integer is `null`. A count is never 0 by default; a reported 0 stays 0. `off` and every failed call give `unknown` with all counts `null`. Sources: OpenRouter and Fireworks `usage.prompt_tokens`, `completion_tokens` and `prompt_tokens_details.cached_tokens`; Bedrock `usage.inputTokens`, `outputTokens` and `cacheReadInputTokens`; Claude Code `usage.input_tokens`, `output_tokens` and `cache_read_input_tokens`. The text receipt prints `tokens     in N out N cached N`, `unknown` in place of a missing count, and `tokens     unknown` when nothing was reported. The receipt stays `"v": 1`.

| `status` | Meaning |
| --- | --- |
| `ok` | schema-checked explanation |
| `off` | no provider configured |
| `unavailable` | adapter disabled (Codex), Bedrock asked for the AWS credential chain, or Claude Code isolation not proven (managed policy, init event, hook event) |
| `transport_unavailable` | `curl` or `claude` not found or not startable |
| `credential_missing` | the referenced variable or keychain item is absent |
| `auth_denied` | HTTP 401 or 403, or a Claude login error |
| `rate_limited` | HTTP 429, or the local single-flight or per-run limit |
| `timeout` | time limit reached; the child process group was killed |
| `unknown_model` | HTTP 404, or a 400/422 naming the model |
| `provider_error` | any other provider or transport failure |
| `invalid_response` | the answer is not schema v1 or cites unknown evidence |
| `tool_activity` | Claude Code showed tool use |

The single-flight lock and the per-run limit are process-local; each `explain` command makes at most `max_calls_per_run` calls and never retries.

### Plugin refusal

When the Claude Code init event lists a plugin that is not a recorded built-in, the receipt's `error.plugins` names every plugin the init event lists: `{"count": N, "listed": [{"name", "source", "path"}, ...]}`. `count` is the number of entries in the init event; `listed` holds the first 32, in order. The text receipt prints one `plugin     <name>  source <source>  path <path>` line per listed entry, `-` for a missing field, and `plugins    32 listed of N in the init event` when entries were left out. The refusal is unchanged: any plugin outside the recorded built-ins gives `unavailable`, and the list allows nothing.

Each value comes from the child's stream and is made safe before it reaches the receipt:

- A value that holds `/` or `\`, or starts with `~`, is a path. A path under `.claude/plugins/` is shown as `claude-plugins:<rest>`, for example `claude-plugins:cache/acme/lint-kit/1.0.0`; any other path, or one with a `..` segment, is shown as `[path withheld]`. No home path reaches the receipt.
- Credentials are redacted as in evidence excerpts, control characters become spaces, and a value is cut to 128 characters with `...` appended.
- An entry that is not an object, or a field that is absent or not a string, is listed with `null` for that field.

`error.detail` names the first refused entry, with the same path rule.

### Home directory and user name

The receipt never shows the home directory or the user name in a host path. Agentdog takes the home directory from `HOME`, or from the account database when `HOME` is unset, and the user names from `USER` and the home directory's last segment. A value names the user when it holds the home directory, holds a user name as a whole word, or starts with `~`; case is ignored.

- `transport.path` and each `managed_policy[].path`: a value that names the user goes through the plugin path rule above, so it reads `[path withheld]` (or `claude-plugins:<rest>` under `.claude/plugins/`). Other paths stay as they are. The device-level `/Library/Managed Preferences/com.anthropic.claudecode.plist` row keeps its path; the per-user `/Library/Managed Preferences/<user>/com.anthropic.claudecode.plist` row reads `[path withheld]`.
- `transport.version` and `error.detail`: each space-separated word that names the user is replaced the same way, and a managed-policy refusal names a per-user file as `[path withheld]`. If the text still names the user, for example a home directory with a space in it, the whole value is `[path withheld]`.
- When neither the home directory nor a user name is known, every path in these fields is `[path withheld]`.

The text receipt's `policy` and `transport` lines use the same values. `evidence` and `explanation` are not changed: evidence is the incident's own text, redacted for credentials, and the explanation is the model's answer about that evidence.
