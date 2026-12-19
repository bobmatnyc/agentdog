# First run: detection, consent and the decline path

Native-app side of first-run. The website installation page and its simulated screens are in [engineering/first-run.md](../../engineering/first-run.md); this document does not repeat them. Status: detection, the consent prompt and the decline path are built (issue 38, criteria a to c). The accept path ([section 4](#4-accept-path)) is built for Claude Code only (criterion d; owner ruling 2026-12-15 02:42Z). Codex assistance is issue 42. See [V1 as built](#v1-as-built).

Fixed requirements (owner, 2026-12-14):

- Detecting Claude Code or Codex is deterministic, from local metadata only. No model call and no network before consent.
- If one is detected, the app asks whether to use it to help with configuration.
- Before the user agrees, the app shows the estimated tokens to finish installation and to monitor.
- If the user declines, or nothing is detected, monitoring is deterministic (rules, regular expressions) and uses zero model tokens.

## 1. Detection

Command: `agentdog first-run` (see [section 6](#6-contract-with-the-website-page)). Detection reads only what exists today, plus one new `lstat` check:

| Signal | Existing code | Claude Code | Codex |
| --- | --- | --- | --- |
| Launcher in a bin root | [inventory](inventory.md), launcher table in `src/inventory/catalog.rs` (`claude`, `codex`): file type, mode, hash; never executed | `harness: claude_code` | `harness: codex` |
| npm package | inventory, `package.json` name and version | `@anthropic-ai/claude-code` | `@openai/codex` |
| Session directory | [models](models.md): `$CLAUDE_CONFIG_DIR/projects`, `~/.claude/projects`; `$CODEX_HOME/sessions` and `archived_sessions` | source `claude-code` status `read` or `unreadable` | source `codex` status `read` or `unreadable` |
| Config directory | new: `lstat` of `$CLAUDE_CONFIG_DIR` or `~/.claude`; `$CODEX_HOME` or `~/.codex`. Existence only; no file inside is opened. | exists | exists |

A client is **detected** when any of its signals is present. Detection records which signals fired, so the user sees why. It does not read credentials, open any file in a deny root, run any program, or open a socket. Sign-in state is **unverified**; the report says so. The local runtime probes of `models` (Ollama, llama-server on `127.0.0.1`) are not part of first-run detection.

A launcher larger than the inventory's 64 MiB per-file cap is still found by its name and mode, but is not hashed ([inventory](inventory.md) reports it as an `over_size_cap` gap). First-run lists each such launcher separately, with its path and size in bytes, and does not count it as a coverage gap: the client was found, so nothing is missed (issue 48). Every other gap reason still makes coverage `degraded`.

Detected is not the same as assistable. In V1 only Claude Code can assist: the `explain` adapter for Claude Code exists, and the Codex adapter returns `unavailable` because Codex headless retains its shell tool ([explain config](explain-config.md#providers)). The local-only build has no assistant adapter at all ([section 8](#8-builds-and-bedrock)).

States:

| State | Detected | Offer |
| --- | --- | --- |
| `neither` | none | No prompt. Start on local rules ([section 3](#3-decline-path)). |
| `claude_only` | Claude Code | Prompt for Claude Code, and the local-only choice. |
| `codex_only` | Codex | Tell the user Codex is detected but cannot assist in this version. No prompt. Start on local rules. |
| `both` | both | Prompt for Claude Code, and the local-only choice. Codex listed as detected, not assistable. |

The app never picks a client for the user, and never falls back from one to another.

## 2. The consent prompt

Shown only in an interactive terminal, after detection, before any call. It states:

1. **Which tool**: the client name, the signals that detected it, "sign-in not verified".
2. **What it would be used for**: one call that reads a redacted summary of this machine's setup and returns suggested `[explain]` settings. Nothing else, no tools, no files read by the client.
3. **The exact payload**: the redacted summary, printed in full, passed through the existing credential redactor ([`src/redact.rs`](../../src/redact.rs)). Contents: Agentdog version, OS, which of the signals above fired, inventory harness names, and the names (not values) of the explain keys now set. No prompt text, paths under home beyond a home-relative form, or secrets.
4. **Token estimate**, with method and inputs:
   - *Finish installation*: input = ceil(UTF-8 bytes of the fixed instructions + schema + payload / 3), a deliberately high bytes-per-token ratio so the estimate errs high; output = the cap in `max_output_tokens`; calls = 1. The three inputs and the result are printed.
   - *Monitor*: 0 model tokens for the monitoring that is running. If the user later enables model explanations, each `explain` call costs the same formula over the redacted incident, with `max_calls_per_run` calls. The prompt shows the projected 30-day figure as events per day (count of findings the rules raised in the last 7 days, divided by 7, shown as the input) times one call's estimate. It is arithmetic shown on screen; it grants nothing.
   - The prompt says "estimate"; the client's own overhead and tokenizer are unknown to Agentdog and are named as such.
5. **Price**: `unknown`. Shown as a number only when trusted rates exist (a rate table shipped with the binary or configured by the user, naming model, direction, currency and date). A subscription is never priced as zero.
6. **The choices**: `y` use this client for this one setup call; `n` continue with local rules only. Enter alone means `n`.

**No.** Nothing is sent. Local rules start. The app records nothing about the refusal.

**Non-interactive default is no.** Without a TTY on stdin and stdout, or with `--no-prompt`, or when the user passes no explicit `--assist <client>`, the command detects, reports, makes no call and exits 0. There is no `--yes` that works without naming the client and acknowledging the printed payload hash (`--assist claude-code --payload-sha256 <hash>`), so a script cannot consent to a payload it has not seen.

### V1 as built

- `y`, or `--assist claude-code` with the matching `--payload-sha256`, records consent `accepted` and runs section 4 once, in the default build. The local-only build never prompts and has no `--assist`, so it never reaches section 4.
- The prompt is written to stderr, so stdout stays the report. The second confirmation of section 4 is written to stderr too.
- An answer other than `y` or `yes`, a read error or end of input is `n`.
- The 30-day monitor figure is `null`: no finding history is stored, so the event rate is unknown.

## 3. Decline path

Zero model tokens, no network, no stored grant. Monitoring is whatever the rules provide:

| Need | Existing command or rule |
| --- | --- |
| Host pressure | `agentdog health` |
| Agent-tool and skill changes | `agentdog inventory --state-dir DIR`: `package.advisory_match`, `skill.unknown_provenance`, `skill.changed_since_baseline`, `skill.file_changed`, `skill.file_added`, `skill.file_removed` |
| Incident evidence, redacted | `agentdog explain --incident FILE` with provider `off` |
| Model use on the machine | `agentdog models` |
| Credential redaction | `src/redact.rs` rule families |

What is missing, and so what the first-run issue must not claim exists:

- No background service: monitoring runs when invoked. Continuous monitoring is in the PRD's planned list.
- No text rule engine over agent transcripts. The "NLP/regex" monitor of suspicious instructions in prompts and tool output (see [AI threats](ai-threats.md)) is not built. Its first form is normalized text plus bounded regular expressions and phrase-in-context rules, recording rule id, source, time, severity and redacted evidence, never raw prompt text. This is a separate issue; first-run only names it as the decline path's target.
- No coverage-gap report for transcript sources beyond `models` counters.

Until the rule engine exists, the decline path is health, inventory and models run on demand. `first-run` prints that plainly, with the three commands.

## 4. Accept path

Simplest version, one attempt, nothing stored. Default build only; Claude Code only.

1. The user answers `y` for Claude Code, or passes `--assist claude-code --payload-sha256 HASH` with the hash of the payload this run would print.
2. Agentdog makes one call through the existing Claude Code adapter of `explain` ([explain config](explain-config.md)), with every one of its safeguards: managed-policy pre-flight before any process starts, no tools, no MCP servers, no settings sources, no session file, an empty private working directory, the cleared environment rebuilt from the adapter's allow list (plus `claude_pass_env` when the `--config` file names one), the stream checked for a tool-less, hook-less session, and the process group killed at `timeout_s`. If isolation cannot be proven the result is `unavailable` and local rules continue.
   - `--system-prompt` is the fixed instructions, one newline, and the schema. Stdin is the payload, byte for byte as printed. The estimate counts the instructions, the schema and the payload; the joining newline is one byte more.
   - From the `--config` file the call takes `claude_path`, `model`, `timeout_s`, `claude_pass_env` and `claude_max_budget_usd`; without `--config` it uses the defaults. The provider is always Claude Code.
3. Budget: 1 call, no retry. The adapter first runs `claude --version` once to record the transport; that starts no model session and is not a call. Then it starts at most one `claude -p` process, under a call limiter capped at 1. `claude -p` has no output-token flag, so the 600 in the estimate is the estimate's ceiling, not an enforced limit; `claude_max_budget_usd`, when set, is passed as `--max-budget-usd`.
4. The answer must be one JSON object; one surrounding Markdown code fence is accepted. The redacted answer is shown. Then it is checked: only the schema keys (`provider`, `model`, `timeout_s`, `max_output_tokens`, `max_calls_per_run`) and the schema providers (`off`, `claude-code`); values must be strings without control characters or whole numbers; then the lines must pass the existing config parser, which refuses credential-shaped and out-of-range values. A refused proposal is `assist.status: invalid_response` with the reason, and writes nothing.
5. The proposed keys are merged into the `--config` file: a key already set is replaced on its line, a new key is appended, and every other line, comment included, is kept. The merged text must pass the config parser. The change is shown per key (`key: old -> new`), and a second, separate prompt asks to write it. Only `y` or `yes` there writes. Just before that prompt is shown, terminal input still queued on stdin (`tcflush`, input queue) is discarded, so a line typed while the call ran, such as a doubled `y`, cannot answer a question the user has not seen.
6. The write: the file named by `--config FILE`, and no other. The file must exist when first-run starts (it may be empty), as for criteria a to c. Before writing, Agentdog checks the path with `lstat`: a symbolic link, or a file with more than one hard link, is refused and nothing is written, because a rename would replace the link or detach the name instead of changing the file the user means. It then re-reads the file and writes nothing if it changed since it was read. Otherwise it creates a new file beside it with mode `0600`, syncs it and renames it over the original. The result is always mode `0600`.
7. Nothing is written, and the existing file is left byte for byte, when: the call fails (any adapter failure: not found, policy, timeout, non-zero exit, unparsable answer, tool activity); the proposal is refused; there is no `--config`; there is no terminal for the second prompt (`--no-prompt`, or no TTY on stdin, stdout or stderr); the answer to the second prompt is `n`, Enter, anything else, end of input or a read error; the second prompt could not be shown in full; or the path is a symbolic link or a hard-linked file.
8. The grant expires after the attempt, including a failed one.

Everything shown, reported or written passes through the credential redactor: the answer echo, failure details, the change lines and the report.

**Report fields.** With consent `accepted`, `assist` is:

| Field | Meaning |
| --- | --- |
| `status` | `ok`, or a failure kind from the explain receipt table (`unavailable`, `transport_unavailable`, `timeout`, `provider_error`, `auth_denied`, `rate_limited`, `unknown_model`, `invalid_response`, `tool_activity`). A refused proposal is `invalid_response`. |
| `detail` | Why, redacted; `null` when nothing needs saying. |
| `calls` | `1` when the `claude -p` process started, else `0` (not found, managed policy). |
| `model`, `transport` | As reported by the call: the model named in the result, the executable path and its version line; `null` when unknown. |
| `tokens` | `input` and `output` from the result's `usage`; `null` when not reported, never `0`. |
| `proposal` | The accepted proposal object, or `null`. |
| `confirmation` | `accepted`, `declined`, `no_tty`, `no_config`, or `not_asked` (no valid proposal). |
| `config_written` | `true` only after a completed write. |
| `write_error` | Why a confirmed write wrote nothing: `symlink`, `hard_link`, `changed_since_read` or `io`; else `null`. `detail` says more. |
| `config_path` | The `--config` path, home-relative when under `HOME`; `null` without `--config`. |

Without consent `accepted`, `assist` stays `{"status": "not_attempted", "detail": null}`, so the four golden reports of criterion a are unchanged.

**Revocation.** Nothing is stored that needs revoking: the consent covers one call. To undo the write, set `provider = "off"` in the config file or delete it. A hosted or `claude -p` call happens afterwards only when a person runs `agentdog explain` with a provider configured.

## 5. Codex proposals

| Proposal | V1? | Simplest form | Added surface |
| --- | --- | --- | --- |
| One-call setup grant on a redacted summary | Yes, as the consent in section 2 | The interactive `y`, held in memory for one call. Printed payload; printed payload hash. | None |
| OS authentication before a settings write | No | The second `y` in section 4 is the write confirmation. Touch ID or OS password for a settings write belongs with the PRD's planned "protected settings" capability, where it covers all monitoring and enforcement settings. | New code path to the OS authentication service on macOS and Linux; no data store |
| Separate revocable recurring grant with a budget | No | None. Recurring assistance does not ship in V1. The monitor estimate in section 2 is shown for information. Use of `explain` stays operator-invoked with `max_calls_per_run`. | Stored grant, budget store, enforcement of aggregate limits across concurrent runs and restarts, background caller |
| Monthly estimates | Partly | One projected 30-day figure on the prompt, computed from the last 7 days of findings as in section 2. Not stored. | None for the display. Persisted usage history (actual versus estimate) would be a new datastore. |
| Price unknown unless trusted rates exist | Yes | `unknown` always, unless a rate table with model, direction, currency and date is present. | A shipped or user-supplied rate table, if rates are ever shown |

### Added surface needing owner approval

One list. Nothing here is in V1 unless approved.

1. Stored grant: any grant that outlives one call (recurring assistance grant).
2. Budget store: persisted call and token counters, with enforcement across concurrent runs and restarts.
3. New service: a background caller or scheduler that makes model calls unattended.
4. New datastore: persisted actual-usage or estimate history for monthly figures; any grant or budget file.
5. OS-authentication gate on settings writes: new platform code path (macOS authentication, a Linux equivalent) and the settings-protection model it implies.
6. Rate table: a shipped or user-maintained price table to show a known price.
7. Codex assistance: a Codex adapter that is provably tool-less. It does not exist; the current adapter is `unavailable`.
   Issue 42 gate, checked 2026-12-17 against codex-cli 0.171.0: not met, so Codex stays `unavailable`. Method: `codex exec` run in a temp `CODEX_HOME` against a fake Responses server on `127.0.0.1` that returns forged tool calls; no real login or config was used. Findings:
   - `--disable shell_tool --disable unified_exec` (and the other tool features in `codex features list`), `-c web_search="disabled"` and `--sandbox read-only` make Codex refuse forged `exec_command`, `shell`, `view_image` and `web_search` calls (`unsupported call: ...`).
   - With the default model (`gpt-6.2-sol`), the request carries no `tools` field, but the instructions declare `apply_patch` and `exec` as code-mode tools. A forged `apply_patch` call is handled and stopped only by the sandbox (`patch rejected: writing is blocked by read-only sandbox`). No documented flag removes it: `--strict-config` rejects `include_apply_patch_tool`, `tools.apply_patch` and `apply_patch_tool_type`, and `apply_patch_freeform` is a removed feature.
   - With `gpt-5.2`, `gpt-5-codex` or `gpt-5.1-codex-max`, every forged call is refused, but the request still declares `request_user_input`; no flag removes it.
   - The offline check uses Codex's bundled model metadata. A signed-in run can load model metadata from the service, which may set a different tool mode, so an offline proof does not bind the real call.
8. New `lstat` of the Claude and Codex config directories: read-only, no new store; listed because it widens detection beyond the inventory and `models` paths.

## 6. Contract with the website page

The page tells the user to download the artifact, verify its SHA-256, and run:

```sh
agentdog first-run
```

The page and the binary agree on:

| Item | Contract |
| --- | --- |
| Command | `agentdog first-run [--json \| --text] [--no-prompt] [--assist claude-code --payload-sha256 HASH] [--config FILE] [--bin-root DIR]... [--npm-root DIR]...`. Text is the default on a TTY, JSON otherwise. Without them, first-run scans the default bin and npm roots and allows links into the default allow rows (`~/.local`, `/usr/local`, `/opt/homebrew`), as `inventory` does; the deny list applies first. `--bin-root` and `--npm-root` replace the default launcher and package roots and drop the allow rows, as in `inventory`. The local-only build has no `--assist`. |
| Exit codes | `0` completed, including the user declining, the non-interactive default, and an unassistable client. `1` detection could not run at all (for example `HOME` unset, as for `inventory`), or no launcher or package root could be scanned; in that second case the report is still printed, with `coverage: degraded`, as `inventory` does. `2` usage error. No other code. A failed assisted call is `0` with `assist.status` set. |
| JSON output | `schema: "agentdog.first-run/v1"`; `version` and `build_sha`; `state` (`neither`, `claude_only`, `codex_only`, `both`); per client `detected`, `signals`, `assistable`, `signin: "unverified"`; `coverage` (`ok`, or `degraded` when any launcher or package root or entry could not be scanned, so a missing client may be a miss) and `gaps` (`path`, `reason`); `oversize_launchers` (`path`, `size_bytes`: launchers found but over the size cap, never in `gaps`; text: one `OVERSIZE` line each); per client `reason` (`not_detected`, `no_tool_less_adapter`, `local_only_build`, or `null` when assistable); `consent` (`not_asked`, `declined`, `accepted`, `non_interactive_default`); `payload` and `payload_sha256` (the redacted payload exactly as printed, or `null` when nothing is assistable); `estimate` (`input_tokens`, `output_tokens`, `calls`, `method`, `inputs`, `price: null` unless rated, `monitor`); `assist` (`not_attempted`, or the fields of [section 4](#4-accept-path) with a receipt `status` from the explain table); `monitoring` (`local_rules`, with the commands in use). Unknown values are `null`, never `0`. |
| Version check | The page names the expected `agentdog --version` line and the SHA-256 of the artifact. The page reads `schema` and `version` from the JSON; an unknown `schema` major means "this page is older than your binary", and the page says so and sends the user to the release notes. The binary makes no network call to check for updates. |
| Promise | The page states what the binary does: detection offline, one assisted call only after a printed payload and an explicit `y`. A browser choice never consents on the laptop. |
| Codex | The page must show Codex as detected but not assistable in this version, per section 1. |

The JSON carries no prompt text, credential or account id.

## 7. Required tests

All tests use a temporary `HOME`, `CLAUDE_CONFIG_DIR` and `CODEX_HOME`, fake launchers that record any execution, and a fake `claude` that records any invocation. Home and path values in fixtures are synthetic.

1. **Neither detected**: state `neither`, no prompt, exit 0, local rules named, no fake launcher executed.
2. **Claude only**, **Codex only**: states `claude_only` and `codex_only`; Claude Code gets the prompt; Codex is reported `assistable: false` and gets no prompt.
3. **Both detected**: state `both`, one prompt for Claude Code, Codex listed not assistable.
4. **User declines** (`n`, empty input, closed stdin): exit 0, `consent: declined`, the fake `claude` never started, no config written, local rules named.
5. **No outbound call before consent**: run the declined, non-interactive and `neither` flows in a sandbox with networking denied, and under `strace -f -e trace=network,execve` on Linux (macOS: the sandbox profile with `(deny network*)` and a process-exec trace), as in the live checks of PR 35 and PR 37. Assert zero `connect`, `socket` to a non-local address and zero `execve` of any discovered client. This test also runs `models` detection paths, which connect only to `127.0.0.1`.
6. **Non-interactive default**: no TTY, no flags: exit 0, `consent: non_interactive_default`, no call. With `--assist claude-code` and a wrong or missing `--payload-sha256`: no call, exit 2.
7. **Accept path**: with a fake `claude` that returns a valid answer, exactly one invocation, the printed payload byte-equal to the one sent, the diff shown, the write only after the second `y`. An answer with an unknown key or a credential-shaped value writes nothing. Built in `tests/first_run.rs` with a fake `claude` that records its argv and stdin: `assist_yes_makes_one_call_with_the_printed_payload`, `second_confirmation_alone_writes_config` (`y`, `n`, Enter, end of input, no terminal), `invalid_proposals_write_nothing`, `adapter_failures_write_nothing`, `assist_flag_needs_the_matching_payload_hash`, and `local_build_makes_no_call` in the local-only build.
8. **Redaction**: a planted credential in the config directory name or inventory output never appears in the payload or JSON.
9. **Local-only build**: `--no-default-features` build reports detection, never prompts, and never contains the `claude -p` adapter.
10. **Contract**: a golden JSON for each of the four states; the schema string and exit codes asserted.

## 8. Builds and Bedrock

The default build has the `cloud-account` and `hosted-explain` features. The local-only build (`--no-default-features`) has neither: no hosted explain provider and no `claude -p` adapter. First-run detection and the decline path work in both builds. The assisted path exists only in the default build, because it reuses the `claude -p` adapter held by `hosted-explain`. See the [product requirements](../PRD.md#local-only-build).

Separate ask, 2026-12-14 21:22Z: a binary the owner installs himself on a company laptop that uses Bedrock. The default build has `cloud-account`, whose `account bedrock` command reads usage, and `hosted-explain`, whose `bedrock` provider can call Bedrock. The local build has neither. Which build that laptop needs, and any Bedrock monitoring beyond those two existing commands, is not designed here.
