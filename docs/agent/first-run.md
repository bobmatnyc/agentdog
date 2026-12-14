# First run: detection, consent and the decline path

Native-app side of first-run. The website installation page and its simulated screens are in [engineering/first-run.md](../../engineering/first-run.md); this document does not repeat them. Status: detection, the consent prompt and the decline path are built (issue 38, criteria a to c). The accept path ([section 4](#4-accept-path)) and every model call are held (Architect ruling 2026-12-14 22:17Z); see [V1 as built](#v1-as-built).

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

- `y`, or `--assist claude-code` with the matching `--payload-sha256`, records consent `accepted_pending`, prints that assistance is not yet available in this build, makes no call, writes no file and exits 0. Section 4 does not run.
- The prompt is written to stderr, so stdout stays the report.
- An answer other than `y` or `yes`, a read error or end of input is `n`.
- The 30-day monitor figure is `null`: no finding history is stored, so the event rate is unknown.

## 3. Decline path

Zero model tokens, no network, no stored grant. Monitoring is whatever the rules provide:

| Need | Existing command or rule |
| --- | --- |
| Host pressure | `agentdog health` |
| Agent-tool and skill changes | `agentdog inventory --state-dir DIR`: `package.advisory_match`, `skill.unknown_provenance`, `skill.changed_since_baseline` |
| Incident evidence, redacted | `agentdog explain --incident FILE` with provider `off` |
| Model use on the machine | `agentdog models` |
| Credential redaction | `src/redact.rs` rule families |

What is missing, and so what the first-run issue must not claim exists:

- No background service: monitoring runs when invoked. Continuous monitoring is in the PRD's planned list.
- No text rule engine over agent transcripts. The "NLP/regex" monitor of suspicious instructions in prompts and tool output (see [AI threats](ai-threats.md)) is not built. Its first form is normalized text plus bounded regular expressions and phrase-in-context rules, recording rule id, source, time, severity and redacted evidence, never raw prompt text. This is a separate issue; first-run only names it as the decline path's target.
- No coverage-gap report for transcript sources beyond `models` counters.

Until the rule engine exists, the decline path is health, inventory and models run on demand. `first-run` prints that plainly, with the three commands.

## 4. Accept path

Simplest version, one attempt, nothing stored:

1. User answers `y` for Claude Code.
2. Agentdog runs the existing Claude Code adapter exactly as `explain` does: tool-less, no MCP, no session persistence, managed-policy check first, process group killed at `timeout_s`. If isolation cannot be proven the result is `unavailable` and local rules continue.
3. Budget: 1 call, `max_output_tokens` 600, no retry. These are the numbers shown in the prompt.
4. The answer must be one JSON object of suggested `[explain]` keys. It is validated by the existing config parser (unknown keys, credential-shaped values and out-of-range values are refused). The diff against the current config is printed.
5. The user confirms the write with a second `y`. Agentdog writes the config file named by `--config FILE`. A failed or declined write leaves local defaults.
6. The grant expires after the attempt, including a failed one.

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
8. New `lstat` of the Claude and Codex config directories: read-only, no new store; listed because it widens detection beyond the inventory and `models` paths.

## 6. Contract with the website page

The page tells the user to download the artifact, verify its SHA-256, and run:

```sh
agentdog first-run
```

The page and the binary agree on:

| Item | Contract |
| --- | --- |
| Command | `agentdog first-run [--json \| --text] [--no-prompt] [--assist claude-code --payload-sha256 HASH] [--config FILE] [--bin-root DIR]... [--npm-root DIR]...`. Text is the default on a TTY, JSON otherwise. `--bin-root` and `--npm-root` replace the default launcher and package roots, as in `inventory`. The local-only build has no `--assist`. |
| Exit codes | `0` completed, including the user declining, the non-interactive default, and an unassistable client. `1` detection could not run at all (for example `HOME` unset, as for `inventory`), or no launcher or package root could be scanned; in that second case the report is still printed, with `coverage: degraded`, as `inventory` does. `2` usage error. No other code. A failed assisted call is `0` with `assist.status` set. |
| JSON output | `schema: "agentdog.first-run/v1"`; `version` and `build_sha`; `state` (`neither`, `claude_only`, `codex_only`, `both`); per client `detected`, `signals`, `assistable`, `signin: "unverified"`; `coverage` (`ok`, or `degraded` when any launcher or package root or entry could not be scanned, so a missing client may be a miss) and `gaps` (`path`, `reason`); per client `reason` (`not_detected`, `no_tool_less_adapter`, `local_only_build`, or `null` when assistable); `consent` (`not_asked`, `declined`, `accepted`, `accepted_pending`, `non_interactive_default`; V1 writes `accepted_pending` for a yes); `payload` and `payload_sha256` (the redacted payload exactly as printed, or `null` when nothing is assistable); `estimate` (`input_tokens`, `output_tokens`, `calls`, `method`, `inputs`, `price: null` unless rated, `monitor`); `assist` (`not_attempted`, or a receipt `status` from the explain table); `monitoring` (`local_rules`, with the commands in use). Unknown values are `null`, never `0`. |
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
7. **Accept path**: with a fake `claude` that returns a valid answer, exactly one invocation, the printed payload byte-equal to the one sent, the diff shown, the write only after the second `y`. An answer with an unknown key or a credential-shaped value writes nothing.
8. **Redaction**: a planted credential in the config directory name or inventory output never appears in the payload or JSON.
9. **Local-only build**: `--no-default-features` build reports detection, never prompts, and never contains the `claude -p` adapter.
10. **Contract**: a golden JSON for each of the four states; the schema string and exit codes asserted.

## 8. Builds and Bedrock

The default build has the `cloud-account` and `hosted-explain` features. The local-only build (`--no-default-features`) has neither: no hosted explain provider and no `claude -p` adapter. First-run detection and the decline path work in both builds. The assisted path exists only in the default build, because it reuses the `claude -p` adapter held by `hosted-explain`. See the [product requirements](../PRD.md#local-only-build).

Separate ask, 2026-12-14 21:22Z: a binary the owner installs himself on a company laptop that uses Bedrock. The default build has `cloud-account`, whose `account bedrock` command reads usage, and `hosted-explain`, whose `bedrock` provider can call Bedrock. The local build has neither. Which build that laptop needs, and any Bedrock monitoring beyond those two existing commands, is not designed here.
