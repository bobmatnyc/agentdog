# `agentdog run` and `agentdog events` (phase A)

`agentdog run` is the sampler service from issue #8. It tails Claude Code transcripts and an optional hook-event log, re-checks agent and MCP config on a timer, evaluates the project settings of each newly seen repository, and keeps what it finds in a bounded event store. `agentdog events` prints that store. Design: `docs/design/phase-a.md`.

## Usage

```sh
agentdog run [--once] [--interval SECS] [--config-interval SECS] [--state-dir DIR]
             [--claude-config DIR] [--hook-log FILE]... [--repo-root DIR]...
             [--mcp-tools FILE]...
agentdog events [--state-dir DIR] [--since RFC3339] [--limit N]
```

- `--interval` (default 2): seconds between log ticks.
- `--config-interval` (default 60): seconds between config checks. The first tick always runs one.
- `--once`: one tick with a config check, then exit. Use it for tests and smoke runs.
- `--state-dir`: the state directory. Default: `AGENTDOG_STATE_DIR`, else `~/.local/state/agentdog` (`$XDG_STATE_HOME/agentdog` when set) on Linux and `~/Library/Application Support/agentdog` on macOS. Pass the same directory to `agentdog inventory --state-dir` to share the config baseline.
- `--claude-config`: Claude Code's config directory. Default: `CLAUDE_CONFIG_DIR`, else `~/.claude`.
- `--hook-log`: a hook-event JSONL file (see below). Repeat for several.
- `--repo-root`: a repository to evaluate and enroll at start. Repeat for several.
- `--mcp-tools`: a saved MCP `tools/list` result for one server; the file stem is the server name. Repeat for several.

Exit codes: `run` exits 0 after SIGTERM or SIGINT, or after `--once`; 1 when the store cannot be opened, including when another `agentdog run` holds the lock; 2 for a usage error. SIGHUP is ignored. `events` exits 0, or 1 when the store cannot be read.

## What a tick does

1. Lists `<config>/projects/*/*.jsonl` and `<config>/projects/*/*/subagents/*.jsonl` (at most 10,000 files) and each `--hook-log`.
2. Reads the new complete lines of each file after its cursor. A partial last line waits for its newline. A rotated file (new inode), a truncated file, or a rewritten head restarts at offset 0 and is recorded as a gap. A line over 1 MiB is skipped as an `oversize_line` gap. A file first seen above 8 MiB starts at its end (`backfill_skipped`). At most 4 MiB is read per file per tick.
3. Decodes each line into tool events, and collects the `cwd` of each record.
4. Evaluates every `cwd` or `--repo-root` that is not yet enrolled (see [New repositories](#new-repositories)).
5. On a config tick, runs the inventory config check over the home directory and the enrolled repositories, plus MCP drift (see [Config and MCP checks](#config-and-mcp-checks)).
6. Appends all events to the store in one write. Only after that write succeeds are the cursors (`cursors.json`) and the enrolled list (`enrolled-repos.json`) saved. A crash in between replays the lines on the next start, and deduplication drops them.

## Outcomes

| Source | Outcome |
| --- | --- |
| `tool_use` block in an `assistant` transcript record | `requested` |
| `tool_result` with `is_error` false or absent, and `toolUseResult` present | `executed` |
| `tool_result` with `is_error` true starting with a Claude Code refusal string | `denied` |
| any other `tool_result`, or a record from a Claude Code version other than 2.x | `unknown` |
| hook event `PreToolUse` or `PermissionRequest` | `requested` |
| hook event `PostToolUse` | `executed` |
| hook event `PostToolUseFailure` | `unknown` |

An outcome is what the log claims, not proof that something ran; `corroboration` is always `none` in phase A. A quoted tool call inside a prompt or a text block is never a request.

## Hook-event log

Claude Code writes no hook log of its own, and agentdog installs no hook. To get hook events, configure a user-level command hook that appends its standard input to a file, for example for `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PermissionRequest` and `SessionStart`, and pass that file with `--hook-log`. A hook event with a `tool_use_id` merges with the transcript record of the same call into one incident. `SessionStart` events have no outcome, but their `cwd` lets the sampler see a repository before its first transcript record.

## The store

`<state>/events/seg-NNNNNNNN.jsonl`, one JSON event per line, 4 MiB segments, 100 MiB in total. When a new segment would pass the cap, the oldest segments are deleted and a `store_evicted` gap names the lost sequence range. A torn last line is truncated at start and recorded as a `store` event. On a full filesystem nothing is appended, `meta.json` says `degraded`, cursors stay where they were, and the next tick retries.

Each tool event and finding has a `key`. A gap from the config check has one too, made of its path and reason. A `(key, outcome)` pair already stored is not stored again, so a replayed log, a restart or a repeated config finding or gap adds nothing. An outcome change (`requested`, then `denied`) adds one event with the same key.

The store never holds tool input, tool output, prompts, thinking, config values or command lines. Tool events keep identifiers that fit a short token alphabet, a SHA-256 of the raw line with its length and offset, and the redaction rule ids that matched the dropped fields. Findings keep rule, severity, path and name fields only, each passed through the credential redactor.

A finding can also hold four typed fields. `line` is in `config.hidden_character` findings now; the other three are reserved for findings about Git content, which no check makes yet.

| Field | Value |
| --- | --- |
| `commit` | full commit id, 40 or 64 lowercase hex digits |
| `stage` | `staged` or `committed` |
| `line` | line number, 1 or more |
| `would_block` | `true` or `false`: whether a blocking hook would stop the commit |

A value in any other form is not stored; the finding is kept, and `redaction.dropped_fields` names the field. In a finding with a `commit` or a `stage`, the `key` also covers `commit`, `stage` and `line`, so two secrets on different lines of one file are two incidents. In every other finding, `line` is not part of the key.

State directory files: `events/`, `cursors.json`, `lock`, `meta.json`, `enrolled-repos.json`, `mcp-baseline.json`, `watchdog-status.json`, `watchdog/`, and the inventory's `inventory-baseline.json`. All are mode 0600 in a 0700 directory.

## New repositories

A repository is evaluated once, before it is enrolled, because a cloned repository's settings can act before the trust prompt (research gap 8). The sampler reads `.claude/settings.json` and `.claude/settings.local.json` without following links and lists `.claude/hooks/`. Findings:

- `project.hook_command` (high): hook event, matcher and program name of each hook command.
- `project.hook_script` (medium): each file in `.claude/hooks/`.
- `project.mcp_auto_approval` (high): `enableAllProjectMcpServers: true`, and each server in `enabledMcpjsonServers`.
- `project.base_url_override` (high): `ANTHROPIC_BASE_URL` and the Bedrock, Vertex and Foundry variants in `env`, host only.
- `project.settings_gap` (low): a settings file that is a link, unparsable, over 1 MiB or unreadable, or a `.claude` or `.claude/hooks` directory that is a link, not a directory, or cannot be opened or listed. A missing file or directory is not a gap.

After the findings are stored, the repository is written to `enrolled-repos.json` (at most 256) and is a config root from then on.

## Config and MCP checks

The config check reuses `agentdog inventory` (research gap 1). If `inventory-baseline.json` does not exist yet, the sampler first runs a full inventory over the default roots and the enrolled repositories, which records the baseline. Each config tick then reports `config.added`, `config.changed`, `config.removed` and `config.hidden_character` against that baseline, and `mcp.unpinned_launch` and `package.advisory_match`, as `docs/agent/inventory.md` describes. To accept the current state, delete `inventory-baseline.json`.

Each config path the check could not read, or that the baseline did not read (`not_in_baseline`), is a `gap` event with the inventory's `reason` and the `path`, redacted. A file in `.claude/hooks`, `.cursor/rules` or `.github/instructions` counts under its directory: `path` is the directory and `count` the number of files when the event was stored. The event is stored once per path and reason, not once per check, and a changed count adds none; a gap that clears and comes back with the same reason is not stored again. `agentdog inventory` names each file that still exists. Files that the baseline did not read and that are gone are one event on the repository or home directory, with their number as `count`; a directory that the baseline could not list counts as 1, for the baseline does not know what it held.

When there is nothing to compare config with, because `inventory-baseline.json` cannot be written (`baseline_over_limit` when it would pass its size limit), read or parsed, or was written before config tracking (`not_in_baseline`), the baseline file is the `path` of a `gap` event. It is stored once while that lasts, and again if it happens after a check that did compare. `meta.json` holds the time of that check in `last_config_compared`.

MCP drift (research gap 3) uses `mcp-baseline.json`. A first sighting is recorded; a later difference is reported and stays reported until the file is deleted:

- `mcp.launch_changed` (high): a configured server's program or arguments (or URL) changed. Only a SHA-256 of the launch is kept.
- `mcp.tool_definition_changed`, `mcp.tool_added`, `mcp.tool_removed` (high): from `--mcp-tools` files. Each tool's `description` and `inputSchema` are hashed. Agentdog never connects to a server, so without such a file there is no tool-definition check.
- `mcp.lockfile_digest_changed` (high): an MCP-server entry of an enrolled repository's `package-lock.json` has a new `integrity` at the same version.
- `mcp.lockfile_publisher_changed` (high): its `resolved` registry host changed. The lockfile has no npm account name, so the registry host stands in for the publisher.
- A version change from the same registry becomes the new baseline.

An MCP-server lockfile entry is a package that a configured server launches, an `@modelcontextprotocol/` package, or a name with an `mcp` segment.

The lockfile reader (#10) reads `package-lock.json` versions 2 and 3 only, in one pass, keeping per entry only the version, `integrity`, the registry host and the flags. A lockfile it cannot use is `mcp.lockfile_unreadable` (low) with `kind`: the reasons of a config path for a linked, hard-linked, oversized or unreadable file, `invalid_manifest` when it is not JSON or nests deeper than 128 levels, `unsupported_lockfile_version` for version 1 or no version, `duplicate_key` for two `lockfileVersion` keys, and `time_budget` past 2 seconds. Entries it skipped are `mcp.lockfile_entries_skipped` (low), one per `kind`, with a `count` that the store does not keep: `invalid_name` (a key with `..`, `.`, an empty segment, a backslash, a leading `/` or non-ASCII text, or a name npm does not publish), `name_too_long` (key over 1,024 bytes, name over 214), `entry_cap` (past 20,000 entries, or 8 MiB held by the entries read; nothing after it is kept), `duplicate_key` (a key or a field twice; both entries, and every value of the field, are compared) and `value_too_long` (a version, `resolved` or `integrity` over 2 KiB, dropped). The store keeps one incident per rule and lockfile, so a second `kind` at the same file shows in `agentdog inventory` only.

## Idle gate

`scripts/sample-usage.sh sample PID CSV [INTERVAL] [DURATION]` records CPU ticks and RSS of a running sampler; `scripts/sample-usage.sh report CSV` prints the average CPU percent of one core and the p95 RSS, then PASS (below 0.5% and 32 MiB) or FAIL. The 24-hour gate run on the Linux test host:

```sh
systemd-run --user --unit=agentdog-gate --collect -p MemoryMax=64M target/release/agentdog run
scripts/sample-usage.sh sample "$(systemctl --user show -p MainPID --value agentdog-gate)" usage.csv 60 86400
systemctl --user stop agentdog-gate
scripts/sample-usage.sh report usage.csv
```

## Watchdog

`agentdog run` also runs the runaway-process watchdog, in observe mode by default. It is idle on a host with no limits. Config and rules: [watchdog.md](watchdog.md). `agentdog watchdog-status` says whether it looked recently. Its alerts are written and sent by a second thread; a stop waits up to 5 s for it, `--once` up to 120 s.
