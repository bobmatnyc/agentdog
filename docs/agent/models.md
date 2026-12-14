# `agentdog models`

Lists the models used on this machine and how much, from local evidence only. It reads Claude Code session logs, asks local model runtimes on loopback which models they hold, and names other agent clients the inventory finds. It needs no account and no sign-in, and it runs in the local-only build.

```sh
agentdog models [--json | --text] [--all] [--claude-projects DIR] [--bin-root DIR]...
                [--ollama-port PORT] [--llama-server-port PORT]
```

Output is JSON by default. Exit code 0 means a report was printed, including one where a source is absent or unreadable. Exit code 2 means a usage error.

| Option | Meaning | Default |
| --- | --- | --- |
| `--all` | read transcripts of any age | only transcripts modified in the last 7 days |
| `--claude-projects DIR` | the one Claude Code projects directory to read | both `$CLAUDE_CONFIG_DIR/projects` (when `CLAUDE_CONFIG_DIR` is set) and `~/.claude/projects`, each read once |
| `--bin-root DIR` | bin directory to search for agent clients; repeats; replaces the inventory's default scan roots | the inventory defaults |
| `--ollama-port PORT` | Ollama port on `127.0.0.1` | `11434` |
| `--llama-server-port PORT` | llama-server port on `127.0.0.1` | `8080` |

## Sources

| `source` | What is read | Counts |
| --- | --- | --- |
| `claude-code` | Every `*.jsonl` file in the window under each projects directory, including subagent transcripts, up to four directory levels deep. Links are not followed. One source entry per directory. | prompts, requests and tokens as recorded |
| `ollama` | `GET /api/ps` (loaded models) and `GET /api/tags` (installed models) on `127.0.0.1` | unknown |
| `llama-server` | `GET /v1/models`, falling back to `GET /props`, on `127.0.0.1` | unknown |
| a client harness, such as `codex` | Agent CLI launchers and npm packages found by the [inventory](inventory.md) scan. Nothing is read from the client's own files. | unknown |

The runtime probes connect to the literal address `127.0.0.1`, with no name lookup, a 300 ms connect timeout and a 2 s read timeout, and read at most 1 MiB. A refused connection means the runtime is `absent`. That is a normal result, not an error. Agentdog makes no other network call from this command.

## Window

By default `models` reads only transcripts whose modification time is within the 7 days before the run. Older files are skipped unread and counted in each directory's `files_outside_window`. `--all` reads every transcript. The JSON field `window` is `7d` or `all`, and the first line of `--text` output states the window. A transcript modified in the window is read whole, so a row can include records older than 7 days from a long-running session.

The window is computed from the clock on each run; nothing is stored between runs.

## Directories

Without `--claude-projects`, both `$CLAUDE_CONFIG_DIR/projects` and `~/.claude/projects` are read. Each path is resolved to its canonical form, and a path already read is not read again, so a `CLAUDE_CONFIG_DIR` that names or links to `~/.claude` is read once. Each directory read is its own `claude-code` source entry with its `path`. Requests and prompts are counted once across all directories, so a transcript copied into both is not counted twice.

## Claude Code records

Each line of a transcript is one JSON record. Agentdog reads these fields and ignores the rest:

| Field | Use |
| --- | --- |
| `type` | `user` or `assistant`; other record types are skipped |
| `timestamp` | first and last time per model |
| `uuid` | counts a prompt once when a transcript is copied into a resumed session |
| `isMeta`, `isSidechain`, `isCompactSummary`, `toolUseResult` | exclude records that are not human prompts |
| `message.content` | only its shape: a string or a list of block types. The text is never kept. |
| `message.model` | the model row; `<synthetic>` (a client-side error placeholder) is skipped |
| `message.id`, `requestId` | count each model request once |
| `toolUseResult` (as a raw key) | a line carrying the unescaped `"toolUseResult":` key is a tool result and is skipped before JSON parsing |
| `message.usage` | `input_tokens`, `output_tokens`, `cache_read_input_tokens`, `cache_creation_input_tokens` |

A **human prompt** is a `user` record that is not meta, not a sidechain, not a compact summary and not a tool result, whose content is text or images. Text that starts with a harness tag, such as `<task-notification>`, `<system-reminder>` or `<local-command-stdout>`, is not a prompt, and neither is an `[Request interrupted by user` marker. A slash command (`<command-name>`) is a prompt. A prompt is counted against the model of the next model request in the same file. A prompt with no later request in its file is counted in a row whose model is `null`.

A **model request** is a distinct `(message.id, requestId)` pair on an `assistant` record. Claude Code writes one record per content block, so one request often spans several lines with the same ids. An early record can carry a placeholder `output_tokens` that a later record replaces, so the usage of the last record for that pair is the one counted.

A line that is not valid JSON is skipped and counted in `malformed_lines`. A line longer than 16 MiB is skipped and counted in `oversize_lines`. Neither stops the scan.

## Unknown is not zero

Every count is a number only when Agentdog read it. Otherwise it is `null` in JSON and `unknown` in text, and the row's `counts` field says why:

| `counts` | Meaning |
| --- | --- |
| `reported` | every count in the row was read from a record, and no input was dropped |
| `partial` | some requests carried no token count (each affected token field is `null` and `requests_without_usage` says how many), or some input was dropped: a malformed, oversize or unreadable line or file, or a truncated scan, in any directory |
| `unknown` | the source does not record usage: a runtime probe, a discovered client, or the `null`-model row of prompts no request answered, whose token fields are `null` |

A cache token field is `null` when no request in the row reported it.

## Report shape

```json
{
  "schema": "agentdog.models/v1",
  "window": "7d",
  "sources": [
    {"source": "claude-code", "status": "read", "path": "/Users/me/.claude/projects", "files": 1,
     "files_outside_window": 0, "malformed_lines": 0, "oversize_lines": 0, "unreadable_files": 0, "truncated": false},
    {"source": "ollama", "status": "absent", "endpoint": "127.0.0.1:11434"},
    {"source": "llama-server", "status": "absent", "endpoint": "127.0.0.1:8080"},
    {"source": "codex", "status": "discovered", "usage": "unknown"}
  ],
  "models": [
    {"model": "fixture-model", "source": "claude-code", "state": null,
     "first_seen": "2026-12-14T12:00:00Z", "last_seen": "2026-12-14T12:00:03Z",
     "prompts": 1, "requests": 2, "input_tokens": 24, "output_tokens": 8,
     "cache_read_input_tokens": null, "cache_creation_input_tokens": null,
     "requests_without_usage": 0, "counts": "reported"}
  ]
}
```

The report carries no collection time, so that two runs over unchanged input are byte-identical.

Source `status` values: `read` or `absent` for `claude-code` (`unreadable` when the directory cannot be listed, `unavailable` when neither `HOME` nor `CLAUDE_CONFIG_DIR` names one); `running`, `absent`, `unresponsive` or `unrecognized` for a runtime; `discovered` for a client. A runtime model row has `state` `loaded` or `installed`.

`truncated` is `true` when the scan stopped at its limit of 200,000 files; the counts are then a lower bound and every row's `counts` is `partial`.

Cost grows with the logs read. On a host with 28 GB of transcripts, measured with the release local-only build: the default window read 16,618 files in 31 s wall time (17 s CPU, 78 MB peak resident memory); `--all` read 39,602 files in 77 s (42 s CPU, 145 MB).

## Privacy

No prompt text, response text, tool input or tool output appears in stdout, stderr or any file. Agentdog keeps only counts, model names and timestamps; a model name is cut to 200 characters with control characters replaced.

`models` writes no file. It has no cursor or state file: each run reads every transcript in the window from the start, so two runs over unchanged logs print identical reports. There is no daemon, service or database.

## Builds

`models` is in every build. The local-only build is `cargo build --release --no-default-features`; it leaves out the `cloud-account` feature (the `account` commands) and the `hosted-explain` feature (the `explain` providers that call a hosted model), so it makes no network call except to `127.0.0.1`. See the [product requirements](../PRD.md#local-only-build).

Test: `tests/models.rs`.
