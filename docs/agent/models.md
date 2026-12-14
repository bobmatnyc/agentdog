# `agentdog models`

Lists the models used on this machine and how much, from local evidence only. It reads Claude Code session logs, asks local model runtimes on loopback which models they hold, and names other agent clients the inventory finds. It needs no account and no sign-in, and it runs in the local-only build.

```sh
agentdog models [--json | --text] [--claude-projects DIR] [--bin-root DIR]...
                [--ollama-port PORT] [--llama-server-port PORT]
```

Output is JSON by default. Exit code 0 means a report was printed, including one where a source is absent or unreadable. Exit code 2 means a usage error.

| Option | Meaning | Default |
| --- | --- | --- |
| `--claude-projects DIR` | Claude Code projects directory to read | `$CLAUDE_CONFIG_DIR/projects` when `CLAUDE_CONFIG_DIR` is set, else `~/.claude/projects` |
| `--bin-root DIR` | bin directory to search for agent clients; repeats; replaces the inventory's default scan roots | the inventory defaults |
| `--ollama-port PORT` | Ollama port on `127.0.0.1` | `11434` |
| `--llama-server-port PORT` | llama-server port on `127.0.0.1` | `8080` |

## Sources

| `source` | What is read | Counts |
| --- | --- | --- |
| `claude-code` | Every `*.jsonl` file under the projects directory, including subagent transcripts, up to four directory levels deep. Links are not followed. | prompts, requests and tokens as recorded |
| `ollama` | `GET /api/ps` (loaded models) and `GET /api/tags` (installed models) on `127.0.0.1` | unknown |
| `llama-server` | `GET /v1/models`, falling back to `GET /props`, on `127.0.0.1` | unknown |
| a client harness, such as `codex` | Agent CLI launchers and npm packages found by the [inventory](inventory.md) scan. Nothing is read from the client's own files. | unknown |

The runtime probes connect to the literal address `127.0.0.1`, with no name lookup, a 300 ms connect timeout and a 2 s read timeout, and read at most 1 MiB. A refused connection means the runtime is `absent`. That is a normal result, not an error. Agentdog makes no other network call from this command.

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
| `message.usage` | `input_tokens`, `output_tokens`, `cache_read_input_tokens`, `cache_creation_input_tokens` |

A **human prompt** is a `user` record that is not meta, not a sidechain, not a compact summary and not a tool result, whose content is text or images. Text that starts with a harness tag, such as `<task-notification>`, `<system-reminder>` or `<local-command-stdout>`, is not a prompt, and neither is an `[Request interrupted by user` marker. A slash command (`<command-name>`) is a prompt. A prompt is counted against the model of the next model request in the same file. A prompt with no later request in its file is counted in a row whose model is `null`.

A **model request** is a distinct `(message.id, requestId)` pair on an `assistant` record. Claude Code writes one record per content block, so one request often spans several lines with the same ids and the same usage. Its tokens are counted once.

A line that is not valid JSON is skipped and counted in `malformed_lines`. A line longer than 16 MiB is skipped and counted in `oversize_lines`. Neither stops the scan.

## Unknown is not zero

Every count is a number only when Agentdog read it. Otherwise it is `null` in JSON and `unknown` in text, and the row's `counts` field says why:

| `counts` | Meaning |
| --- | --- |
| `reported` | every count in the row was read from a record |
| `partial` | some requests carried no token count; each affected token field is `null` and `requests_without_usage` says how many |
| `unknown` | the source does not record usage: a runtime probe or a discovered client |

A cache token field is `null` when no request in the row reported it.

## Report shape

```json
{
  "schema": "agentdog.models/v1",
  "sources": [
    {"source": "claude-code", "status": "read", "files": 1, "malformed_lines": 1, "oversize_lines": 0, "unreadable_files": 0, "truncated": false},
    {"source": "ollama", "status": "absent", "endpoint": "127.0.0.1:11434"},
    {"source": "llama-server", "status": "absent", "endpoint": "127.0.0.1:8080"},
    {"source": "codex", "status": "discovered", "usage": "unknown"}
  ],
  "models": [
    {"model": "fixture-model", "source": "claude-code", "state": null,
     "first_seen": "2026-12-14T12:00:01Z", "last_seen": "2026-12-14T12:00:03Z",
     "prompts": 1, "requests": 2, "input_tokens": 24, "output_tokens": 8,
     "cache_read_input_tokens": null, "cache_creation_input_tokens": null,
     "requests_without_usage": 0, "counts": "reported"}
  ]
}
```

The report carries no collection time, so that two runs over unchanged input are byte-identical.

Source `status` values: `read` or `absent` for `claude-code` (and `unreadable` when the directory cannot be listed); `running`, `absent`, `unresponsive` or `unrecognized` for a runtime; `discovered` for a client. A runtime model row has `state` `loaded` or `installed`.

`truncated` is `true` when the scan stopped at its limit of 200,000 files; the counts are then a lower bound and every row's `counts` is `partial`.

A full read costs time in proportion to the logs: on a host with 28 GB of transcripts in 39,547 files it took 74 s wall time, 32 s CPU, and 55 MB peak resident memory.

## Privacy

No prompt text, response text, tool input or tool output appears in stdout, stderr or any file. Agentdog keeps only counts, model names and timestamps; a model name is cut to 200 characters with control characters replaced.

`models` writes no file. It has no cursor or state file: each run reads every transcript from the start, so two runs over unchanged logs print identical reports. There is no daemon, service or database.

## Builds

`models` is in every build. The local-only build is `cargo build --release --no-default-features`; it leaves out the `cloud-account` feature (the `account` commands) and the `hosted-explain` feature (the `explain` providers that call a hosted model), so it makes no network call except to `127.0.0.1`. See the [product requirements](../PRD.md#local-only-build).

Test: `tests/models.rs`.
