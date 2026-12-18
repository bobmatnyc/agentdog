# Agentdog phase A design (issue #8)

Scope: std, libc and `serde_json` 1.x (MIT OR Apache-2.0) at the pin `Cargo.toml` already carries (1.0.157 or later; section 8 supersedes the earlier 1.0.146 pin). Agentdog writes only to its own state directory and reads everything else. It installs no hooks and never runs a harness binary; it reads only what Claude Code already writes. The Linux test host comes first, then macOS. Agent instructions live in `docs/agent/`.

## 1. Claude Code on-disk formats and discovery

**Locations.** Transcripts: `<config>/projects/<encoded-cwd>/<session-uuid>.jsonl`, where `<config>` is `$CLAUDE_CONFIG_DIR` or `~/.claude`. The encoded cwd replaces path separators and dots with `-`. Do not decode it; read `cwd` from records. Subagent transcripts live one level deeper, at `<config>/projects/<encoded-cwd>/<session-uuid>/subagents/*.jsonl`, and are tailed too. Other session sibling directories (`<session>/tool-results`) are not tailed. Settings (documented, code.claude.com/docs/en/settings): `~/.claude/settings.json`, `<project>/.claude/settings.json`, `<project>/.claude/settings.local.json`, plus OS-level managed settings. The `cleanupPeriodDays` setting makes Claude Code delete old transcripts, so deletion is a normal event.

The transcript format is not documented. It was inspected on a development machine running Claude Code 2.1, key names and types only. Treat it as versioned and unstable: unknown record types or missing fields become a coverage gap, never a crash.

**Record types seen** (top-level `type`): `user`, `assistant`, `attachment`, `queue-operation`, `permission-mode`, `mode`, `last-prompt`, `ai-title`, `agent-name`, `agent-setting`, `pr-link`, plus other housekeeping types. Only the first three matter for phase A.

**Fields used.**
- Envelope on `user`/`assistant`/`attachment`: `sessionId`, `uuid`, `parentUuid`, `timestamp` (RFC 3339 string), `cwd`, `version`, `gitBranch`, `isSidechain`, `entrypoint`.
- `assistant.message.content[]` blocks: `text`, `thinking`, `tool_use{id,name,input,caller,type}`. `message.stop_reason` is `tool_use`, `end_turn` or `stop_sequence`.
- `user.message.content` is a string (prompt) or an array of `tool_result{tool_use_id,content,is_error?,type}` blocks. `is_error` is boolean and sometimes absent.
- `user.toolUseResult` is a sibling of `message`. It is an object (keys vary by tool, for example `stdout/stderr/interrupted`) or a string. It is present on error results too. `sourceToolAssistantUUID` links back to the assistant record.
- `permission-mode` records carry `permissionMode` (`default`, `auto` seen).
- `attachment.attachment.type` includes `hook_success`, `command_permissions`.

**Fields never stored:** `input`, `content`, `toolUseResult`, `message.text`, `thinking`.

**Outcome classification** (join on `tool_use.id == tool_result.tool_use_id`):

| Outcome | Evidence | Strength |
| --- | --- | --- |
| requested | `tool_use` block exists; no matching `tool_result` yet | log claim of intent only |
| denied | matching `tool_result` with `is_error:true` whose content starts with a marker from a versioned denial-prefix table (permission refusal, user rejection, hook block) | log claim |
| executed | matching `tool_result` with `is_error` false or absent, and `toolUseResult` present | log claim of success, not OS proof |
| unknown | `is_error:true` with no known marker, a result with no `toolUseResult`, a session ending with open requests, or an unrecognised `version` | n/a |

Quoted text in a prompt or tool result is never a request: only `tool_use` blocks in `assistant` records count. OS corroboration (file mtime, process start) is a separate evidence source, out of phase A; the event field `corroboration` stays `none`. The denial-prefix table holds Claude Code's own generated refusal strings, never user content. Fixtures are synthetic, and the table is versioned per Claude Code major version.

**Harness discovery** (never execute a candidate; the `--version` call is therefore not made, version comes from records or the install path name):
- installed: `claude` on `$PATH` (stat only), `~/.local/bin/claude`, plus operator-registered paths; version from the symlink target name or the `version` field of the newest transcript.
- configured: the settings files above exist and parse (key names only).
- observed running: Linux walks `/proc/*/{comm,cmdline,exe}`; macOS uses `libc::proc_listpids` and `proc_pidpath`. Match on executable name `claude`. Unreadable `/proc` entries count as a coverage gap.
- Each state records evidence path, last observation time and log sources found.

## 2. Tailing

Cursor per file: `(dev, ino, size, offset, head_hash)` where `head_hash` is the FNV-1a 64 hash of the first 64 bytes. Persist to `state/cursors.json` by write-temp, fsync, rename, only after the events from that batch are durable in the store (PRD "save cursors only after durable ingestion").

Rules:
- New file: start at offset 0 for files under the session-age window; first-ever observation of a large old file starts at EOF and records a coverage gap. Cap initial backfill at 8 MiB per file.
- Truncation (`size < offset`) or changed `head_hash` with the same inode: reset to 0, count a rotation gap.
- Inode or device changed at the same path: new identity, offset 0. Old identity is finished if the old fd is still held, else gap.
- Deleted file: drop the cursor, count a gap if unread bytes remained.
- Partial last line: carry the unterminated tail in memory and never advance the persisted offset past the last `\n`.
- Line cap 1 MiB: a longer line is skipped to the next `\n` and counted as `oversize`; the event is a gap, not content.
- Backpressure: at most 4 MiB read and 2000 records per file per tick, 16 MiB per tick overall. Remaining bytes are picked up next tick, and a `lag_bytes` counter feeds `health`-style status.
- Unreadable file (EACCES): gap event once per change, retried at the slow interval.

**Polling.** Directory rescan every 15 s (bounded to `projects/*/*.jsonl` and `projects/*/*/subagents/*.jsonl`, stat only); known files stat-polled every 2 s while the file grew in the last 60 s, otherwise every 15 s. Cost: one `stat` per file per tick, for 100 files about 50 syscalls/s worst case, far below 0.5% of a core. This meets the "sampled conditions within two intervals" gate and the 5 s p95 log-to-incident gate. Raw libc inotify (Linux) and kqueue (macOS) are possible with no new crate, but add two unsafe backends, edge cases (overflow, directory watches, fd limits) and little CPU benefit. Recommendation: polling in phase A, event watching only if a measured 24 h run misses the gate.

## 3. Event store

Layout in the state directory: `events/seg-<seq:08>.jsonl`, `cursors.json`, `lock`, `meta.json`.

- Location: Linux `$XDG_STATE_HOME/agentdog` or `~/.local/state/agentdog`; macOS `~/Library/Application Support/agentdog`. Mode 0700 directory, 0600 files. `--state-dir`, then `AGENTDOG_STATE_DIR`, override it.
- Segment target 4 MiB. Total cap 100 MiB: before opening a new segment, delete oldest segments until total + 4 MiB <= cap. Eviction writes a `gap` event (`reason: store_evicted`, first and last seq lost) so lagging readers learn of the loss.
- Crash safety: append whole lines with one `write` to an `O_APPEND` file; fsync after each batch (not each event) and before saving cursors; fsync the directory on segment creation or deletion. Startup reads the last segment and truncates a trailing partial line, recorded as a `store` event. A single-instance lock (`flock` on `lock`) prevents two writers.
- Full filesystem (ENOSPC, EDQUOT): roll back any partial write, set `degraded` in `meta.json`, stop appending and hold cursors (so nothing is lost), keep retrying; never delete anything outside the store.
- Dedup: incident key = FNV-1a 64 (in-repo, about 10 lines, checked against the published test vectors) of `rule | host | session | tool_use_id | action_class`, as 16 hex digits. In phase A, `rule` is `claude.tool_call` and `action_class` is `tool_call`. The key does not include the tool name, so a result whose request was read in an earlier run still maps to the same key. Ingestion skips a `(key, outcome)` pair already seen in an in-memory set rebuilt from the last 2 segments at start (bounded to 100k entries). This gives one incident per distinct action under replay and rotation. Outcome changes (requested to denied/executed) append an update event with the same key. FNV-1a detects change; it does not resist tampering.

**Event schema** (one JSON object per line; absent optional fields are omitted):
`v`(1), `seq`, `observed_at`, `source_time`, `source`{`kind`:"claude-transcript", `file_id`: FNV-1a of dev+ino, `path_ref`: path relative to the config root, `offset`, `line`, `record_uuid`}, `harness`{`name`, `version`}, `session`, `kind` (`tool_request`, `gap`, `harness_state`, `store`), `tool` (name only), `outcome` (`requested|denied|executed|unknown`), `corroboration` (`none`, tool requests only), `key`, `evidence`{`hash`: FNV-1a 64 of the raw record bytes, `len`}, `redaction`{`applied`: bool, `rules`: [ids], `dropped_fields`: [names]}, `gap`{`reason`, `count`, `bytes`, `first_seq`?, `last_seq`?, `subject`?, `detail`?}, `states`{`installed`, `configured`, `running`} on `harness_state`.
The evidence pointer is `(file_id, offset, len, hash)`: re-reading verifies the record is unchanged and is done on demand only.

## 4. Redaction

Store pointers and hashes only. `tool_use.input`, tool output, prompts and thinking are parsed, used for classification and discarded. The event type has no field that can hold them; type, not a filter, enforces this. Record-derived strings (session id, version, tool name, record uuid, timestamp) are a `Token`: `[A-Za-z0-9._:+@-]`, at most 128 bytes, and rejected when a redaction rule matches. Where a short excerpt is unavoidable (an error line for a gap reason), it is an `Excerpt`, which only `redact::excerpt` builds: redacted, then truncated to 120 bytes. Minimal pattern set, hand-written matchers (no regex crate): `AKIA`/`ASIA` + 16 alphanumerics; `ghp_`/`gho_`/`ghs_`/`ghu_`/`ghr_`/`github_pat_` prefixes; `sk-` / `sk-ant-` followed by 20+ token characters; `xox[abprs]-`; `-----BEGIN ... PRIVATE KEY-----`; JWT-shaped `eyJ`+two dot segments; `Bearer` + 20+ token characters; URL userinfo `://user:pass@`; and any 40+ char mixed letter-and-digit run following `key|token|secret|password|authorization` and `=`/`:`. Matches become `[REDACTED:<rule-id>]`.

**Proof test.** A synthetic fixture transcript (inert, generated at test time from string pieces so the secret never appears contiguous in the repository) puts a credential-shaped value in `tool_use.input`, a `tool_result` body, a prompt, and a failing line. Run the full pipeline into a temp state dir, then assert that no byte sequence of the secret (or its halves) appears in any file under the state dir, in `events` output, or in captured stderr. A second test mutates the pipeline to store `input` and asserts the check goes red.

## 5. Service mode

`agentdog run`: foreground loop; one thread; `sigaction` for SIGTERM and SIGINT sets an `AtomicBool`; the loop sleeps in short slices, then on stop finishes the current batch, fsyncs, saves cursors, releases the lock and exits 0. SIGHUP is ignored. Flags: `--interval`, `--state-dir`, `--once` (one tick, for tests).

24 h test-host run, no unit installed: `systemd-run --user --unit=agentdog-gate --collect -p MemoryMax=64M target/release/agentdog run` (fallback `setsid nohup ... &` with a recorded pid file). Stop with `systemctl --user stop`. Measurement script `scripts/sample-usage.sh` (separate process, outside the monitored tree): every 60 s read `/proc/<pid>/stat` fields 14+15 (utime+stime ticks, divide by `getconf CLK_TCK`) and `/proc/<pid>/status` `VmRSS`, append `epoch,cpu_ticks,rss_kb` to a CSV. Report: CPU% = delta ticks / (CLK_TCK x wall seconds) averaged over 24 h, p95 of RSS. Include a synthetic writer replaying fixture lines at 100/s for the timeliness gate in a separate 10 min run. macOS uses `ps -o cputime=,rss= -p <pid>` in the same loop.

## 6. CLI surface

Unchanged: `agentdog health`, `--version`. Added: `agentdog run`; `agentdog events [--since <rfc3339|duration>] [--json|--text] [--limit N]` (reads the store, no daemon needed); `agentdog harnesses [--json|--text]` (discovery snapshot with installed/configured/running, evidence, coverage gaps); `agentdog harnesses add <path>` is deferred. Exit codes follow the existing `health` convention. JSON is read with `serde_json::Value`; no derive macros are used.

## 7. Work breakdown

1. **Storage, schema and redaction:** `serde_json` dependency, FNV-1a, event schema with `Token`/`Excerpt`, `redact()`, state directory helpers, `store` module (segments, cap, eviction, torn-line recovery, lock, dedup, ENOSPC). Tests: FNV-1a vectors, redaction per rule family, eviction at cap with a small cap, torn-write recovery, ENOSPC via a size-limited test shim, dedup across reopen. Redaction moved here from step 2 because the schema's `Token` type depends on it.
2. **Claude transcript decoder and classifier:** record decoding, outcome table, denial-prefix table. Tests: synthetic fixtures for quoted example, denied, executed, requested, unknown, unknown version, unknown record type as a gap.
3. **Tailer:** cursors, rotation, truncation, partial lines, oversize, backpressure. Tests in temp dirs: rotate, truncate, replay duplicates, remove read access, crash between store write and cursor save yields one incident.
4. **Discovery and CLI:** `harnesses`, `events`, Linux `/proc` and macOS libc process scan behind `collect`-style cfg modules. Tests: PATH/settings fixtures, inactive vs running harness, health output unchanged.
5. **`run` and usage script:** signal loop, lock, `--once`, `scripts/sample-usage.sh`, the secret-absence test (section 4) end to end. Tests: SIGTERM clean exit and cursor persisted; second instance refused; 10 min 100 rec/s replay on the Linux host.

Agent-facing instructions: `docs/agent/sampler.md` (the repository uses `docs/agent/`, not `docs/agents/`).

## Risks and open questions
- Transcript format is undocumented and changes between versions; confirm a "unknown version = gap" policy and who owns the denial-prefix table.
- Denial detection by content prefix reads tool_result text; reading (but never storing) it is accepted.
- `is_error` alone cannot separate a failed run from a refusal; the "unknown" bucket may be large.
- Subagent transcripts were found under `<session>/subagents/` on macOS; confirm the same layout on the Linux host.
- macOS process listing with `proc_pidpath` needs some entries' privileges; a Node-based install shows as `node`, not `claude`.
- Polling intervals (2 s/15 s) and 4 MiB segment size are proposals pending the first 24 h measurement.

## 8. Amendments for the v2 branch (rebased on the inventory work)

The first draft predates `src/inventory/` (#12, #17, #19), `src/sha256.rs` and the explain redactor. Where this section and the sections above disagree, this section wins.

- **Dependencies.** No new crate. `serde_json` stays at the `Cargo.toml` pin (1.0.157, owner ruling).
- **Hashes.** Evidence hashes, cursor head hashes and baseline fingerprints use SHA-256 (`src/sha256.rs`). FNV-1a 64 is kept only for incident dedup keys, where a collision costs one merged incident and nothing an attacker can use. `source.file_id` is `<dev>:<ino>` in plain text.
- **Redaction.** One module, `src/redact.rs`. It keeps the explain-era rule set and API (`redact`) and gains `rules_matching`, `excerpt` and `EXCERPT_MAX` for stored excerpts.
- **State directory.** The sampler shares the inventory state directory (`--state-dir`, else `AGENTDOG_STATE_DIR`, else the platform default in section 3). Its files are `events/`, `cursors.json`, `lock`, `meta.json`, `enrolled-repos.json` and `mcp-baseline.json`; none collides with `inventory-baseline.json`.
- **Config integrity in the sampler (research gap 1).** Each slow tick calls `inventory::config_check`, which runs the existing `config::scan`, `config::findings` and `mcp::findings` against `inventory-baseline.json`. When no baseline exists, the sampler first runs a full `inventory::run` over the default roots plus the enrolled repositories, so the skill section is recorded too and a later `agentdog inventory` run against the same directory is not misled by an empty skill section. Findings become `finding` events; only whitelisted name fields are copied, each through `redact`.
- **MCP drift (research gap 3).** `inventory::mcp::drift` keeps `mcp-baseline.json`: a SHA-256 of each server's launch (program and arguments, never rendered), a SHA-256 per tool of `description` and `inputSchema` from an MCP `tools/list` result, and per MCP-server lockfile entry the version, `integrity` digest and registry host of `resolved`. A first sighting is recorded; a later difference is a finding (`mcp.launch_changed`, `mcp.tool_definition_changed`, `mcp.tool_added`, `mcp.tool_removed`, `mcp.lockfile_digest_changed`, `mcp.lockfile_publisher_changed`). Agentdog never connects to a server, so tool lists come only from files the operator names with `--mcp-tools`. The lockfile has no npm account name; "publisher" here is the registry host.
- **Repository discovery (research gap 8).** A `cwd` seen in a transcript or hook-event record, or a `--repo-root`, that is not yet enrolled is evaluated by `inventory::project::evaluate` before it is enrolled: hook commands in `.claude/settings.json` and `.claude/settings.local.json` (event, matcher, program name and a SHA-256 of the command), scripts in `.claude/hooks/`, MCP auto-approval (`enableAllProjectMcpServers`, `enabledMcpjsonServers`) and base-URL overrides in `env` (host only). The repository is written to `enrolled-repos.json` only after the findings are durable, and from then on it is a config root for gap 1.
- **CLI.** `agentdog run` and `agentdog events` ship. `agentdog harnesses` (section 6) is deferred.

## 9. Hook-event JSONL decoder

Claude Code writes no hook log of its own, and agentdog installs no hook. An operator who wants hook events configures a command hook that appends its stdin to a file, and passes that file with `--hook-log`. Each line is one hook input object.

Fields read: `hook_event_name`, `session_id`, `cwd`, `tool_name`, `tool_use_id`. Fields never read or stored: `tool_input`, `tool_response`, `prompt`, `message`, `transcript_path`.

| `hook_event_name` | Outcome |
| --- | --- |
| `PreToolUse`, `PermissionRequest` | requested |
| `PostToolUse` | executed |
| `PostToolUseFailure` | unknown |
| `SessionStart`, `UserPromptSubmit`, `Stop` and others | no tool event; `cwd` feeds repository discovery |

With a `tool_use_id`, the incident key is the transcript key (`claude.tool_call | host | session | tool_use_id | tool_call`), so a hook event and the transcript record of the same call merge into one incident. Without one, the key adds the file identity and offset, so each line is its own incident. A line that is not a JSON object, or has no `hook_event_name`, is a `gap` (`unknown_record`). The tailer is the transcript tailer: same cursors, rotation, truncation and partial-line rules.
