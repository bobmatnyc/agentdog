# Changelog

All notable changes to AgentDog are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `agentdog collect [--port N]` reads host metrics and counts Claude Code and Codex requests, tokens and Claude API errors every 5 s, and serves them on `127.0.0.1` (default port 18463): `/v1/sample` is the last minute as JSON, `/metrics` is Prometheus text. It runs as its own process in the foreground, starts no child process, writes no file and keeps 2 minutes in memory. A value it cannot read has a state and a reason, never 0. No prompt, response, path, session or request id is kept or served. See docs/agent/collector.md. ([#97](https://github.com/bobmatnyc/agentdog/issues/97))
- Watchdog alert records and traces name the parent process, or say it was not readable, and hold the ancestor chain with the reason it ends. For git they hold the subcommand, from a fixed list, or `unknown`; no other word of the command line is kept. ([#91](https://github.com/bobmatnyc/agentdog/issues/91))
- The watchdog records a process the first time an enforcing build would have stopped it, also when an earlier hard record is still in its cooldown, and marks each process seen at or over the hard limit with `over_hard`, on macOS also from the highest footprint the system remembers. It still signals nothing, and `mode = "enforce"` is still refused. ([#91](https://github.com/bobmatnyc/agentdog/issues/91))
- `watchdog/coverage.jsonl` has one short line per completed look, and `scripts/watchdog-report.py` lists what the watchdog would have stopped, what passed the hard limit, and each time it was not looking. ([#91](https://github.com/bobmatnyc/agentdog/issues/91))
- `watchdog-status.json` holds the time of the watchdog's last completed look, and `agentdog watchdog-status` checks it: exit 0 only for a recent, valid file. ([#92](https://github.com/bobmatnyc/agentdog/issues/92))
- `agentdog run` holds a runaway-process watchdog in observe mode. It grades each process's memory footprint (macOS `phys_footprint`, Linux PSS plus swap) and host memory pressure against fixed per-host GiB limits from `watchdog.conf`. It rejects impossible readings before any grade, applies deny-by-default protection rules, and writes bounded traces, alerts and incident files. An alert goes through a configured notify command: `fyi` for a soft hit, `blocker` for a hard one. Every alert states whether host pressure was normal. It never signals a process, and `mode = "enforce"` is refused. See docs/agent/watchdog.md.
- `inventory` hashes every file in a skill folder, not only `SKILL.md`, and names each file changed, added or removed since the baseline (`skill.file_changed`, `skill.file_added`, `skill.file_removed`). The existing limits are shared; every path not read is a gap, and a partly read skill has provenance `unknown`. An existing baseline gains the folder hashes on the next run, which reports `first_run` for them. ([#70](https://github.com/bobmatnyc/agentdog/issues/70))
- `agentdog run`, the phase A sampler: tails Claude Code transcripts and an optional hook-event log by file identity and offset (rotation, truncation and partial lines handled), classifies each tool call as requested, denied, executed or unknown, and keeps events in a 100 MiB store with incident deduplication and a single-instance lock. `agentdog events` prints the store. No tool input, tool output, prompt or config value is stored. ([#8](https://github.com/bobmatnyc/agentdog/issues/8))
- The sampler re-runs the inventory config check against `inventory-baseline.json` on a timer, evaluates a newly seen repository's Claude Code hook commands, MCP auto-approval and base-URL overrides before enrolling it, and reports MCP drift: a changed launch, changed tool definitions from a saved `tools/list` result, and a new digest or registry for an MCP-server lockfile entry. ([#8](https://github.com/bobmatnyc/agentdog/issues/8))
- `scripts/sample-usage.sh` samples a running sampler's CPU and RSS and reports against the idle gate. ([#8](https://github.com/bobmatnyc/agentdog/issues/8))
- `inventory` lists each MCP server in the MCP config files it tracks (harness, file, server name, program name, package name and exact version only), reports a `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx` or `pipx run` launch with no exact version, and matches an exact npm package version against the advisory catalog. No env value, header, URL or other argument is kept; a URL-form package spec yields no name. Tool-definition drift is not covered yet. ([#19](https://github.com/bobmatnyc/agentdog/issues/19))
- `inventory` tracks agent and MCP config files (harness settings with their approval-policy keys, hook definitions, MCP config, rules files) in enrolled repositories (`--repo-root`) and the home directory by path and hash in the baseline, reports each file added, changed or removed since it, and reports zero-width, tag and bidirectional-control characters in rules files by file and line on every run. No finding, report or baseline holds a config value. ([#17](https://github.com/bobmatnyc/agentdog/issues/17))
- `inventory` records each discovered agent harness that agentdog has no log adapter for as a named coverage gap (for example `Cursor: installed, no adapter`), which makes coverage `degraded`, and lists the adapter priority Cursor, Copilot, Gemini CLI. ([#18](https://github.com/bobmatnyc/agentdog/issues/18))
- A Claude Code plugin refusal in the `explain` receipt names each plugin's name, source and path from the init event, with home paths withheld. ([#15](https://github.com/bobmatnyc/agentdog/issues/15))
- A stored `finding` can hold the fields `commit`, `stage`, `line` and `would_block`, for the Git secret check that is not built yet. A value in the wrong form is dropped and named in `redaction.dropped_fields`. `commit`, `stage` and `line` are part of the key only in a finding with a `commit` or a `stage`; the keys of all other findings, and the event version, do not change. ([#9](https://github.com/bobmatnyc/agentdog/issues/9))

- Internal, for the Git secret check that is not built yet: a read-only Git reader. It runs the system `git` only from fixed root-owned paths (`/usr/bin/git` on Linux; the Command Line Tools or Xcode git on macOS), never from `PATH`, with an empty environment, no system or global config, and only the plumbing commands for HEAD, the staged diff and one commit's diff. A repository whose `.git` is a link or a file, holds a link, `commondir` or alternates, or whose `config` or `config.worktree` has an include is a named gap and Git is not run; a config that names a promisor remote or a partial clone is the gap `git_config_fetch`, since a lazy fetch could run a program. Every diff is taken with `--text`, so attributes that mark a file binary cannot hide its lines. Each call has a 10 s limit and an 8 MiB output cap; a missing git, a failure, a timeout or an oversized output is a named gap. No command calls it yet. ([#9](https://github.com/bobmatnyc/agentdog/issues/9))
- Pilot only: `agentdog git enroll --pilot --repo DIR` enrolls one Git repository for the Git secret-check pilot, and `agentdog git undo --pilot` undoes it. Enroll checks the repository through the fixed-path Git reader, records it in `git-pilot.json` in one per-user directory that `--state-dir`, `AGENTDOG_STATE_DIR` and `XDG_STATE_HOME` cannot move (created only when absent, so a second repository is refused), and installs a `pre-commit` hook that never rejects a commit and runs the earlier hook, renamed to `pre-commit.agentdog-prior`, so its decision stands. An earlier hook that reads its own name (`$0`, `basename`) is refused, since it would run under the new name. Undo removes the hook only while its bytes are unchanged, renames the earlier hook back and removes the record last; anything changed since enroll is left in place and named. No step follows a link or replaces an existing file. Without `--pilot` enrolling is refused: it needs the settings unlock, which this build does not have. The scan is not built yet (`scan_not_built`). ([#9](https://github.com/bobmatnyc/agentdog/issues/9))

### Changed

- A watchdog look reads the path, arguments, working directory and cgroup only of large processes and their ancestors, so `sample_secs = 5` costs far less CPU than before. A second thread writes the records and runs the notify command, so a slow command no longer delays the next look. When an ancestor of a large process cannot be read during a look, the new rule `ancestor_unknown` holds that process. No config key changed. ([#91](https://github.com/bobmatnyc/agentdog/issues/91))

### Fixed

- A log line that cannot be written, for example on a full disk, no longer ends `agentdog run`. ([#92](https://github.com/bobmatnyc/agentdog/issues/92))
- The watchdog no longer stores a process's arguments, its working directory or the repository path it matched in traces and incidents. The protection rules still read them in memory. Records written earlier are not changed. ([#89](https://github.com/bobmatnyc/agentdog/issues/89))
- MCP drift no longer skips a `package-lock.json` it cannot parse without a word. It is `mcp.lockfile_unreadable` with `invalid_manifest`, or `unsupported_lockfile_version` for version 1 or no version. The lockfile is read in one pass without holding the whole document, with limits on entries, key and value length, nesting and time; a hard-linked lockfile is refused. Each skipped entry and each duplicate key is counted in `mcp.lockfile_entries_skipped`; both entries of a duplicate key are compared. ([#10](https://github.com/bobmatnyc/agentdog/issues/10))
- One repository or skill folder no longer uses up the scan budget of another. The limits per run are now 2,560 files and 256 MiB, split over the owners: a repository or skill in the baseline keeps its share whatever is added beside it, and 128 files and 16 MiB stay free for new ones. Each path not read is a gap with its limit. After this upgrade, a repository or skill whose share differs from when the baseline was recorded can show `not_in_baseline` gaps for the files read now and not then. They are not findings, and they stay until you delete the baseline and record it again. ([#76](https://github.com/bobmatnyc/agentdog/issues/76))
- A known skill that only a link leads to keeps its part of the scan budget, however many slow links are beside it, when the link names its folder directly and the folder is at most 32 folders deep. Every step of following a link now counts toward the fixed limit, `..` included. Files whose permissions keep them from being read no longer take budget from another repository or skill. ([#80](https://github.com/bobmatnyc/agentdog/issues/80))
- Config checks say what they could not read. On Linux, a hook or rules file whose name is not UTF-8 is hashed and checked; before, it counted as absent. The baseline records the config paths it could not read, and a later run reports them as `not_in_baseline` gaps, not `config.added`. `agentdog run` stores the config paths it cannot read as `gap` events, one per directory and reason with a count, and one when the baseline itself cannot be written or read; its check of a new repository reports a `.claude` or `.claude/hooks` directory that is linked or cannot be opened as `project.settings_gap`. Older baselines still load; in one, a config path that is not UTF-8 is a `not_in_baseline` gap until the baseline is recorded again. ([#73](https://github.com/bobmatnyc/agentdog/issues/73))
- Many skills or config files with long names no longer stop `inventory-baseline.json` from being written, and one large skill or repository no longer costs another its record. The baseline is now `schema_version` 2, up to 96 MiB: a path that could not be read is kept as a 16-byte digest, under the config root or skill that held it. Unread paths that are deleted, also with their skill, link or whole root, stay one `not_in_baseline` gap with a `count`. A skill that could not be read when the baseline was recorded is a gap later, not a new skill. A baseline that would pass the limit is not written and is a `baseline_over_limit` gap. Version 1 baselines still load; an older agentdog reports a version 2 file as unreadable. The file is synced before it is put in place, and runs at the same time do not overwrite each other's baseline. ([#73](https://github.com/bobmatnyc/agentdog/issues/73), [#75](https://github.com/bobmatnyc/agentdog/issues/75))
- A skill root past the 64-root cap that did not exist when the baseline was recorded counts as absent, not unread: a skill added to it later is `skill.unknown_provenance`, not a `not_in_baseline` gap. ([#76](https://github.com/bobmatnyc/agentdog/issues/76))
- `inventory` reports a directory whose listing fails partway as a gap; before, the entries read so far passed for the whole directory, so a tracked config file could be reported removed. Skills whose names are not UTF-8 no longer share one baseline entry on Linux; such a skill in an older baseline is reported as new until the baseline is recorded again. ([#70](https://github.com/bobmatnyc/agentdog/issues/70))
- `inventory --json` escapes invisible formatting characters, such as bidirectional overrides, in file names and paths; `--text` also escapes line separators and Unicode tag characters. ([#70](https://github.com/bobmatnyc/agentdog/issues/70))
- The `explain` receipt withholds the home directory and the user name from `transport.path`, `transport.version`, `managed_policy` paths and `error.detail`, with the plugin-list path rule; the first-run assist report does the same for its `transport.path` and `detail`. ([#63](https://github.com/bobmatnyc/agentdog/issues/63))

## [0.8.1] - 2026-12-15

### Added

- Token usage in the `explain` receipt, or `unknown` when the provider reports none. ([#52](https://github.com/bobmatnyc/agentdog/pull/52), [#43](https://github.com/bobmatnyc/agentdog/issues/43))
- First-run Claude Code assist with one call and a confirmed write. ([#45](https://github.com/bobmatnyc/agentdog/pull/45), [#38](https://github.com/bobmatnyc/agentdog/issues/38))
- First-run detection, consent and decline path for `agentdog`. ([#38](https://github.com/bobmatnyc/agentdog/issues/38))
- Inventory lists oversize launchers apart from first-run coverage gaps. ([#57](https://github.com/bobmatnyc/agentdog/pull/57), [#48](https://github.com/bobmatnyc/agentdog/issues/48))
- Inventory refuses hard-linked manifests and launchers, reported as a `hard_linked` gap. ([#58](https://github.com/bobmatnyc/agentdog/pull/58), [#13](https://github.com/bobmatnyc/agentdog/issues/13))
- Codex session reader for `agentdog models`. ([#33](https://github.com/bobmatnyc/agentdog/issues/33))
- Finder app packaging (`packaging/macos/build-app.sh`) with a local health window, and notarized 0.8.0 disk image listings.

### Changed

- The Source lights row pulses only on completed collector activity.
- The compact native status dashboard and authenticated settings are restored.

### Fixed

- `explain` work directory names are unique under concurrent runs. ([#51](https://github.com/bobmatnyc/agentdog/pull/51), [#50](https://github.com/bobmatnyc/agentdog/issues/50))
- First-run keeps the default allow roots for launcher links. ([#49](https://github.com/bobmatnyc/agentdog/pull/49), [#41](https://github.com/bobmatnyc/agentdog/issues/41))

### Tests and CI

- CI builds, runs clippy and runs the tests for Rust changes on pull requests. ([#47](https://github.com/bobmatnyc/agentdog/pull/47), [#28](https://github.com/bobmatnyc/agentdog/issues/28))
- Parallel-suite flakes made deterministic. ([#56](https://github.com/bobmatnyc/agentdog/pull/56), [#55](https://github.com/bobmatnyc/agentdog/issues/55))
- The setsid grandchild test waits for the process to escape before `sh` exits. ([#54](https://github.com/bobmatnyc/agentdog/pull/54), [#53](https://github.com/bobmatnyc/agentdog/issues/53))
- `explain_hosted_provider_matches_the_build` no longer needs a system `curl`. ([#46](https://github.com/bobmatnyc/agentdog/pull/46), [#44](https://github.com/bobmatnyc/agentdog/issues/44))

### Documentation

- Specification for native first-run detection, consent and decline path. ([#38](https://github.com/bobmatnyc/agentdog/issues/38))
- Installation and release listings point to 0.8.0.

## [0.8.0] - 2026-12-14

Native AgentDog for macOS on Apple silicon and Intel, as Developer ID signed and Apple notarized disk images in a Bedrock edition and a local-only edition. Host health, inventory and local model activity snapshots, a Finder app with a local health window, and a status dashboard with a Source lights row.

[0.8.1]: https://github.com/bobmatnyc/agentdog/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/bobmatnyc/agentdog/releases/tag/v0.8.0
