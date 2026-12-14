# `agentdog inventory`

Lists installed agent skills, global npm packages and agent CLI launchers. Raises a finding for a package whose exact version matches a malicious-release advisory, and for a skill that is new or changed since the recorded baseline. Issue #12.

## Usage

```sh
agentdog inventory [--json | --text]
agentdog inventory --skill-root DIR --npm-root DIR --bin-root DIR --allow-root DIR --state-dir DIR
```

With no root option, the default root table in `src/inventory/roots.rs` is used: per-user skill directories, global `node_modules` directories and bin directories. Any root option replaces the whole default table, so a test never reads the home directory.

Exit codes: 0 when at least one root was scanned, including with gaps or findings; 1 when no root could be scanned; 2 for a usage error.

## What it reads

- Directory listings of each root, one level deep (two for `@scope` npm directories).
- `SKILL.md` in each skill directory: only the front-matter `name` and `version` (top level, or `version` under `metadata:`) are kept. The rest of the file is streamed into a SHA-256 hash and dropped.
- `package.json` in each npm package: only `name`, `version` and the `bin` names are kept. The file is hashed.
- Launchers in bin directories named in `src/inventory/catalog.rs`: file type, mode and a SHA-256 hash. No version, because a version would need the binary to run.
- `inventory-baseline.json` in `--state-dir`.

## What it never does

- It never executes, sources or loads anything it finds. Versions come from manifests only.
- It never follows a link without checking it. Each link is resolved one hop at a time, at most 8 hops, with cycle detection, and the target must sit under a scan root or an `--allow-root`. The file is then reopened from `/` with `O_NOFOLLOW` on every component, so a link swapped in after the check fails the open.
- It writes nothing except the `--state-dir` directory (mode 0700, if absent) and the baseline in it, on the first run only.
- It never drops a candidate silently. Every link, directory or launcher-named file it skips is listed under `gaps` with a reason; the one exception is a launcher-named file without an execute bit, which is not a launcher.

## Limits

Fixed per run: 2,000 files hashed, 256 MiB hashed, 64 MiB per file, 1 MiB per `package.json`, 10 s wall time, 256 candidates per directory, 4,096 raw entries per directory listing, 64 roots. A candidate is a link or a directory (a launcher-named file in a bin directory). Links are processed before directories, so the per-directory cap never hides a link, and every candidate past the cap is listed with `dir_entry_cap`.

## Output

- `items`: one per canonical target. `aliases` lists every directory entry that reached it, with `linked` and `hops`.
- `findings`: `package.advisory_match`, `skill.unknown_provenance`, `skill.changed_since_baseline`.
- `gaps`: path and reason. Reasons: `dangling`, `cycle`, `outside_roots`, `permission_denied`, `too_deep`, `not_regular_file`, `not_directory`, `changed_during_scan`, `io_error`, `file_budget`, `byte_budget`, `time_budget`, `dir_entry_cap`, `root_cap`, `over_size_cap`, `invalid_manifest`, `identity_mismatch`, `missing_manifest`, `unset_env`.
- `links`: count of link entries, how many resolved, and unresolved counts by reason.
- `baseline.status`: `not_configured`, `first_run`, `loaded` or `unreadable`.

## Baseline

The first run with `--state-dir` writes the canonical path and hash of every hashed skill and reports `first_run` with no provenance findings. Later runs compare against it and never rewrite it. To accept the current state, delete `inventory-baseline.json`.

The hash covers `SKILL.md` only, not other files in the skill directory.
