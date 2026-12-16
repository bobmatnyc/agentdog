# `agentdog inventory`

Lists installed agent skills, global npm packages and agent CLI launchers. Raises a finding for a package whose exact version matches a malicious-release advisory, and for a skill that is new or changed since the recorded baseline.

## Usage

```sh
agentdog inventory [--json | --text]
agentdog inventory --skill-root DIR --npm-root DIR --bin-root DIR --allow-root DIR --deny-root DIR --state-dir DIR
```

With no root option, the default root table in `src/inventory/roots.rs` is used: per-user skill directories, global `node_modules` directories, bin directories, extra allowed link destinations and the credential deny list. Supplying a scan or allow root replaces the default scan and allow roots. Explicit roots are exclusive: there is no merge with the defaults, and `--allow-root` alone scans nothing (exit 1). The deny rows always apply, also inside an allow root.

Exit codes: 0 when at least one root was scanned, including with gaps or findings; 1 when no root could be scanned; 2 for a usage error, or when `HOME` is unset or not absolute (`unset_env`). Agentdog uses `HOME` to locate sensitive directories, including when you specify scan roots. It prints the reason on stderr if it cannot start.

## What it reads

- Directory listings of each root, one level deep (two for `@scope` npm directories).
- `SKILL.md` in each skill directory: only the front-matter `name` and `version` (top level, or `version` under `metadata:`) are kept. The rest of the file is streamed into a SHA-256 hash and dropped.
- `package.json` in each npm package: only `name`, `version` and the `bin` names are kept. The file is hashed.
- Launchers in bin directories named in `src/inventory/catalog.rs`: file type, mode and a SHA-256 hash. No version, because a version would need the binary to run.
- `inventory-baseline.json` in `--state-dir`.

## Where links may lead

Each link is resolved one hop at a time with `lstat` and `readlink`, at most 8 hops, with cycle detection. The canonical target is then checked, before anything is opened:

1. **Deny list.** A target under a deny root is refused with `sensitive_path`. The built-in rows are `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gcloud`, `~/.config/gh`, `~/.kube`, `~/.docker`, `~/.netrc` and `~/Library/Keychains`. Any `.config/<name>` whose name contains "token" is also denied; both names compare in any case. A deny root matches by path and by file identity: its `(st_dev, st_ino)` is recorded at startup, as given and resolved, and every ancestor of a target is `lstat`ed before an open. A case variant such as `~/.SSH` on a case-insensitive volume, or a firmlink spelling, still matches. `--deny-root` adds rows. A scan root inside a deny root is not listed.
2. **Allowed roots.** Otherwise the target must sit under a scan root or an allow root, or it is refused with `outside_roots`. The default bin roots are `$NPM_CONFIG_PREFIX/bin` (when set), `~/.local/bin`, `~/.npm-global/bin`, `/usr/local/bin`, `/opt/homebrew/bin` and `/usr/bin`. The default allow rows are `~/.local`, `/usr/local` and `/opt/homebrew`, so a launcher in a default bin root that links into a native installer's `~/.local/share/<client>/versions/` or a Homebrew `Cellar` or `Caskroom` is found. The home directory as a whole is not allowed: a skill linked to a checkout elsewhere under home needs `--allow-root`.

A manifest (`SKILL.md`, `package.json`) that is itself a link is never opened. It is reported as `sensitive_path` when its target is in a denied location, otherwise `linked_manifest`. A linked skill or package directory is fine; only the manifest file must be a regular file.

The file is opened from `/` with `O_NOFOLLOW` on every component, so a link swapped in after the check fails the open with `changed_during_scan`.

A path check cannot see a hard link: a manifest or launcher hard-linked to a file in a denied location has a clean path. So after the open, the link count of the open file is read with `fstat`. A manifest or launcher with more than one link is not read or hashed and is reported as `hard_linked` (issue 13). Like every gap other than an oversize launcher, it makes first-run coverage `degraded`.

## What it never does

- It never executes, sources or loads anything it finds. Versions come from manifests only.
- It opens no network connection. The code has no socket, DNS or HTTP call, and its only dependencies are `libc` and `serde_json`. A root on a network-mounted filesystem is still read through that filesystem.
- It never opens, hashes or prints the hash of a file in a denied location.
- It writes nothing except the `--state-dir` directory (mode 0700, if absent) and the baseline in it, on the first run only.
- It does not print raw control characters. JSON output is escaped by the JSON encoder. `--text` output escapes a backslash as `\\` and every control or invisible formatting character as `\u{..}`.

## Candidates and what is skipped without a gap

A candidate is an entry the scan tries to inventory. In skill and npm roots, a candidate is a link or directory whose name does not start with `.`. In bin roots, it is a link or regular file whose name is in the launcher table.

Every candidate the scan cannot inventory is listed under `gaps` with a reason. These entries are not candidates and are skipped without a gap:

- dot-named entries in skill and npm roots (for example `node_modules/.bin` and `.package-lock.json`);
- regular files and special files in skill and npm roots;
- in bin roots, entries whose name is not in the launcher table, and launcher-named directories or special files;
- a launcher-named file without an execute bit, which is not a launcher.

## Limits

Fixed per run: 2,000 files hashed, 256 MiB hashed, 64 MiB per file, 1 MiB per `package.json`, 10 s wall time, 256 candidates per directory, 4,096 raw entries per directory listing, 64 scan and allow roots. Deny roots do not count against the root cap.

- **Candidate cap.** Links are processed before directories, so the 256-candidate cap never hides a link. Every candidate past the cap is listed with `dir_entry_cap`.
- **Raw-entry cap.** Listing stops after 4,096 entries in the order the OS returns them, before candidates are selected. The directory itself gets one `dir_entry_cap` gap; the entries not read are not named, because they were never seen.

## Output

- `items`: one per canonical target. `aliases` lists every directory entry that reached it, with `linked` and `hops`.
- `findings`: `package.advisory_match`, `skill.unknown_provenance`, `skill.changed_since_baseline`.
- `gaps`: path and reason. Reasons: `dangling`, `cycle`, `outside_roots`, `sensitive_path`, `linked_manifest`, `permission_denied`, `too_deep`, `not_regular_file`, `not_directory`, `changed_during_scan`, `io_error`, `file_budget`, `byte_budget`, `time_budget`, `dir_entry_cap`, `root_cap`, `over_size_cap`, `invalid_manifest`, `identity_mismatch`, `missing_manifest`, `unset_env`, `hard_linked`.
- `adapter_gaps`: one entry per discovered agent harness (launcher or npm package) that agentdog has no log adapter for, with `harness`, `name`, `reason` (`no_adapter`), `text` (for example `Cursor: installed, no adapter`) and `found`, the entry paths that found it. No harness has an adapter yet, so every discovered harness is listed. The adapter marker is per entry in `src/inventory/catalog.rs` (issue 18).
- `adapter_priority`: the planned adapter order, `Cursor`, `Copilot`, `Gemini CLI`.
- `links`: count of link entries, how many resolved, and unresolved counts by reason.
- `coverage`: `ok` only when there is no gap and no adapter gap; otherwise `degraded`. `--text` prints each adapter gap as `GAP no_adapter <text> (<paths>)`, followed by the adapter priority line.
- `roots`: every scan root with `scanned`, `absent` or `gap`, and every allow and deny root.
- `baseline.status`: `not_configured`, `first_run`, `loaded` or `unreadable`.

## Baseline

The first run with `--state-dir` writes the canonical path and hash of every hashed skill and reports `first_run` with no provenance findings. Later runs compare against it and never rewrite it. To accept the current state, delete `inventory-baseline.json`.

The hash covers `SKILL.md` only, not other files in the skill directory.
