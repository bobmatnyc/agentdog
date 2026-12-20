# `agentdog inventory`

Lists installed agent skills, global npm packages and agent CLI launchers. Raises a finding for a package whose exact version matches a malicious-release advisory, and for a skill that is new or changed since the recorded baseline, naming each changed, added or removed file in its folder (see [Skill folders](#skill-folders)). Tracks agent and MCP config files by path and hash, and checks rules files for hidden characters (see [Config files](#config-files)). Lists the MCP servers those files configure and flags a launch with no exact version (see [MCP servers](#mcp-servers)).

## Usage

```sh
agentdog inventory [--json | --text]
agentdog inventory --skill-root DIR --npm-root DIR --bin-root DIR --allow-root DIR --deny-root DIR --repo-root DIR --state-dir DIR
```

With no root option, the default root table in `src/inventory/roots.rs` is used: per-user skill directories, global `node_modules` directories, bin directories, extra allowed link destinations, the credential deny list, and the home directory as the user config root. `--repo-root` enrolls a repository checkout for config tracking; like every explicit root, it replaces the defaults, including the home config root. Supplying a scan or allow root replaces the default scan and allow roots. Explicit roots are exclusive: there is no merge with the defaults, and `--allow-root` alone scans nothing (exit 1). The deny rows always apply, also inside an allow root.

Exit codes: 0 when at least one root was scanned, including with gaps or findings (a config root counts, so a default run with an existing home directory exits 0); 1 when no root could be scanned; 2 for a usage error, or when `HOME` is unset or not absolute (`unset_env`). Agentdog uses `HOME` to locate sensitive directories, including when you specify scan roots. It prints the reason on stderr if it cannot start.

## What it reads

- Directory listings of each root, one level deep (two for `@scope` npm directories), and of each skill directory.
- `SKILL.md` in each skill directory: only the front-matter `name` and `version` (top level, or `version` under `metadata:`) are kept. The rest of the file is streamed into a SHA-256 hash and dropped.
- Every other file in each skill directory, at any depth up to 8: streamed into a SHA-256 hash and dropped (see [Skill folders](#skill-folders)).
- `package.json` in each npm package: only `name`, `version` and the `bin` names are kept. The file is hashed.
- Launchers in bin directories named in `src/inventory/catalog.rs`: file type, mode and a SHA-256 hash. No version, because a version would need the binary to run.
- Agent and MCP config files at the fixed paths listed under [Config files](#config-files): streamed into a SHA-256 hash. Only rules files and MCP server files are kept in memory, for the hidden-character check and the server list, and then dropped.
- `inventory-baseline.json` in `--state-dir`.

## Where links may lead

Each link is resolved one hop at a time with `lstat` and `readlink`, at most 8 hops, with cycle detection. The canonical target is then checked, before anything is opened:

1. **Deny list.** A target under a deny root is refused with `sensitive_path`. The built-in rows are `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gcloud`, `~/.config/gh`, `~/.kube`, `~/.docker`, `~/.netrc` and `~/Library/Keychains`. Any `.config/<name>` whose name contains "token" is also denied; both names compare in any case. A deny root matches by path and by file identity: its `(st_dev, st_ino)` is recorded at startup, as given and resolved, and every ancestor of a target is `lstat`ed before an open. A case variant such as `~/.SSH` on a case-insensitive volume, or a firmlink spelling, still matches. `--deny-root` adds rows. A scan root inside a deny root is not listed.
2. **Allowed roots.** Otherwise the target must sit under a scan root or an allow root, or it is refused with `outside_roots`. The default bin roots are `$NPM_CONFIG_PREFIX/bin` (when set), `~/.local/bin`, `~/.npm-global/bin`, `/usr/local/bin`, `/opt/homebrew/bin` and `/usr/bin`. The default allow rows are `~/.local`, `/usr/local` and `/opt/homebrew`, so a launcher in a default bin root that links into a native installer's `~/.local/share/<client>/versions/` or a Homebrew `Cellar` or `Caskroom` is found. The home directory as a whole is not allowed: a skill linked to a checkout elsewhere under home needs `--allow-root`.

A manifest (`SKILL.md`, `package.json`) that is itself a link is never opened. It is reported as `sensitive_path` when its target is in a denied location, otherwise `linked_manifest`. A linked skill or package directory is fine; only the manifest file must be a regular file. Links inside a skill folder have their own rule (see [Skill folders](#skill-folders)).

The file is opened from `/` with `O_NOFOLLOW` on every component, so a link swapped in after the check fails the open with `changed_during_scan`.

A path check cannot see a hard link: a manifest or launcher hard-linked to a file in a denied location has a clean path. So after the open, the link count of the open file is read with `fstat`. A manifest, launcher, config file or skill file with more than one link is not read or hashed and is reported as `hard_linked` (issue 13). Like every gap other than an oversize launcher, it makes first-run coverage `degraded`.

## What it never does

- It never executes, sources or loads anything it finds. Versions come from manifests only.
- It opens no network connection. The code has no socket, DNS or HTTP call, and its only dependencies are `libc` and `serde_json`. A root on a network-mounted filesystem is still read through that filesystem.
- It never opens, hashes or prints the hash of a file in a denied location.
- It writes nothing except the `--state-dir` directory (mode 0700, if absent) and the baseline in it, on the first run only (and once more to add a section an older baseline lacks, see [Baseline](#baseline)).
- It never prints, logs or stores a config file's content or a value from it. Config findings, gaps and the baseline name a path, and a hidden-character finding a line number. The MCP server list keeps only the names listed under [MCP servers](#mcp-servers).
- It does not print raw control characters. JSON output is escaped by the JSON encoder. `--text` output escapes a backslash as `\\` and every control or invisible formatting character as `\u{..}`.

## Candidates and what is skipped without a gap

A candidate is an entry the scan tries to inventory. In skill and npm roots, a candidate is a link or directory whose name does not start with `.`. In bin roots, it is a link or regular file whose name is in the launcher table.

Every candidate the scan cannot inventory is listed under `gaps` with a reason. These entries are not candidates and are skipped without a gap:

- dot-named entries in skill and npm roots (for example `node_modules/.bin` and `.package-lock.json`);
- regular files and special files in skill and npm roots;
- in bin roots, entries whose name is not in the launcher table, and launcher-named directories or special files;
- a launcher-named file without an execute bit, which is not a launcher.

## Limits

Fixed per run: 2,560 files hashed, 256 MiB hashed, 64 MiB per file, 1 MiB per `package.json`, 10 s wall time, 256 candidates per directory, 4,096 raw entries per directory listing, 64 scan and allow roots. Deny roots do not count against the root cap.

- **Budget per owner.** An owner is a config root, a skill folder, an npm package or a launcher. Config roots and skills in the baseline share 2,432 files and 240 MiB. Each may use an equal part, and what one does not need passes on to the others. Their parts are set before anything new is read, so no number or size of new skills, packages or repositories changes them. Everything else shares what is left of the run's limits, at least 128 files and 16 MiB, which known owners never use, also when nothing new is there: first one `SKILL.md` per new skill, the packages and the launchers, then equal parts for new repositories and the files in new skill folders. When the baseline holds no skill and no repository, as on a first run, all skills and repositories count as known.
- **What is not read.** Each file past its owner's part is a `file_budget` or `byte_budget` gap with its path. So known content over 240 MiB has `byte_budget` gaps. A file that its permissions keep from being read is a `permission_denied` gap and takes no part of the budget. An owner that needs more than an equal part can therefore lose files when another known owner grows. That is a gap, never a finding. The 10 s limit is one clock for the run. All known owners are listed and get their parts first. The read order is known `SKILL.md` files, new `SKILL.md` files, packages and launchers, known config roots, files in known skill folders, and then what else is new.
- **Candidate cap.** Links are processed before directories. In a skill root with more than 256 candidates, the skills in the baseline go first. A link whose target is the path of one of them, with no other link on the way and at most 32 folders deep, is always recognized. For the other links a run looks up at most 4 MiB of paths and link targets, enough for some 4,000 ordinary links; a link past that counts as new and is followed after the known owners are read. Every candidate past the cap is listed with `dir_entry_cap`.
- **Raw-entry cap.** Listing stops after 4,096 entries in the order the OS returns them, before candidates are selected. The directory itself gets one `dir_entry_cap` gap; the entries not read are not named, because they were never seen.
- **Read error.** A listing that fails partway is discarded: the directory is a gap with its reason, usually `io_error`, and nothing in it is reported added, changed or removed.

## Output

- `items`: one per canonical target. `aliases` lists every directory entry that reached it, with `linked` and `hops`.
- `findings`: `package.advisory_match`, `skill.unknown_provenance`, `skill.changed_since_baseline` (its `SKILL.md`), `skill.file_changed`, `skill.file_added` and `skill.file_removed` (see [Skill folders](#skill-folders)), the config rules `config.added`, `config.changed`, `config.removed` and `config.hidden_character` (see [Config files](#config-files)), and `mcp.unpinned_launch` (see [MCP servers](#mcp-servers)).
- `config`: `baseline` (`status` as for `baseline.status`, plus `files` when loaded) and `files`, each tracked config file's `path` and `class`. No hash is printed. `--text` prints `config files: <n>  config baseline: <status>`.
- `mcp_servers`: one row per configured MCP server (see [MCP servers](#mcp-servers)). `--text` prints `mcp servers: <n>` and one `MCP` line per server.
- `gaps`: path and reason, and `count` on a gap that stands for that many paths the baseline did not read and cannot name (see [Baseline](#baseline)); `--text` prints it as `(<n> paths)`. Reasons: `dangling`, `cycle`, `outside_roots`, `sensitive_path`, `linked_manifest`, `permission_denied`, `too_deep`, `not_regular_file`, `not_directory`, `changed_during_scan`, `io_error`, `file_budget`, `byte_budget`, `time_budget`, `dir_entry_cap`, `root_cap`, `over_size_cap`, `invalid_manifest`, `identity_mismatch`, `missing_manifest`, `unset_env`, `hard_linked`, `not_in_baseline`, `baseline_over_limit`.
- `adapter_gaps`: one entry per discovered agent harness (launcher or npm package) that agentdog has no log adapter for, with `harness`, `name`, `reason` (`no_adapter`), `text` (for example `Cursor: installed, no adapter`) and `found`, the entry paths that found it. No harness has an adapter yet, so every discovered harness is listed. The adapter marker is per entry in `src/inventory/catalog.rs` (issue 18).
- `adapter_priority`: the planned adapter order, `Cursor`, `Copilot`, `Gemini CLI`.
- `links`: count of link entries, how many resolved, and unresolved counts by reason.
- `coverage`: `ok` only when there is no gap and no adapter gap; otherwise `degraded`. `--text` prints each adapter gap as `GAP no_adapter <text> (<paths>)`, followed by the adapter priority line.
- `roots`: every scan root with `scanned`, `absent` or `gap`, and every allow and deny root.
- `baseline.status`: `not_configured`, `first_run`, `loaded` or `unreadable`.
- `skill_files.baseline`: the same states for the skill folder section. `--text` prints `skill files: <n>  skill files baseline: <status>`.

Paths and names come from untrusted directories. `--text` escapes control and invisible formatting characters as `\u{..}`; JSON escapes them as `\uXXXX`.

## Baseline

The first run with `--state-dir` writes the canonical path and hash of every hashed skill, every file in its folder and every config file, and reports `first_run` (`baseline.status`, `skill_files.baseline.status` and `config.baseline.status`) with no provenance or change findings. Later runs compare against it and never rewrite it. A baseline written before config tracking has no `config` section: the next run adds one, keeps the skill section as it was, and reports `config.baseline.status` `first_run`. A baseline written before skill folders were hashed (v0.8.1 and earlier) has no `skill_files` section and is treated the same way: the next run records the folders, reports `skill_files.baseline.status` `first_run`, and gives each skill whose `SKILL.md` matches the provenance `first_run`, not `baseline`. Changes made to other files before that run cannot be seen. To accept the current state, delete `inventory-baseline.json`.

The file has `schema_version` 2 (issue 75). What was read is stored by path and hash. A path that was not read is stored as a 16-byte digest of the path, so a long path takes no more room than a short one, and one repository or skill cannot push another out of the file. A digest cannot be turned back into a path:

- While an unread path still exists, a run finds its digest again and names the path in a `not_in_baseline` gap.
- When it is gone, the gap has a `count` and the path of what held it: the config root, or the skill. An unread config file at a fixed path, and an unread config directory such as `.claude/hooks`, are still named.
- An entry of a skill root that was not read as a skill, and is gone, is counted on `inventory-baseline.json` itself. A link whose `SKILL.md` was not read is kept as two paths, the link and that file, so another link to the same skill is recognised; both count when they are gone.

These gaps repeat on every run over those roots until the baseline is deleted and recorded again. A root past the root cap that did not exist, or that was also read under another spelling, is not an unread root: a skill added to it later is new. A root matches when it is given with a trailing `/`, a `.` or a `..`, also after it is deleted.

The file is at most 96 MiB, which the scan limits cannot reach. If it ever would, nothing is written, an existing file stays as it is, and the baseline file is a `baseline_over_limit` gap.

A `schema_version` 1 file (v0.8.1 and later builds, at most 4 MiB) is read as it is and is rewritten as version 2 only when a section is added. It does not say which skill root led to a skill, so a deleted skill that had unread files is a gap in every run over any skill root. An agentdog that knows only version 1 reports a version 2 file as `unreadable` and does not change it.

A run writes a temporary file in `--state-dir`, syncs it, and puts it in place in one step, so a run that is stopped leaves no partial baseline. Of two first runs at once, the first to finish records the baseline, and the other does not replace it. A section is added only if the file is still the one the run loaded. A temporary file left by a stopped run is deleted by the next run that writes a baseline, once it is 10 minutes old.

## Skill folders

Issue 70. `content_hash` covers a skill's `SKILL.md`. Every other file in the skill directory gets a hash of its own in the baseline. These hashes are not printed.

**What is read.** No entry is skipped by name: dot-named files and directories, `.git` and `.DS_Store` included, are read like any other. Each entry is one of:

- a regular file: hashed, unless it has more than one hard link (`hard_linked`);
- a directory: entered, unless it is in a denied location (`sensitive_path`);
- a link: resolved and checked by the rules in [Where links may lead](#where-links-may-lead). A link to a regular file is hashed under the link's own path. A link to a directory is never entered and is a `linked_manifest` gap, so a link cycle ends there;
- anything else (FIFO, socket, device): a `not_regular_file` gap.

Links inside a skill folder are not counted in `links`. Empty directories, file modes and link targets are not tracked. A skill whose `SKILL.md` is missing, linked or hard-linked is a gap and its folder is not read.

**Bounds.** The limits and budgets are those of the whole run (see [Limits](#limits)). In a skill folder, every entry counts as a candidate, so a directory lists at most 256 of them. The 4,096 raw entries apply to a skill folder as a whole, and 65,536 to all skill folders together, where each folder still to be listed keeps up to 256. Skills in the baseline are listed first. Directories are entered to 8 levels below the skill folder; a deeper one is a `too_deep` gap.

Skill folders are read last, each from its own part of the budget (see [Limits](#limits)): plain files by depth and name, then linked files. A very large skill runs only itself out of budget. Each path not read is a gap with its reason.

**Findings** (medium), one per file, with `name` (the skill's directory name), `skill_path`, `file` (relative to it) and `path`, never a hash:

- `skill.file_changed`: the hash differs from the baseline.
- `skill.file_added`: the file is not in the baseline.
- `skill.file_removed`: a baseline file is gone.

In `file`, `\` is written `\\` and a byte that is not UTF-8 `\xNN`. A skill path that is not UTF-8 is written the same way in `skill_path` and the baseline, with a second leading `/`.

A path not read this run, or below a directory not fully listed, is never reported removed or changed. A path the baseline could not read is never reported added: it is a `not_in_baseline` gap on every run until the baseline is deleted and recorded again. This also holds when the path, the skill, the link that led to it or its whole skill root is deleted, but then one gap counts the lost paths and does not name them (see [Baseline](#baseline)). A directory that could not be listed when the baseline was recorded is one unread path: it counts as 1, and each file found in it later is a named gap. A skill whose `SKILL.md` was not read then has provenance `unknown`. A new skill raises `skill.unknown_provenance`, not a finding per file.

**Per item.** `files` holds `hashed` and `complete` (`false` when any path in the folder was not read). `provenance` covers the whole skill:

- `baseline`: every file was read now and in the baseline, and all match.
- `changed_since_baseline`: `SKILL.md` or another file differs.
- `new_since_baseline`: the skill is not in the baseline.
- `unknown`: no difference was found, but part of the skill could not be compared.
- `first_run`: recorded this run.
- `unrecorded`: no `--state-dir`.

## Config files

Issue 17. The config roots are each `--repo-root` checkout and, in a default run, the home directory. A config root is never listed, and it is not an allowed link destination for skills, packages or launchers: the config scan has a policy of its own that allows only the config roots, with the same deny list. Under each root these paths are read, where present:

| Class | Paths |
|---|---|
| `settings` (approval-policy keys live here: Claude Code `permissions`, VS Code `chat.tools.autoApprove`, Codex `approval_policy` and `sandbox_mode`) | `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`, `.codex/config.toml`, `.vscode/settings.json`, `.config/opencode/opencode.json`, `Library/Application Support/Code/User/settings.json`, `.config/Code/User/settings.json` |
| `hooks` | `.cursor/hooks.json`, every file in `.claude/hooks/` |
| `mcp` | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.codeium/windsurf/mcp_config.json`, `Library/Application Support/Code/User/mcp.json`, `.config/Code/User/mcp.json`, `Library/Application Support/Claude/claude_desktop_config.json` |
| `rules` | `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `AGENTS.md`, `.codex/AGENTS.md`, `GEMINI.md`, `.gemini/GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.github/copilot-instructions.md`, every file in `.cursor/rules/` and `.github/instructions/` |

`~/.claude.json` is not tracked: it holds Claude Code's user-scope MCP servers, but also session state that changes on every run.

A missing path is absent, not a gap. No config file, and no directory on the way to one, is followed as a link: a link is a `linked_manifest` gap, or `sensitive_path` when it resolves into a denied location. A linked `~/.claude` therefore shows as one `linked_manifest` gap. A directory listing reads only non-dot entries and skips subdirectories. The hard-link refusal applies as for manifests.

Findings, each with `rule`, `kind`, `class` and `path`, and never a hash or a value:

- `config.added` (medium): a file not in the baseline, unless the baseline could not read it (see below).
- `config.changed` (medium): a file whose hash differs from the baseline.
- `config.removed` (medium): a baseline file that is now missing, in a config root scanned this run. A file that is a gap this run, or whose root was not scanned, is not reported removed.
- `config.hidden_character` (high): a rules file holding a zero-width character (U+200B to U+200D, U+2060, U+FEFF other than a byte-order mark at the start of the file), a Unicode tag character (U+E0000 to U+E007F) or a bidirectional embedding, override or isolate (U+202A to U+202E, U+2066 to U+2069). `line` is the first such line, `lines` up to 32 of them, `line_count` all of them, and `characters` the classes found (`zero_width`, `tag`, `bidi_control`). This check runs on every run, with or without a baseline. `--text` prints the finding as `<path>:<line>`.

Added, changed and removed findings need a loaded config baseline; a first run reports none of them.

The baseline records, for each config root in `config_roots`, the paths it could not read: a file, a directory that could not be listed in full, or a config root that could not be scanned or was past the root cap. A directory cut off at 4,096 entries is listed itself. A config root is known by its canonical path and by the path given. A file at or under such a path is never reported added: the path, and each file now read under it, is a `not_in_baseline` gap on every run that scans its config root and has no other gap for it, until the baseline is deleted and recorded again. Deleting the path does not clear the gap; deleted files are one gap on the config root with a `count`, in which a directory that was not listed counts as 1. A path that was missing when the baseline was recorded is absent, not unread. A baseline written before unread paths were recorded cannot tell an unread file from a new one, so a file it lacks is reported added, except a name that is not UTF-8: no earlier version read those, so it is a `not_in_baseline` gap.

A config path that is not UTF-8 is written like a skill path in findings, `config.files` and the baseline: `\` as `\\`, a byte that is not UTF-8 as `\xNN`, and a second leading `/`.

Bounds. Each config root is read from its own part of the 2,560 files and 256 MiB hashed per run (see [Limits](#limits)), under the same 10 s wall time and 64 MiB per file. Per config root it opens at most 26 fixed file paths plus, in each of the 3 listed directories, at most 256 files out of at most 4,096 raw entries read. A rules file is checked for hidden characters only up to 1 MiB; a larger one is hashed and reported as an `over_size_cap` gap. Every path the budgets skip is a gap with its reason.

## MCP servers

Issue 19. The config scan parses the MCP config files it reads and lists each configured server. The files and their harness labels: `.mcp.json` (`claude_code`), `.cursor/mcp.json` (`cursor`), `.vscode/mcp.json` and the VS Code user `mcp.json` (`vscode`), `.codeium/windsurf/mcp_config.json` (`windsurf`), `claude_desktop_config.json` (`claude_desktop`) and `.gemini/settings.json` (`gemini_cli`). Servers are read from the `mcpServers` key, or `servers` for VS Code. Codex `config.toml` and OpenCode `opencode.json` servers are not listed.

Each `mcp_servers` row holds `harness`, `path` (the config file), `server` (the entry name), `command` (the program name, without its directory; `null` for a remote server), `package`, `version` and `pin`. Nothing else from the entry is kept: no `env` value, header, URL or other argument. The package spec is the first positional argument, or the value of `-p`/`--package` (`npx`, `bunx`, `pnpm dlx`, `yarn dlx`), `--from` (`uvx`) or `--spec` (`pipx run`). A flag before the spec that the runner's known-flag list does not hold, or a no-value flag given `=value`, gives no package name and pin `unresolved`, so no argument value is taken for the package. A spec with a `:` (a URL, `git+`, `github:`, `file:` or `npm:` alias) or a path gives no package name and pin `unresolved`, so a credential in a URL-form spec never leaves the file. `version` is set only for an exact pin.

`pin` is `exact` (`@x.y.z`, `==x.y.z`, or uvx `@x.y.z`), `none`, `latest`, `next`, `tag`, `range`, `unresolved`, or `not_applicable` when the command is not a package runner.

Findings, each naming the server and the config file:

- `mcp.unpinned_launch` (medium): `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx` or `pipx run` with any pin other than `exact`. `name` is the server; `package`, `pin`, `harness` and `command` are included.
- `package.advisory_match` (high): an npm-runner package whose exact version matches an advisory in `src/inventory/catalog.rs`, for example `postmark-mcp@1.0.16`. The finding is the one raised for an installed package, plus `server` and `harness`; `path` is the config file. The catalog lists npm packages only, so a `uvx` or `pipx` launch is not matched.

An MCP file that is not a JSON object (including a VS Code `mcp.json` with comments) is an `invalid_manifest` gap, and one over 1 MiB an `over_size_cap` gap; its servers are not listed.

Not covered yet: tool-definition drift. Agentdog does not record the tools a server offers or detect a tool description changed after approval (row 16 of the attack review). It also does not resolve what an unpinned launch fetched.
