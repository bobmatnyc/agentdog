# Runaway-process watchdog (observe mode)

The watchdog runs inside `agentdog run`, the sampler service, so it needs no new
daemon: the launchd agent or systemd user service that runs `agentdog run` runs it
too. It grades each process's memory footprint and the host's memory pressure,
writes a trace for each hit and raises an alert. **This build never signals a
process.**

## Modes

`mode` is `off` or `observe`; `observe` is the default. `mode = "enforce"` is
refused: `agentdog run` stops with exit 2 and the message
``watchdog mode `enforce` is not available in this build``. The code that would
stop a process sits behind a `Signaller` trait, and no production code path calls
it. Unit tests use a recording fake.

## Config

The file is `<state dir>/watchdog.conf`, or the path given to
`agentdog run --watchdog-config FILE`. No file means `observe` with no limits. A
host with no limits grades nothing and says so once on stderr. Limits are fixed GiB
per host and come from that host's measured normal load. Only
`preset = "mac-studio-128g"` has defaults. They are example values from one
measured workstation (8 GiB soft, 24 GiB hard, +4 GiB in 5 min soft growth, and
`trusty-search` soft at an example 22 GiB and never hard), provisional and from
minutes of samples. Other hosts have no default until
they are measured.

```toml
[watchdog]
mode = "observe"
preset = "mac-studio-128g"          # or set all three of the next keys
# soft_footprint_gib = 8
# hard_footprint_gib = 24
# growth_soft_gib = 4
# named_soft_gib = ["trusty-search=22"]   # example value; alert only, never hard
# sample_secs = 40
# hard_samples = 3                  # a hard hit is 3 samples at or over hard...
# hard_window_secs = 120            # ...spanning 2 min
# warn_hold_secs = 300              # pressure at warn this long counts as hard
# cooldown_secs = 1800              # per process and grade
# growth_window_secs = 300
# max_growth_gib_per_sec = 2        # measured page-in rate; faster is impossible
# linux_pressure_warn = 10          # /proc/pressure/memory some avg10 %, both or none
# linux_pressure_critical = 40
# notify_script = "/abs/path/notify-command"   # both or none
# notify_session = "pm-session-name"
# repo_roots = ["/abs/repo"]        # added to the sampler's enrolled repositories
```

## What a tick does

1. **Sanity check, before any grade or signal.** A reading is rejected when RAM or
   swap totals are missing, when the start time or footprint is missing, when the
   footprint is larger than RAM plus swap, when growth is faster than
   `max_growth_gib_per_sec`, when time runs backwards, or when the pid's start time
   changed (a reused pid starts a new series). A rejected reading writes a trace
   with reason `impossible_reading` and does nothing else.
2. **Grade.** Footprint is macOS `phys_footprint` and Linux PSS plus swap. VSZ is
   never graded. Soft: footprint at or over soft, or growth over the window at or
   over `growth_soft_gib`. Hard: footprint at or over hard for `hard_samples`
   samples across `hard_window_secs`. Host: pressure at warn is soft. Critical, or
   warn held `warn_hold_secs`, is hard.
3. **Protection, deny by default.** See below.
4. **Alert.** A soft hit is `fyi`, a hard hit is `blocker`. Every alert states the
   host pressure and whether it was normal. There is no action at any pressure in
   this build. A trace's `would_act` is true only for a hard hit on an eligible
   process with host pressure at hard.

## Protection rules

Only a process under a known agent session (claude, codex, tm) or a known
repository (`repo_roots` and the sampler's enrolled list) can ever be eligible,
and then only when no rule below holds it. Apps, browsers and everything else are
alert only. Rules, first match wins:

`pid_1`; `other_user`; `agentdog` (itself and its ancestors); macOS `exe_unknown`,
`system_path` (/System, /usr/libexec, /usr/sbin, /sbin, /usr/bin, /bin),
`system_launchd`; Linux `system_uid` (below 1000), `kernel_thread`,
`cgroup_unknown`, `system_cgroup` (outside `user@<uid>.service`); `agent`; `tmux`;
`trusty_service`; `database`; `agent_shell` (a shell whose parent is an agent);
`watcher_tree` (cargo watch, watchexec, nodemon, entr, fswatch, watchman, any
`--watch` or `watch` argument, and every descendant); `build_tree` (cargo, rustc,
cc, ld, make, ninja, xcodebuild, npm, pnpm, yarn, go build, and every
descendant); `owner_unknown`.

### git

On macOS, `/usr/bin/git` is on the system list, so a process whose executable is
`/usr/bin/git` is alert only. That file is the Xcode shim, though. It runs the
Command Line Tools or Xcode git, whose path is not on the list, and a Homebrew git
(`/opt/homebrew/Cellar/git/...`) is not on it either. So a runaway git from either
of those is graded by its owner like any other process, not by the `/usr/bin` rule.
Linux has no path rule: `/usr/bin/git` there is graded by uid, cgroup and owner.

Proposal, **not enabled**: a narrow rule `git_owned` before `system_path`. A
process whose executable basename is `git`, owned by agentdog's uid and under a
known agent session or repository, is not held by `system_path`. Every other rule
still applies (agentdog's ancestors, builds, watchers). No other system path is
loosened.

## Files

All files are under `<state dir>/watchdog/`, mode 0600. Each JSON lines file
rotates to `<name>.1` past 8 MiB.

- `traces.jsonl`: each hit and each rejected reading, with pid, start time,
  name, ancestor chain to the session, session, footprint, growth, limit, pressure
  and the protection rule. A process's arguments and working directory, and the
  repository it matched, are read for the protection rules only and never written.
- `alerts.jsonl`: each alert, with its pointer line and what the notifier said.
- `incidents/<id>.json`: an incident v1 document per alert, for
  `agentdog explain --incident`. At most 512 are kept.

## Alert route

`notify_script` and `notify_session` set the route: a configured notify command,
run as `<command> --kind fyi|blocker --session S "<pointer line>"`. Exit 0 means
queued, not acknowledged, and a printed receipt id goes into `alerts.jsonl`. A host
with no route keeps its records in its own files. A host with a route can pull them
over ssh and forward each new alert through its notify command. This adds no
service or listener.

## Fixture proof

Builds with `--features watchdog-proof` gain the hidden command
`agentdog watchdog-proof --scratch DIR`. It never runs from config, and `enforce`
stays refused. It spawns two fixtures of its own: one that obeys TERM, one that
ignores it. It records each fixture's pid and start time from the OS at spawn,
then runs the production `tick` and `act` (TERM, a 30 s wait, a recheck of pid and
start time, then KILL) with real signals. The signaller refuses any pid that is
not a recorded fixture with the same start time, still a child of the proof. The
proof reports host pressure as critical for the fixtures only; that is its one
substituted input. Release builds do not have this feature.
