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
# sample_secs = 40                  # a trial host uses 5, with `agentdog run --interval 5`
# hard_samples = 3                  # a hard hit is 3 samples at or over hard... (trial: 2)
# hard_window_secs = 120            # ...spanning 2 min (trial: 5)
# warn_hold_secs = 300              # pressure at warn this long counts as hard
# cooldown_secs = 1800              # per process and grade
# growth_window_secs = 300
# max_growth_gib_per_sec = 2        # leave unset with short looks, see below
# linux_pressure_warn = 10          # /proc/pressure/memory some avg10 %, both or none
# linux_pressure_critical = 40
# notify_script = "/abs/path/notify-command"   # both or none
# notify_session = "pm-session-name"
# repo_roots = ["/abs/repo"]        # added to the sampler's enrolled repositories
```

Leave `max_growth_gib_per_sec` unset when looks are 5 s apart. Times are whole
seconds, so a 5 s step has about 20 % error, and a real burst can grow by 8 GiB/s. It
would be rejected as impossible, and that breaks its run of hard samples.

## The cost of a look

Each look reads the pid, parent, start time, short name and footprint of every process.
It reads the path, the arguments, the working directory and, on Linux, the cgroup only
for a process whose footprint or peak reaches the smallest configured limit, and for the
ancestors of that process. A large process that exits in between has no path or cgroup,
and `exe_unknown` or `cgroup_unknown` then holds it. When an ancestor of a large process
exits during the look, or its arguments cannot be read, `ancestor_unknown` holds the large
process for that look, because the ancestor can be a watcher or a build. On macOS another
user's ancestor ends the chain and does not hold the process. On Linux with `/proc` mounted
with `hidepid`, a parent of another user is missing from the look, so processes of an SSH
session are always held. A trace of a small process with a rejected reading has its short
name only.

This prints the CPU time of a full and a cheap look on a host:

```sh
cargo test --release --bin agentdog the_cost_of_a_look -- --ignored --nocapture
```

`scripts/sample-usage.sh` measures the whole service. The limit is below 0.5 % of one
core on average. The report below prints the median and the longest time between looks.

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
4. **Alert.** agentdog passes a soft hit as `fyi` and a hard hit as `blocker`; the host's
   notify command can raise a soft hit to `blocker`. Every alert states the
   host pressure and whether it was normal. There is no action at any pressure in
   this build. A trace's `would_act` is true only for a hard hit on an eligible
   process with host pressure at hard.

The sampling loop does not wait for the alert. A second thread writes the records and
runs the notify command, from a queue of 64 looks. When the queue is full, the alerts of
that look are not written and count as lost (`lost` in the look log). A stop waits up to
5 s for the queue; what is left then counts as lost too.

### Repeat records and the two marks

A repeat record for the same process and grade is held back for `cooldown_secs`. Two
marks go through that hold, each once per process start:

- **`would_act`.** The first time a process meets every condition for a stop, it gets a
  record, also when an earlier hard record at normal pressure is still cooling. The
  record sends one `blocker` line and starts the cooldown again.
- **`over_hard`.** The first look that finds a process at or over the hard limit gets a
  record, also when its soft record is still cooling, and also for a program with its own
  soft limit. A record made only for the mark is sent as `fyi`, and its incident id starts
  with `wd-over-`. A soft hit that carries the mark is sent as `blocker`, because a hard
  limit never lowers a BLOCKER: agentdog passes `--kind fyi` for every soft hit, and the
  host's notify command raises it. A process already graded hard keeps `blocker`. The words
  `over_hard` are in the pointer line in all three cases.

Before it is graded hard, one process can thus cause two blockers (a soft hit, then a soft
hit over hard) and one extra `fyi` (the mark record).

macOS keeps the highest footprint each process has had (`peak`). A process whose peak is
at or over hard gets the `over_hard` mark even when no look saw it there. It gets another
record only when the peak has risen and the last one is a cooldown old. A peak has no
time, so it never makes a hit hard and never sets `would_act`. Linux has no equal figure:
its peak counts shared pages and leaves out swap.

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
descendant); `ancestor_unknown` (an ancestor exited during the look or its arguments could
not be read; [The cost of a look](#the-cost-of-a-look) gives the macOS and `hidepid` cases);
`owner_unknown`.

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
- `coverage.jsonl`: the look log, one line per look that was graded. See below.
- `incidents/<id>.json`: an incident v1 document per alert, for
  `agentdog explain --incident`. At most 512 are kept.

Traces and alert records of a process share these fields:

| Field | Value |
| --- | --- |
| `parent` | `{"pid": N, "name": "..."}`, or `{"pid": N, "name": null, "unreadable": true}` when the parent could not be read; `null` for a host alert |
| `chain` | ancestors, nearest first, up to the agent session, at most 16 |
| `chain_end` | why the chain ends: `agent`, `root`, `unreadable`, `depth` or `cycle` |
| `git_command` | for git only: a word of git's own command list, fixed in the code, or `unknown` |
| `named_soft` | `true` for a program with its own soft limit; absent otherwise |
| `over_hard` | `true` when the process was at or over the hard limit; absent otherwise |
| `over_samples` | with `over_hard`: looks in a row at or over hard; 0 when only the peak was |
| `seen` | with `over_hard`: `look`, `peak`, or `peak_before_first_sight` (possibly older than the watchdog) |
| `peak` | with `over_hard`, macOS: the highest footprint, in bytes |

On macOS a parent owned by another user, launchd included, is `unreadable`. When a parent
exited before the look, the system reports the new parent. `git_command` never holds
another word of the command line: an alias, a script command or an unknown option gives
`unknown`. Records written before these fields existed still parse.

### Status file

`<state dir>/watchdog-status.json` says when the watchdog last looked. The state directory
is `~/Library/Application Support/agentdog` on macOS, and `$XDG_STATE_HOME/agentdog` or
`~/.local/state/agentdog` on Linux; `--state-dir` and `AGENTDOG_STATE_DIR` override both.
The file is outside `watchdog/`, so blocked record files do not block it.

| Field | Value |
| --- | --- |
| `v` | 1 |
| `last_sample` | time of the last completed look, unix seconds |
| `samples` | completed looks since the service started |
| `interval_secs` | the longer of `sample_secs` and `--interval` |
| `version` | agentdog version and build commit |

It is replaced by rename after each look that read the process table and graded it, before
any alert is sent. A look that failed, or had no RAM or swap total, leaves it as it is. A
failed write is one line in the service log for each run of failures, and looks go on. The
file is not synced to the drive: after a power loss an old or missing file reads as not
healthy. With `mode = "off"` or no limits it is not written.

`agentdog watchdog-status [--state-dir DIR]` checks it and prints one line. Exit 0 is
healthy. Exit 1 is anything else, with the reason: `stale`, `missing`, `unreadable`, or
`invalid` (also a time in the future). Exit 2 is a usage error. The status is stale when
the last look is older than 3 intervals and 60 s: 75 s at 5 s, 180 s at 40 s. One missed
look must not raise it, and two missed looks and a minute must. After a host sleeps, the
check can say stale until the next look.

### Look log and report

A line of `coverage.jsonl` holds `t` (unix seconds) and `i` (interval), and when they
apply `start` (first line of this service), `p0` (host pressure unknown, so `would_act`
could not be judged) and `lost` (alert records not written since the last line). Nothing
else is in it. A line that could not be written reads as a gap, never as coverage. At a
look every 5 s a file fills in more than 14 days, and `.1` keeps the one before it.
Records still queued when the process is killed, and not stopped, are lost without a
count; the next `start` line shows the restart.

`scripts/watchdog-report.py` prints, for a period, the `would_act` cases, the `over_hard`
cases that would not have been stopped with the reason, and each time the watchdog was
not looking. A case is one pid and start time. It needs Python 3 only, writes nothing and
runs on the live folder or on copied files:

```sh
python3 -I scripts/watchdog-report.py --dir "$STATE/watchdog" --since 2026-12-30T09:00:00Z
```

It gives no report when the look log is missing or a file cannot be read. It states what
it cannot show: programs with their own soft limit are never hard, a burst shorter than
the time between two looks can be missed, and one under two looks may not count as hard.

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
start time, then KILL) with real signals. The exit status of each fixture has to say
signal 15 and signal 9. The signaller refuses any pid that is
not a recorded fixture with the same start time, still a child of the proof. The
proof reports host pressure as critical for the fixtures only; that is its one
substituted input. Release builds do not have this feature.

Before that it shows that no signal is sent in three cases, and that the fixtures are
still there with the same pid and start time:

- a fixture at hard under critical pressure, held by `watcher_tree` because its parent is
  named `watchexec`. An eligible fixture in the same look is the control;
- a live fixture whose recorded start time is wrong, which simulates a reused pid;
- a live pid that is not on the signaller's list.

At most two fixtures hold memory at a time, 64 MiB each.
