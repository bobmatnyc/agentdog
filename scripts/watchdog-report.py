#!/usr/bin/env python3
"""Watchdog report over a period (#91): what it would have stopped, what passed the hard
limit and was not stopped, and when it was not looking.

usage: python3 -I scripts/watchdog-report.py --dir DIR --since TIME [--until TIME]

DIR is `<state dir>/watchdog` of one host, or a copy of its alerts.jsonl, alerts.jsonl.1,
coverage.jsonl and coverage.jsonl.1. TIME is UTC, like 2026-12-30T09:00:00Z. --since is
the time of that host's update. --until is now by default; for copied files give the time
of the copy. It writes nothing.

Exit 0: a report. 1: no report, because the look log is missing or a file cannot be read.
2: usage.
"""

import argparse
import calendar
import json
import os
import statistics
import sys
import time

LIMITS = """\
What this report cannot show
- Programs with their own soft limit are never graded hard, so they never count as
  "would have stopped". The host's config names them (`named_soft_gib`, or the preset).
- A burst shorter than the time between two looks (about 5 s) can be missed. One under
  about 10 s may not count as hard, which needs two looks in a row.
- A size known only from the kernel's peak has no time and no duration. Linux has no peak.
- Where host pressure was unknown, "would have stopped" could not be judged.
- After a restart the watchdog has no history: nothing is hard before its second look, and
  pressure at warn counts as hard only after it was held for `warn_hold_secs`.
- Only a process under an agent session or a known repository can be "would have stopped".
- An impossible reading is only in the trace file, which this report does not read.
- A gap has no cause here, and one under the limit above is not listed, a restart is."""


class NoReport(Exception):
    pass


def when(text):
    return calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))


def stamp(secs):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(secs))


def span(secs):
    d, rest = divmod(int(secs), 86400)
    h, rest = divmod(rest, 3600)
    parts = [(d, "d"), (h, "h"), (rest // 60, "min"), (rest % 60, "s")]
    return " ".join("%d %s" % p for p in parts if p[0]) or "0 s"


def gib(n):
    return "%.1f GiB" % (n / 2.0**30)


def number(v, low=0, high=2**64):
    """True for a plain integer in the range; JSON true is not one."""
    return type(v) is int and low <= v <= high


def shown(text):
    """A name with every control and non-ASCII character escaped."""
    return json.dumps(str(text))[1:-1]


def read(folder, name, valid):
    """(rows, bad line count, files found) of NAME.1 then NAME. A file that exists and
    cannot be read ends the report: its lines would be missing without a word."""
    rows, bad, found = [], 0, []
    for part in (name + ".1", name):
        try:
            with open(os.path.join(folder, part), "rb") as f:
                text = f.read()
        except FileNotFoundError:
            continue
        except OSError as e:
            raise NoReport("%s cannot be read: %s" % (part, e.strerror))
        found.append(part)
        for line in text.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                row = None
            if isinstance(row, dict) and valid(row):
                rows.append(row)
            else:
                bad += 1
    return rows, bad, found


def valid_look(r):
    # A huge interval would hide every gap.
    return (number(r.get("t")) and number(r.get("i"), 1, 86400)
            and number(r.get("lost", 0)))


def valid_alert(r):
    try:
        r["_at"] = when(r["at"])
    except (KeyError, TypeError, ValueError):
        return False
    if r.get("pid") is None:
        return True
    return (number(r["pid"]) and number(r.get("start")) and number(r.get("footprint"))
            and number(r.get("peak", 0)))


def allowed(interval):
    return 3 * interval + 60


class Looks:
    """The look log inside the window."""

    def __init__(self, rows, since, until):
        self.gaps, self.restarts, self.lost, self.blind = [], [], [], []
        self.steps, self.backward, self.count = [], 0, 0
        last, last_i, raw, in_blind = None, None, None, False
        for r in rows:
            t, i = r["t"], r["i"]
            before = last
            if raw is not None and t < raw:
                self.backward += 1
            raw = t
            if t > until:
                continue
            if t < since:
                last, last_i = t if last is None else max(last, t), i
                continue
            if "lost" in r:
                self.lost.append((t, r["lost"]))
            if r.get("start") is True:
                self.restarts.append((t, before))
            # A repeated or earlier time is no new look.
            if before is not None and t <= before and before >= since:
                continue
            self.count += 1
            start = since if before is None or before < since else before
            if t - start > allowed(max(i, last_i or i)):
                self.gaps.append((start, t))
            if before is not None and before >= since:
                self.steps.append(t - before)
            if r.get("p0") is True:
                if in_blind:
                    self.blind[-1][1] = t
                else:
                    self.blind.append([t, t])
            in_blind = r.get("p0") is True
            last, last_i = t, i
        self.end_gap = None
        if self.count == 0:
            self.end_gap = (since, until)
        elif until - last > allowed(last_i):
            self.end_gap = (last, until)

    def print(self, since, until):
        print("When it was not looking")
        print("- A gap is more than 3 intervals and 60 s between two looks (75 s at 5 s).")
        for a, b in self.gaps:
            print("- gap: %s to %s (%s)" % (stamp(a), stamp(b), span(b - a)))
        if self.end_gap:
            a, b = self.end_gap
            print("- gap: %s to the end, %s (%s): still not looking"
                  % (stamp(a), stamp(b), span(b - a)))
        all_gaps = self.gaps + ([self.end_gap] if self.end_gap else [])
        total = sum(b - a for a, b in all_gaps)
        print("- %d gaps, %s of %s (%.2f %%)"
              % (len(all_gaps), span(total), span(until - since),
                 100.0 * total / (until - since)))
        for t, before in self.restarts:
            print("- start at %s, the look before it at %s"
                  % (stamp(t), stamp(before) if before is not None else "none"))
        if self.steps:
            print("- %d looks; between two: median %d s, longest %d s"
                  % (self.count, statistics.median(self.steps), max(self.steps)))
        else:
            print("- %d looks" % self.count)
        for a, b in self.blind:
            print("- host pressure unknown: %s to %s: would-have-stopped not judged"
                  % (stamp(a), stamp(b)))
        for t, n in self.lost:
            print("- %d alert records not written, noted at %s" % (n, stamp(t)))
        print("- %d alert records not written in all" % sum(n for _, n in self.lost))


def parent(r):
    p = r.get("parent")
    if not isinstance(p, dict):
        return "not recorded"
    if not isinstance(p.get("name"), str):
        return "pid %s, unreadable" % shown(p.get("pid"))
    return "%s (pid %s)" % (shown(p["name"]), shown(p.get("pid")))


def size(r):
    return max(r["footprint"], r.get("peak", 0))


def why_not(records):
    """The first condition for a stop that an over-hard process did not meet."""
    if any(r.get("named_soft") is True for r in records):
        return "own soft limit"
    if all(r.get("seen") != "look" for r in records if r.get("over_hard") is True):
        return "peak only"
    if all(r.get("grade") != "hard" for r in records):
        return "too short"
    if any(r.get("protected") for r in records):
        return "protected"
    return "pressure not hard"


WHY = ["too short", "pressure not hard", "protected", "own soft limit", "peak only"]


def who(r):
    git = r.get("git_command")
    return "%s%s (pid %d)" % (shown(r.get("name")),
                              " " + shown(git) if git else "", r["pid"])


def print_cases(alerts, since, until):
    groups = {}
    for r in alerts:
        if r.get("pid") is not None and since <= r["_at"] <= until:
            groups.setdefault((r["pid"], r["start"]), []).append(r)
    acted, over = [], []
    for records in groups.values():
        first = next((r for r in records if r.get("would_act") is True), None)
        if first:
            acted.append(first)
        elif any(r.get("over_hard") is True for r in records):
            over.append(records)
    print("Would have stopped (would_act): %d" % len(acted))
    for r in acted:
        print("- %s  %s  %s  parent %s" % (r["at"], who(r), gib(size(r)), parent(r)))
    print()
    print("Over the hard limit, not stopped (over_hard): %d" % len(over))
    for why in WHY:
        of = [rs for rs in over if why_not(rs) == why]
        print("- %s: %d" % (why, len(of)))
        for rs in of:
            r = max(rs, key=size)
            rule = next((x["protected"] for x in rs if x.get("protected")), None)
            print("  - %s  %s  %s  parent %s  pressure %s%s"
                  % (r["at"], who(r), gib(size(r)), parent(r), shown(r.get("pressure")),
                     "  rule " + shown(rule) if rule else ""))
    print()
    print("Sizes are those in the records, not the highest the process reached. A case is "
          "one pid\nand start time.")


def report(folder, since, until):
    looks, bad_looks, found = read(folder, "coverage.jsonl", valid_look)
    if "coverage.jsonl" not in found:
        raise NoReport("no coverage.jsonl in the folder: nothing shows that the watchdog "
                       "looked")
    alerts, bad_alerts, alert_files = read(folder, "alerts.jsonl", valid_alert)
    looked = Looks(looks, since, until)
    print("Watchdog report, %s to %s (%s)" % (stamp(since), stamp(until),
                                              span(until - since)))
    print()
    if not alert_files:
        print("There is no alert file: the watchdog wrote no alert record here.")
    if "alerts.jsonl.1" in alert_files and alerts and min(
            r["_at"] for r in alerts) > since:
        print("WARNING: the alert file has rotated, and its oldest record is of %s, after "
              "the start.\nEarlier records may be gone."
              % stamp(min(r["_at"] for r in alerts)))
    print_cases(alerts, since, until)
    print()
    looked.print(since, until)
    print("- lines that cannot be read: %d in the look log, %d in the alert file"
          % (bad_looks, bad_alerts))
    print("- steps back in time in the look log: %d" % looked.backward)
    print()
    print(LIMITS)


def main(argv):
    p = argparse.ArgumentParser(description="Watchdog report over a period (#91).")
    p.add_argument("--dir", required=True)
    p.add_argument("--since", required=True)
    p.add_argument("--until")
    a = p.parse_args(argv)
    try:
        since = when(a.since)
        until = when(a.until) if a.until else int(time.time())
    except ValueError:
        p.error("a time must look like 2026-12-30T09:00:00Z")
    if until <= since:
        p.error("--until must be after --since")
    try:
        report(a.dir, since, until)
    except NoReport as e:
        print("no report: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
