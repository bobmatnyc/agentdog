#!/usr/bin/env python3
"""Tests for watchdog-report.py (#91), each on files it writes to a temporary folder.
Run: python3 -B scripts/test_watchdog_report.py"""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "watchdog-report.py")
T0 = 1_798_600_000


def stamp(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def looks(a, b, step=5, **first):
    rows = [{"t": t, "i": 5} for t in range(a, b, step)]
    rows[0].update(first)
    return rows


def alert(t, pid=52, start=9, **more):
    r = {"v": 1, "at": stamp(t), "grade": "soft", "kind": "fyi", "pid": pid,
         "start": start, "name": "python3", "footprint": 30 << 30, "pressure": "normal",
         "protected": None, "would_act": False,
         "parent": {"pid": 50, "name": "zsh"}}
    r.update(more)
    return r


ACTED = dict(grade="hard", kind="blocker", would_act=True, over_hard=True, seen="look")
OVER = dict(over_hard=True, over_samples=1, seen="look")


class Report(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name

    def put(self, name, rows):
        with open(os.path.join(self.dir, name), "w") as f:
            f.writelines((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in rows)

    def run_it(self, since=T0, until=T0 + 1000, want=0):
        r = subprocess.run(
            [sys.executable, "-I", SCRIPT, "--dir", self.dir, "--since", stamp(since),
             "--until", stamp(until)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, want, r.stdout + r.stderr)
        return r.stdout

    def test_full_coverage_has_no_gap(self):
        self.put("coverage.jsonl", looks(T0 + 5, T0 + 1000, start=True))
        out = self.run_it()
        self.assertIn("- 0 gaps, 0 s of 16 min 40 s (0.00 %)", out)
        self.assertIn("median 5 s, longest 5 s", out)
        self.assertIn("no alert file", out)
        self.assertIn("Would have stopped (would_act): 0", out)

    def test_leading_middle_and_trailing_gap(self):
        self.put("coverage.jsonl", looks(T0 + 100, T0 + 200) + looks(T0 + 400, T0 + 500))
        out = self.run_it()
        self.assertIn("gap: %s to %s (1 min 40 s)" % (stamp(T0), stamp(T0 + 100)), out)
        self.assertIn("gap: %s to %s (3 min 25 s)" % (stamp(T0 + 195), stamp(T0 + 400)), out)
        self.assertIn("gap: %s to the end, %s (8 min 25 s): still not looking"
                      % (stamp(T0 + 495), stamp(T0 + 1000)), out)
        self.assertIn("- 3 gaps", out)

    def test_gap_limit_is_three_intervals_and_a_minute(self):
        for wait, gaps in ((75, 0), (76, 1)):
            self.put("coverage.jsonl",
                     looks(T0, T0 + 500) + looks(T0 + 495 + wait, T0 + 1000))
            self.assertIn("- %d gaps" % gaps, self.run_it())

    def test_short_restart_is_listed(self):
        self.put("coverage.jsonl",
                 looks(T0, T0 + 500, start=True) + looks(T0 + 510, T0 + 1000, start=True))
        out = self.run_it()
        self.assertIn("- 0 gaps", out)
        self.assertIn("start at %s, the look before it at none" % stamp(T0), out)
        self.assertIn("start at %s, the look before it at %s"
                      % (stamp(T0 + 510), stamp(T0 + 495)), out)

    def test_no_look_in_the_window_is_one_gap(self):
        self.put("coverage.jsonl", looks(T0 - 500, T0 - 400) + looks(T0 + 2000, T0 + 2100))
        self.assertIn("16 min 40 s of 16 min 40 s (100.00 %)", self.run_it())

    def test_unknown_pressure_and_lost_records(self):
        rows = looks(T0, T0 + 1000)
        for r in rows[10:20]:
            r["p0"] = True
        rows[30]["lost"] = 2
        # A stop repeats the last look's time; it is no second look.
        rows.append({"t": rows[-1]["t"], "i": 5, "lost": 1})
        self.put("coverage.jsonl", rows)
        out = self.run_it()
        self.assertIn("host pressure unknown: %s to %s" % (stamp(T0 + 50), stamp(T0 + 95)), out)
        self.assertIn("- 2 alert records not written, noted at %s" % stamp(T0 + 150), out)
        self.assertIn("- 3 alert records not written in all", out)
        self.assertIn("- 200 looks", out)

    def test_no_or_unreadable_look_log_is_no_report(self):
        self.put("alerts.jsonl", [alert(T0 + 10, **ACTED)])
        self.assertEqual(self.run_it(want=1), "")
        os.mkdir(os.path.join(self.dir, "coverage.jsonl"))
        self.assertEqual(self.run_it(want=1), "")

    def test_an_unreadable_file_is_no_report(self):
        self.put("coverage.jsonl", looks(T0, T0 + 1000))
        for name in ("coverage.jsonl.1", "alerts.jsonl", "alerts.jsonl.1"):
            path = os.path.join(self.dir, name)
            os.mkdir(path)
            self.assertEqual(self.run_it(want=1), "", name)
            os.rmdir(path)

    def test_bad_lines_and_backward_time_are_counted(self):
        rows = looks(T0, T0 + 500) + looks(T0 + 400, T0 + 1000)
        # Torn; a huge interval that would hide a gap; a boolean time.
        rows += ['{"i":5,"t":17986', {"t": T0 + 990, "i": 10**9}, {"t": True, "i": 5}]
        self.put("coverage.jsonl", rows)
        self.put("alerts.jsonl", ["{", {"pid": 1}, alert(T0 + 1, start="x")])
        out = self.run_it()
        self.assertIn("cannot be read: 3 in the look log, 3 in the alert file", out)
        self.assertIn("steps back in time in the look log: 1", out)
        self.assertIn("- 0 gaps", out)

    def test_cases_are_counted_by_pid_and_start(self):
        self.put("coverage.jsonl", looks(T0, T0 + 1000))
        self.put("alerts.jsonl", [
            alert(T0 - 10, pid=1, **ACTED),
            alert(T0 + 10, **OVER),
            alert(T0 + 20, git_command="gc", **ACTED),
            alert(T0 + 900, **ACTED),
            alert(T0 + 30, start=10, **dict(ACTED, parent={
                "pid": 7, "name": None, "unreadable": True})),
            {"v": 1, "at": stamp(T0 + 40), "pid": None, "would_act": False},
        ])
        out = self.run_it()
        self.assertIn("(would_act): 2", out)
        self.assertIn("- %s  python3 gc (pid 52)  30.0 GiB  parent zsh (pid 50)"
                      % stamp(T0 + 20), out)
        self.assertIn("parent pid 7, unreadable", out)
        self.assertNotIn(stamp(T0 + 900), out)
        # The same process start is not in the second list too.
        self.assertIn("(over_hard): 0", out)

    def test_over_hard_cases_have_one_reason_each(self):
        self.put("coverage.jsonl", looks(T0, T0 + 1000))
        hard = dict(OVER, grade="hard")
        self.put("alerts.jsonl", [
            alert(T0 + 1, pid=1, **OVER),
            alert(T0 + 1, pid=2, **hard),
            alert(T0 + 1, pid=3, **dict(hard, protected="build_tree", pressure="critical")),
            alert(T0 + 1, pid=4, **dict(OVER, named_soft=True)),
            alert(T0 + 1, pid=5, **dict(OVER, seen="peak", peak=40 << 30, footprint=1)),
            alert(T0 + 1, pid=6),
        ])
        out = self.run_it()
        self.assertIn("(over_hard): 5", out)
        for why in ("too short", "pressure not hard", "protected", "own soft limit",
                    "peak only"):
            self.assertIn("- %s: 1\n" % why, out)
        self.assertIn("(pid 5)  40.0 GiB", out)
        self.assertIn("rule build_tree", out)
        self.assertNotIn("(pid 6)", out)

    def test_rotated_alerts_are_read_and_warned_about(self):
        self.put("coverage.jsonl.1", looks(T0, T0 + 500))
        self.put("coverage.jsonl", looks(T0 + 500, T0 + 1000))
        self.put("alerts.jsonl.1", [alert(T0 + 10, **ACTED)])
        self.put("alerts.jsonl", [])
        out = self.run_it()
        self.assertIn("WARNING: the alert file has rotated", out)
        self.assertIn("(would_act): 1", out)
        self.assertIn("- 0 gaps", out)
        self.put("alerts.jsonl.1", [alert(T0 - 10), alert(T0 + 10, **ACTED)])
        self.assertNotIn("WARNING", self.run_it())

    def test_names_cannot_add_lines(self):
        self.put("coverage.jsonl", looks(T0, T0 + 1000))
        self.put("alerts.jsonl", [alert(T0 + 1, name="a\n- fake\x1b[2J", **ACTED)])
        out = self.run_it()
        self.assertNotIn("\n- fake", out)
        self.assertNotIn("\x1b", out)

    def test_only_known_keys_are_printed(self):
        self.put("coverage.jsonl", looks(T0, T0 + 1000))
        self.put("alerts.jsonl", [alert(T0 + 1, argv="marker-a", cwd="marker-b",
                                        line="marker-c", **ACTED)])
        self.assertNotIn("marker", self.run_it())

    def test_the_limits_are_stated(self):
        self.put("coverage.jsonl", looks(T0, T0 + 1000))
        out = self.run_it()
        for text in ("own soft limit are never graded hard", "can be missed",
                     "peak has no time", "more than 3 intervals and 60 s"):
            self.assertIn(text, out)

    def test_usage_errors(self):
        self.put("coverage.jsonl", looks(T0, T0 + 1000))
        self.run_it(since=T0 + 10, until=T0, want=2)
        r = subprocess.run([sys.executable, "-I", SCRIPT, "--dir", self.dir, "--since",
                            "yesterday"], capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
