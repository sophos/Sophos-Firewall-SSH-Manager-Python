"""Dashboard history log, the scheduler's change hook and the steady clock."""

import os
import re
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from sophos_ssh_manager import clock, scheduler
from sophos_ssh_manager.checks import CheckResult
from sophos_ssh_manager.history import History, format_duration
from sophos_ssh_manager.scheduler import Config, Events, Row, Scheduler
from sophos_ssh_manager.store import Firewall

T = 100000.0
STAMP = r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \| "


def row(name: str = "fw1", host: str = "10.0.0.1", port: int = 22, **kw: object) -> Row:
    r = Row(fw=Firewall.new(name, host, port), next_probe=T, next_ssh=T)
    for k, v in kw.items():
        setattr(r, k, v)
    return r


class HistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.path = self.dir / "dashboard-history.log"
        self.reports: list[str] = []
        self.history = History(self.path, self.reports.append)

    def lines(self) -> list[str]:
        return self.path.read_text().splitlines()

    def test_status_lines(self) -> None:
        r = row(port=2222, status="OK", ssh="Shell OK", uptime="up 3 days | load 0.1", firmware="SFOS 23")
        self.history.status(r, "PENDING", "...", T)
        r.status, r.ssh, r.reason = "FAIL", "-", "TCP/2222 refused"
        self.history.status(r, "OK", "Shell OK", T + 300)
        r.status, r.ssh = "OK", "Shell OK"
        self.history.status(r, "FAIL", "-", T + 300 + 2 * 86400 + 3600)
        first, down, back = self.lines()
        self.assertRegex(first, STAMP + re.escape(
            "OK   | fw1 [10.0.0.1:2222] | SSH Shell OK | first check | up 3 days | load 0.1 | SFOS 23"))
        self.assertTrue(down.endswith("FAIL | fw1 [10.0.0.1:2222] | SSH - | was OK/Shell OK for 5m | TCP/2222 refused"))
        self.assertIn("| was FAIL/- for 2d 01h |", back)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_firewall_text_cannot_add_lines_or_drive_a_terminal(self) -> None:
        r = row(name="evil", status="FAIL", ssh="Error", reason="boom\n2026-01-01 00:00:00 | OK fake\x1b[2J")
        self.history.status(r, "OK", "Shell OK", T)
        lines = self.lines()
        self.assertEqual(len(lines), 1)
        self.assertNotIn("\x1b", lines[0])

    def test_rotation_keeps_one_older_file(self) -> None:
        h = History(self.path, self.reports.append, max_bytes=200)
        for i in range(30):
            h.write(f"line {i:02d} " + "x" * 20)
        old = self.path.with_name("dashboard-history.log.1")
        self.assertTrue(old.is_file())
        self.assertLess(self.path.stat().st_size, 200 + 60)
        self.assertTrue(self.lines()[-1].endswith("line 29 " + "x" * 20))
        names = sorted(p.name for p in self.dir.iterdir())
        self.assertEqual(names, ["dashboard-history.log", "dashboard-history.log.1"])

    def test_write_error_reported_once_then_again_after_recovery(self) -> None:
        h = History(self.dir / "missing" / "h.log", self.reports.append)
        h.write("a")
        h.write("b")
        self.assertEqual(len(self.reports), 1)
        self.assertIn("History log not written", self.reports[0])
        (self.dir / "missing").mkdir()
        h.write("c")
        (h.path).unlink()
        (self.dir / "missing").rmdir()
        h.write("d")
        self.assertEqual(len(self.reports), 2)

    def test_events_go_to_the_log_but_not_its_own_errors(self) -> None:
        events = Events(sink=self.history.write)
        events.add("fw1: HA failover - now answered by node2 (was node1).")
        events.add("History log not written - disk full", log=False)
        self.assertEqual(len(self.lines()), 1)
        self.assertIn("HA failover", self.lines()[0])
        self.assertEqual(len(events.items), 2)

    def test_duration(self) -> None:
        cases = [(5, "5s"), (119, "119s"), (600, "10m"), (7199, "119m"), (7200, "2h 00m"), (90000, "25h 00m"),
                 (172800, "2d 00h"), (-3, "0s")]
        for seconds, text in cases:
            with self.subTest(seconds=seconds):
                self.assertEqual(format_duration(seconds), text)


class ChangeHookTests(unittest.TestCase):
    def wait(self, sched: Scheduler) -> None:
        for r in sched.rows.values():
            if r.job:
                r.job.result(timeout=5)

    def test_reports_status_changes_only(self) -> None:
        state = {"result": CheckResult(status="OK", ssh="Shell OK")}
        gate = threading.Event()
        gate.set()

        def check(f: Firewall, mode: str) -> CheckResult:
            gate.wait(5)
            return state["result"]

        changes: list[tuple[str, str, str, str]] = []
        sched = Scheduler(Config(ssh_interval=600), check, lambda f, r: None, Events(),
                          lambda r, old, old_ssh, now: changes.append((old, old_ssh, r.status, r.ssh)))
        try:
            sched.sync([Firewall.new("a", "10.0.0.1", 22)], T)
            sched.update(T)
            self.wait(sched)
            sched.update(T)
            self.assertEqual(changes, [("PENDING", "...", "OK", "Shell OK")])

            # Same result again, while the row showed "checking" in between: no change.
            gate.clear()
            sched.update(T + 600)
            r = next(iter(sched.rows.values()))
            for _ in range(50):
                if r.started.is_set():
                    break
                time.sleep(0.05)
            sched.update(T + 600)
            self.assertEqual(r.ssh, "checking")
            gate.set()
            self.wait(sched)
            sched.update(T + 600)
            self.assertEqual(len(changes), 1)

            state["result"] = CheckResult(status="FAIL", ssh="Denied", reason="Key login denied")
            sched.recheck_all(T + 601)
            sched.update(T + 601)
            self.wait(sched)
            sched.update(T + 601)
            self.assertEqual(changes[-1], ("OK", "Shell OK", "FAIL", "Denied"))
        finally:
            gate.set()
            sched.stop()


class SteadyClockTests(unittest.TestCase):
    def test_clock_choice(self) -> None:
        # Linux: counts suspend, never jumps. macOS has no CLOCK_BOOTTIME; its CLOCK_MONOTONIC counts sleep.
        expected = time.CLOCK_BOOTTIME if hasattr(time, "CLOCK_BOOTTIME") else time.CLOCK_MONOTONIC
        self.assertEqual(clock._CLOCK, expected)
        a = clock.steady()
        self.assertGreaterEqual(clock.steady(), a)

    def test_due_times_follow_the_steady_clock_not_the_wall_clock(self) -> None:
        calls: list[str] = []

        def check(f: Firewall, mode: str) -> CheckResult:
            calls.append(mode)
            return CheckResult(status="OK", ssh="Shell OK")

        now = {"t": T}
        sched = Scheduler(Config(probe_interval=7200, ssh_interval=600), check, lambda f, r: None, Events())
        # update() without an explicit time reads the steady clock: due exactly ssh_interval later.
        with mock.patch.object(scheduler, "steady", lambda: now["t"]):
            try:
                sched.sync([Firewall.new("a", "10.0.0.1", 22)])
                sched.update()
                sched.rows[next(iter(sched.rows))].job.result(timeout=5)  # type: ignore[union-attr]
                sched.update()
                now["t"] = T + 599
                sched.update()
                self.assertEqual(calls, ["full"])
                now["t"] = T + 600
                sched.update()
                sched.rows[next(iter(sched.rows))].job.result(timeout=5)  # type: ignore[union-attr]
                self.assertEqual(calls, ["full", "full"])
            finally:
                sched.stop()


if __name__ == "__main__":
    unittest.main()
