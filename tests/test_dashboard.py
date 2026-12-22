"""Dashboard rendering, key decoding, scheduler, HA Standalone window and the single-instance lock."""

import os
import re
import threading
import time
import unittest
from datetime import datetime

from sophos_ssh_manager.checks import CheckResult
from sophos_ssh_manager.dashboard import (
    MIN_DETAIL_WIDTH,
    View,
    dashboard_columns,
    format_age,
    format_interval,
    render,
)
from sophos_ssh_manager.errors import ToolError
from sophos_ssh_manager.fleetui import STOP_KEYS
from sophos_ssh_manager.lock import DashboardLock
from sophos_ssh_manager.scheduler import Config, Events, Row, Scheduler, update_standalone_window
from sophos_ssh_manager.store import Firewall
from sophos_ssh_manager.term import decode_keys, fit, new_decoder, read_input

from .helpers import DataDirTestCase

NOW = datetime(2026, 11, 26, 12, 0, 0)
T = 100000.0  # steady clock
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def fw(name: str, host: str = "fw.example.com", port: int = 22) -> Firewall:
    return Firewall.new(name, host, port)


def row(name: str, status: str = "OK", **kw: object) -> Row:
    r = Row(fw=fw(name), next_probe=T, next_ssh=T, status=status)
    for k, v in kw.items():
        setattr(r, k, v)
    return r


class FormatTests(unittest.TestCase):
    def test_interval(self) -> None:
        self.assertEqual([format_interval(s) for s in (7200, 180, 45, 90)], ["2h", "3m", "45s", "90s"])

    def test_age(self) -> None:
        cases = [(None, "never"), (5, "5s ago"), (119, "119s ago"), (600, "10m ago"), (7200, "2h ago")]
        for seconds, text in cases:
            with self.subTest(seconds=seconds):
                when = None if seconds is None else T - seconds
                self.assertEqual(format_age(when, T), text)

    def test_fit(self) -> None:
        self.assertEqual(fit("abc", 5), "abc  ")
        self.assertEqual(fit("abcdef", 4), "abc~")
        self.assertEqual(fit("x", 0), "")
        self.assertEqual(fit("fw\x1b]52;c;eA==\x07\x1b[31m!", 20), "fw]52;c;eA==[31m!   ")  # no control char left


class KeyTests(unittest.TestCase):
    def test_decode(self) -> None:
        self.assertEqual(decode_keys("q"), ["q"])
        self.assertEqual(decode_keys("\x1b[6~\x1b[5~\x1b[C\x1b[D\x1bOH\x1b[1~"),
                         ["PageDown", "PageUp", "Right", "Left", "Home", "Home"])
        self.assertEqual(decode_keys("\x1b"), ["Esc"])
        self.assertEqual(decode_keys("\x1b[200~a"), ["a"])  # unknown sequence swallowed, never seen as letters

    def feed(self, *chunks: bytes, gap: float = 0.0) -> list[str]:
        """Writes the chunks into a pipe (with a pause between them) and reads them as the dashboard does."""
        r, w = os.pipe()
        try:
            def writer() -> None:
                for chunk in chunks:
                    os.write(w, chunk)
                    time.sleep(gap)

            t = threading.Thread(target=writer)
            t.start()
            data = ""
            dec = new_decoder()
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline and len(data.encode()) < sum(len(c) for c in chunks):
                data += read_input(r, 0.5, dec)
            t.join()
            return decode_keys(data) if data else []
        finally:
            os.close(r)
            os.close(w)

    def test_sequence_split_across_reads_stays_one_key(self) -> None:
        # Left / Up / Home arriving in two parts must not become Esc + "d" (Remove), "a" (Add), "h" (Guide).
        for seq, name in ((b"\x1b[D", "Left"), (b"\x1b[A", "Up"), (b"\x1bOH", "Home"), (b"\x1b[6~", "PageDown")):
            for cut in range(1, len(seq)):
                with self.subTest(name=name, cut=cut):
                    self.assertEqual(self.feed(seq[:cut], seq[cut:], gap=0.01), [name])

    def test_lone_esc_and_utf8_split(self) -> None:
        self.assertEqual(self.feed(b"\x1b"), ["Esc"])
        self.assertEqual(self.feed("ä".encode()[:1], "ä".encode()[1:], gap=0.01), ["ä"])

    def test_held_key_over_read_limit(self) -> None:
        keys = self.feed(b"\x1b[D" * 30)  # 90 bytes: the first read of 64 ends mid-sequence
        self.assertEqual(keys, ["Left"] * 30)

    def test_fleet_stop_keys(self) -> None:
        for keys, stop in ((["Left"], False), (["PageDown", "Up"], False), (["Esc"], True), (["s"], True),
                           (["\x03"], True), (["x"], False)):
            with self.subTest(keys=keys):
                self.assertIs(any(k in STOP_KEYS for k in keys), stop)


class RenderTests(unittest.TestCase):
    def frame(self, rows: list[Row], view: View | None = None, height: int = 30, width: int = 120) -> list[str]:
        return [ANSI.sub("", line) for line in render(rows, view or View(header=" Key: test"), width, height, NOW, T)]

    def test_problems_first_with_counts(self) -> None:
        rows = [row("b-ok"), row("a-fail", "FAIL", reason="TCP/22 refused"), row("c-warn", "WARN"),
                row("d-new", "PENDING")]
        lines = self.frame(rows)
        self.assertIn("Firewalls: 4   FAIL 1  WARN 1  OK 1", lines[0])
        body = [line for line in lines if re.match(r"^ +\d+ ", line)]
        self.assertEqual([line.split()[2] for line in body], ["a-fail", "c-warn", "d-new", "b-ok"])
        self.assertEqual([r.index for r in sorted(rows, key=lambda r: r.index)], [1, 2, 3, 4])
        self.assertTrue(all(len(line) == 120 for line in lines))

    def test_ok_detail_and_last_ok(self) -> None:
        ok = row("ok", reason="", uptime="up 3 days | load 0.1 0.1 0.1", firmware="SFOS 23.0.0",
                 last_ssh=T - 300)
        down = row("down", "FAIL", reason="No answer", last_ok=T - 3 * 3600)
        text = "\n".join(self.frame([ok, down], width=200))
        self.assertIn("up 3 days | load 0.1 0.1 0.1 | SFOS 23.0.0 | login 5m ago", text)
        self.assertIn("No answer (last OK 3h ago)", text)

    def test_paging_keeps_numbers_across_pages(self) -> None:
        rows = [row(f"fw{i:03}") for i in range(40)]
        view = View(header="h")
        first = self.frame(rows, view, height=20)
        self.assertLessEqual(len(first), 20)
        self.assertEqual(view.page_count, 4)
        self.assertIn("Page 1/4", "\n".join(first))
        view.page = 3
        last = self.frame(rows, view, height=20)
        self.assertIn("Page 4/4  (rows 40-40 of 40)", "\n".join(last))
        self.assertIn("\n 40 OK", "\n".join(last))
        view.page = 99
        self.frame(rows, view, height=20)
        self.assertEqual(view.page, 3)

    def test_narrow_window_never_wraps(self) -> None:
        rows = [row("a-very-long-firewall-name", "FAIL", reason="x" * 300), row("b", uptime="up 1 day")]
        for width in (60, 80, 120, 200):
            with self.subTest(width=width):
                lines = self.frame(rows, width=width)
                self.assertEqual({len(line) for line in lines}, {width})
                self.assertTrue(lines[4].endswith("~"))

    def test_empty_and_notices(self) -> None:
        view = View(header="h", notices=["note"], events=["event"], flash="flash")
        text = "\n".join(self.frame([], view))
        self.assertIn("No firewalls yet. Press [A]", text)
        for s in (" ! flash", " ! note", " ! event"):
            self.assertIn(s, text)

    def test_hostile_name_cannot_drive_the_terminal(self) -> None:
        raw = "".join(render([row("evil\x1b[2J\x1b]0;x\x07")], View(header="h"), 120, 30, NOW, T))
        self.assertNotIn("\x1b[2J", raw)
        self.assertNotIn("\x07", raw)


class ColumnTests(unittest.TestCase):
    """Cases of the Windows edition's Get-DashboardColumns tests."""

    @staticmethod
    def fws(name_len: int, host_len: int, count: int = 1) -> list[Firewall]:
        return [Firewall(f"id{i}", "n" * name_len, "h" * host_len, 22) for i in range(count)]

    def test_widths(self) -> None:
        cases = [
            # Room for everything: always 30, also with short entries.
            (159, 8, 12, 30, 30), (159, 40, 60, 30, 30), (132, 29, 29, 30, 30),
            # 120-column window: unused width goes to DETAIL first, then HOST:PORT is cut before NAME.
            (119, 28, 12, 29, 18), (119, 8, 28, 18, 29), (119, 28, 28, 29, 18), (79, 28, 28, 18, 18),
        ]
        for width, n, h, name, addr in cases:
            with self.subTest(width=width, name_len=n, host_len=h):
                cw = dashboard_columns(width, self.fws(n, h))
                self.assertEqual((cw["NAME"], cw["HOST:PORT"]), (name, addr))

    def test_room_for_detail_from_108_columns(self) -> None:
        for width in range(108, 201):
            with self.subTest(width=width):
                cw = dashboard_columns(width, self.fws(40, 60))
                self.assertGreaterEqual(width - 1 - sum(cw.values()), MIN_DETAIL_WIDTH)

    def test_no_firewalls_and_row_count(self) -> None:
        self.assertGreaterEqual(dashboard_columns(119, [])["NAME"], 18)
        self.assertEqual(dashboard_columns(200, self.fws(5, 5, 100))["#"], 4)

    def test_fqdn_fits_in_a_wide_window(self) -> None:
        name, host = "branch-office-muenchen-01", "fw01.branch.example.com"
        r = Row(fw=Firewall.new(name, host, 2222), next_probe=T, next_ssh=T, status="OK")
        line = [ANSI.sub("", x) for x in render([r], View(header="h"), 160, 30, NOW, T)][4]
        self.assertIn(f"{name}{' ' * (30 - len(name))}{host}:2222", line)


class StandaloneWindowTests(unittest.TestCase):
    def test_wait_then_warn_then_recover(self) -> None:
        cfg, events = Config(), Events()
        r = row("ha")

        def standalone() -> CheckResult:
            return CheckResult(status="OK", ssh="Shell OK", ha_role="Primary", ha_state="Standalone")

        res = standalone()
        self.assertEqual(update_standalone_window(r, res, T, cfg, events), cfg.ha_rescan)
        self.assertEqual(res.reason, "HA peer missing - waiting up to 15m for it to rejoin (0m so far)")
        res = standalone()
        self.assertEqual(update_standalone_window(r, res, T + 16 * 60, cfg, events), cfg.ssh_interval)
        self.assertEqual(res.status, "WARN")
        self.assertTrue(res.reason.startswith("HA cluster Standalone for 16m - peer did not rejoin within 15m"))
        back = CheckResult(status="OK", ssh="Shell OK", ha_role="Primary", ha_state="Active")
        update_standalone_window(r, back, T + 20 * 60, cfg, events)
        self.assertIsNone(r.standalone_since)
        self.assertIn("ha: OK - HA peer back after 20m (cluster re-formed).", events.items[-1])

    def test_window_that_starts_at_clock_zero(self) -> None:
        # A steady time of 0.0 is a time, not "never": the wait must not restart on every rescan.
        cfg, events = Config(), Events()
        r = row("ha")
        res = CheckResult(status="OK", ssh="Shell OK", ha_role="Primary", ha_state="Standalone")
        update_standalone_window(r, res, 0.0, cfg, events)
        self.assertEqual(r.standalone_since, 0.0)
        res = CheckResult(status="OK", ssh="Shell OK", ha_role="Primary", ha_state="Standalone")
        update_standalone_window(r, res, 16 * 60.0, cfg, events)
        self.assertEqual(res.status, "WARN")

    def test_events_keep_newest(self) -> None:
        events = Events(limit=2)
        for i in range(4):
            events.add(f"e{i}", NOW)
        self.assertEqual(events.items, ["2026-11-26 12:00 e2", "2026-11-26 12:00 e3"])


class SchedulerTests(unittest.TestCase):
    def wait(self, sched: Scheduler) -> None:
        for r in sched.rows.values():
            if r.job:
                r.job.result(timeout=5)

    def test_full_then_probe_then_recheck(self) -> None:
        calls: list[tuple[str, str]] = []

        def check(f: Firewall, mode: str) -> CheckResult:
            calls.append((f.name, mode))
            if mode == "probe":
                return CheckResult(status="UP", latency_ms=3)
            return CheckResult(status="OK", ssh="Shell OK", uptime="up 1 day", latency_ms=5, firmware="SFOS 23")

        recorded: list[str] = []
        sched = Scheduler(Config(probe_interval=60, ssh_interval=600), check,
                          lambda f, r: recorded.append(f.name) or None, Events())
        try:
            sched.sync([fw("a"), fw("b")], T)
            sched.update(T)
            self.wait(sched)
            self.assertTrue(sched.update(T))
            self.assertEqual(sorted(calls), [("a", "full"), ("b", "full")])
            self.assertEqual(sorted(recorded), ["a", "b"])
            r = next(iter(sched.rows.values()))
            self.assertEqual((r.status, r.ssh, r.uptime, r.firmware, r.last_ok),
                             ("OK", "Shell OK", "up 1 day", "SFOS 23", T))
            self.assertEqual(r.next_ssh, T + 600)

            later = T + 61
            sched.update(later)
            self.wait(sched)
            sched.update(later)
            self.assertEqual(sum(1 for c in calls if c[1] == "probe"), 2)

            sched.recheck_all(later)
            sched.update(later)
            self.wait(sched)
            self.assertEqual(sum(1 for c in calls if c[1] == "full"), 4)
        finally:
            sched.stop()

    def test_probe_failure_marks_down_and_recovery_rechecks(self) -> None:
        state = {"up": False}

        def check(f: Firewall, mode: str) -> CheckResult:
            if mode == "probe":
                return CheckResult(status="UP" if state["up"] else "FAIL", reason="No answer on TCP/22")
            return CheckResult(status="FAIL", ssh="-", reason="No answer on TCP/22")

        sched = Scheduler(Config(probe_interval=5, ssh_interval=600), check, lambda f, r: None, Events())
        try:
            sched.sync([fw("a")], T)
            sched.update(T)
            self.wait(sched)
            sched.update(T)
            r = next(iter(sched.rows.values()))
            self.assertTrue(r.net_down)
            state["up"] = True
            t = T + 6
            sched.update(t)  # probe, not full: the network is down
            self.assertEqual(r.job_mode, "probe")
            self.wait(sched)
            sched.update(t)
            self.assertFalse(r.net_down)
            self.assertEqual(r.next_ssh, t)  # recovered -> verify login now
        finally:
            sched.stop()

    def test_crash_and_checking_state(self) -> None:
        gate = threading.Event()

        def check(f: Firewall, mode: str) -> CheckResult:
            if f.name == "crash":
                raise RuntimeError("boom")
            gate.wait(5)
            return CheckResult(status="OK", ssh="Shell OK")

        sched = Scheduler(Config(), check, lambda f, r: None, Events())
        try:
            sched.sync([fw("crash"), fw("slow")], T)
            sched.update(T)
            slow = next(r for r in sched.rows.values() if r.fw.name == "slow")
            for _ in range(50):
                if slow.started.is_set():
                    break
                time.sleep(0.05)
            sched.update(T)
            self.assertEqual(slow.ssh, "checking")
            crash = next(r for r in sched.rows.values() if r.fw.name == "crash")
            self.assertEqual((crash.status, crash.ssh), ("FAIL", "Error"))
            self.assertIn("Worker crashed: boom", crash.reason)
            gate.set()
        finally:
            gate.set()
            sched.stop()

    def test_sync_keeps_state_and_drops_removed(self) -> None:
        sched = Scheduler(Config(), lambda f, m: CheckResult(), lambda f, r: None, Events())
        try:
            a, b = fw("a"), fw("b")
            sched.sync([a, b], T)
            sched.rows[a.id].status = "OK"
            sched.sync([a], T)
            self.assertEqual(list(sched.rows), [a.id])
            self.assertEqual(sched.rows[a.id].status, "OK")
        finally:
            sched.stop()


class LockTests(DataDirTestCase):
    def test_one_dashboard_per_data_folder(self) -> None:
        with DashboardLock(self.paths):
            with self.assertRaisesRegex(ToolError, "already runs"), DashboardLock(self.paths):
                pass
        with DashboardLock(self.paths):
            pass


if __name__ == "__main__":
    unittest.main()
