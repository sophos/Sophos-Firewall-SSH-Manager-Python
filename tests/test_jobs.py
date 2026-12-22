"""Scheduled jobs: time input (Pester cases), job files, list / cancel / skip rules, launchd plist and systemd
arguments, and the Windows import."""

import json
import os
import plistlib
import pwd
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from sophos_ssh_manager import jobs, jobsched_linux
from sophos_ssh_manager.errors import ToolError
from sophos_ssh_manager.jobsched_darwin import LaunchdScheduler, label, plist_bytes, protected_location
from sophos_ssh_manager.jobsched_linux import SystemdScheduler, lingering, systemd_run_args
from sophos_ssh_manager.store import Firewall, load_firewalls
from sophos_ssh_manager.winimport import import_windows

from .helpers import DataDirTestCase
from .test_keys import ECDSA, ECDSA_FP, ED25519, ED25519_FP

ID1 = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
ID2 = "9b2c7f10-1a2b-4c3d-8e9f-0a1b2c3d4e5f"


class TimeInputTests(unittest.TestCase):
    NOW = datetime(2026, 1, 15, 10, 0, 0)  # mid-January: no daylight saving change near this date anywhere

    def test_parses(self) -> None:
        cases = [("today 19:30", datetime(2026, 1, 15, 19, 30)), ("tomorrow 02:00", datetime(2026, 1, 16, 2, 0)),
                 ("Tomorrow 9:05", datetime(2026, 1, 16, 9, 5)), ("today 10:02", datetime(2026, 1, 15, 10, 2)),
                 ("today 23:59", datetime(2026, 1, 15, 23, 59))]
        for text, at in cases:
            with self.subTest(text=text):
                self.assertEqual(jobs.convert_schedule_time(text, self.NOW), (at, None))

    def test_refuses(self) -> None:
        for text in ["", "now", "19:30", "today 24:00", "today 19:60", "today 7pm", "next week 10:00",
                     "today 19:30\n", "today 10:01", "today 09:00"]:
            with self.subTest(text=text):
                at, err = jobs.convert_schedule_time(text, self.NOW)
                self.assertIsNone(at)
                self.assertTrue(err)

    def test_refuses_daylight_saving_changes(self) -> None:
        old = os.environ.get("TZ")
        os.environ["TZ"] = "Europe/Berlin"
        time.tzset()
        try:
            at, err = jobs.convert_schedule_time("today 02:30", datetime(2026, 3, 29, 0, 0))  # skipped hour
            self.assertIsNone(at)
            self.assertIn("daylight saving", err or "")
            at, err = jobs.convert_schedule_time("today 02:30", datetime(2026, 10, 25, 0, 0))  # repeated hour
            self.assertIsNone(at)
            at, _ = jobs.convert_schedule_time("today 04:00", datetime(2026, 3, 29, 0, 0))
            self.assertEqual(at, datetime(2026, 3, 29, 4, 0))
        finally:
            if old is None:
                del os.environ["TZ"]
            else:
                os.environ["TZ"] = old
            time.tzset()


class ParseUtcTests(unittest.TestCase):
    def test_formats(self) -> None:
        utc = timezone.utc
        cases = [
            ("2026-11-26T14:31:00.0000000Z", datetime(2026, 11, 26, 14, 31, tzinfo=utc)),  # .NET "o", Windows jobs
            ("2026-11-26T14:31:00.1234567Z", datetime(2026, 11, 26, 14, 31, 0, 123456, tzinfo=utc)),
            ("2026-11-26T15:31:00+01:00", datetime(2026, 11, 26, 14, 31, tzinfo=utc)),
            ("2026-11-26T14:31:00", datetime(2026, 11, 26, 14, 31, tzinfo=utc)),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(jobs.parse_utc(text), expected)
        for bad in ["never", "2026-11-26", "2026-11-26T14:31:00Zjunk", "2026-13-01T00:00:00Z"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                jobs.parse_utc(bad)


class FakeScheduler(jobs.JobScheduler):
    name = "fake"

    def __init__(self, fail: bool = False) -> None:
        self.registered: dict[str, list[str]] = {}
        self.removed: list[str] = []
        self.done: list[str] = []
        self.fail = fail

    def problem(self) -> str | None:
        return None

    def keep_on_hint(self) -> str:
        return "Keep it on."

    def register(self, job_id: str, at: datetime, argv: list[str], err_log: Path) -> None:
        if self.fail:
            raise ToolError("denied")
        self.registered[job_id] = argv

    def remove(self, job_id: str) -> None:
        self.removed.append(job_id)

    def finished(self, job_id: str) -> None:
        self.done.append(job_id)

    def is_running(self, job_id: str) -> bool:
        return False


class JobFileTests(DataDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.run_log = self.tmp / "fleet-runs.log"
        self.fws = [Firewall(ID1, "fw-a", "fw-a", 22), Firewall(ID2, "fw-b", "fw-b", 22)]

    def new(self, sched: jobs.JobScheduler, at: datetime, command: str = "uptime", problem: str | None = None
            ) -> jobs.Job:
        return jobs.new_fleet_job(self.paths, sched, self.fws, "shell", command, False, [], at,
                                  lambda job_id: ["/x/sophos-ssh-manager", "--run-job", job_id], self.run_log, problem)

    def test_create_read_and_windows_fields(self) -> None:
        sched = FakeScheduler()
        job = self.new(sched, datetime.now() + timedelta(hours=1))
        self.assertEqual(sched.registered[job["Id"]][-1], job["Id"])
        on_disk = json.loads(jobs.job_path(self.paths, job["Id"]).read_text())
        self.assertEqual(list(on_disk), list(jobs.FIELDS))
        self.assertRegex(on_disk["AtUtc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.0000000Z$")
        self.assertEqual(jobs.read_job(self.paths, job["Id"]), on_disk)
        self.assertIn("SCHEDULED job", self.run_log.read_text())

    def test_refusals_leave_no_job(self) -> None:
        with self.assertRaisesRegex(ToolError, "less than a minute"):
            self.new(FakeScheduler(), datetime.now() + timedelta(seconds=30))
        with self.assertRaisesRegex(ToolError, "blocked here"):
            self.new(FakeScheduler(), datetime.now() + timedelta(hours=1), problem="blocked here")
        with self.assertRaisesRegex(ToolError, "fake refused the job"):
            self.new(FakeScheduler(fail=True), datetime.now() + timedelta(hours=1))
        self.assertEqual(list(jobs.job_dir(self.paths).glob("*.json")), [])

    def test_invalid_files_are_ignored(self) -> None:
        job = self.new(FakeScheduler(), datetime.now() + timedelta(hours=1))
        path = jobs.job_path(self.paths, job["Id"])
        for change in ({"Mode": "bash"}, {"Command": "reboot\u00e4"}, {"FirewallIds": ["x"]}, {"Status": "Odd"},
                       {"Id": ID1}, {"AtUtc": "never"},
                       # bool("false") is True: a string must not turn auto-yes on
                       {"AnswerYes": "false"}, {"AnswerYes": 0}, {"TaskGone": "no"}, {"TargetNames": 5},
                       {"TargetNames": [1]}, {"Critical": "rm"}, {"Result": None},
                       # Content checks, each with the right type (Windows edition 1.1.0 fixed these there).
                       {"Mode": "Shell"}, {"Command": ""}, {"Command": "iptables \u2013F"},
                       {"Command": "uptime\nreboot"}, {"FirewallIds": []}, {"FirewallIds": ["fw01"]},
                       {"Status": "Ready"}, {"Status": "pending"}):
            with self.subTest(change=change):
                path.write_text(json.dumps({**job, **change}))
                self.assertIsNone(jobs.read_job(self.paths, job["Id"]))

    def test_list_marks_missed_and_purges_old(self) -> None:
        sched = FakeScheduler()
        job = self.new(sched, datetime.now() + timedelta(hours=1))
        old = self.new(sched, datetime.now() + timedelta(hours=1))
        later = datetime.now() + timedelta(hours=2)
        listed = jobs.job_list(self.paths, sched, later)
        self.assertEqual({j["Status"] for j in listed}, {"Missed"})
        self.assertEqual(sorted(sched.removed), sorted([job["Id"], old["Id"]]))
        self.assertTrue(all(j["TaskGone"] for j in listed))
        listed = jobs.job_list(self.paths, sched, datetime.now() + timedelta(days=32))
        self.assertEqual(listed, [])
        self.assertEqual(list(jobs.job_dir(self.paths).glob("*.json")), [])

    def test_cancel(self) -> None:
        sched = FakeScheduler()
        job = self.new(sched, datetime.now() + timedelta(hours=1))
        self.assertEqual(jobs.cancel_job(self.paths, sched, job, self.run_log), "Cancelled. Nothing will be sent.")
        self.assertEqual(jobs.read_job(self.paths, job["Id"])["Status"], "Cancelled")  # type: ignore[index]
        self.assertIn("CANCELLED scheduled job", self.run_log.read_text())
        soon = self.new(sched, datetime.now() + timedelta(seconds=70))
        soon["AtUtc"] = (datetime.now(timezone.utc) + timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")
        self.assertIn("cannot be cancelled", jobs.cancel_job(self.paths, sched, soon, self.run_log))

    def test_skip_rules(self) -> None:
        at = datetime(2026, 1, 15, 2, 0, tzinfo=timezone.utc)
        job = {"Status": "Pending", "AtUtc": at.strftime("%Y-%m-%dT%H:%M:%S.0000000Z")}
        self.assertIsNone(jobs.skip_reason(job, at + timedelta(minutes=5)))
        self.assertIn("early", jobs.skip_reason(job, at - timedelta(minutes=10)) or "")
        self.assertTrue((jobs.skip_reason(job, at + timedelta(minutes=16)) or "").startswith("MISSED"))
        self.assertEqual(jobs.skip_reason({**job, "Status": "Done"}, at), "job is Done")

    def test_unconfirmed_critical(self) -> None:
        job = {"Mode": "shell", "Command": "uptime; reboot", "Critical": []}
        self.assertEqual(len(jobs.unconfirmed_critical(job)), 1)
        job["Critical"] = jobs.critical_matches("shell", "uptime; reboot")
        self.assertEqual(jobs.unconfirmed_critical(job), [])


class PlatformTests(unittest.TestCase):
    def test_launchd_plist(self) -> None:
        argv = ["/Users/u/Tools/ssm/sophos-ssh-manager", "--run-job", ID1]
        p = plistlib.loads(plist_bytes(ID1, datetime(2026, 12, 24, 2, 5), argv, Path("/l/err")))
        self.assertEqual(p["Label"], label(ID1))
        self.assertEqual(p["ProgramArguments"], argv)
        self.assertEqual(p["StartCalendarInterval"], {"Month": 12, "Day": 24, "Hour": 2, "Minute": 5})
        self.assertFalse(p["RunAtLoad"])
        self.assertEqual(p["StandardErrorPath"], "/l/err")

    def test_protected_folders(self) -> None:
        home = Path("/Users/u")
        self.assertEqual(protected_location(home / "Downloads/SSH manager/x", home), "/Users/u/Downloads")
        self.assertEqual(protected_location(home / "Documents", home), "/Users/u/Documents")
        self.assertIsNone(protected_location(home / "Tools/x", home))
        self.assertIsNone(protected_location(home / "DownloadsOld/x", home))

    def test_systemd_args(self) -> None:
        args = systemd_run_args(ID1, datetime(2026, 12, 24, 2, 5), ["/opt/ssm/sophos-ssh-manager"], Path("/l/err"))
        self.assertIn("--user", args)
        self.assertIn("--on-calendar=2026-12-24 02:05:00", args)
        self.assertIn(f"--unit=sophos-ssh-manager-job-{ID1}", args)
        self.assertIn("--property=StandardOutput=null", args)  # firewall output never goes to the journal
        self.assertIn("--property=StandardError=append:/l/err", args)
        self.assertEqual(args[-2:], ["--", "/opt/ssm/sophos-ssh-manager"])

    def test_systemd_args_refuse_expandable_paths(self) -> None:
        # systemd would expand $HOME / ${X} in the command and %h in the log path: run or write elsewhere.
        at = datetime(2026, 12, 24, 2, 5)
        for argv, err in (
            (["/opt/$HOME/sophos-ssh-manager"], Path("/l/err")),
            (["/opt/ssm/sophos-ssh-manager", "--log-path", "/l/${X}"], Path("/l/err")),
            (["/opt/ssm/sophos-ssh-manager"], Path("/l/%h/err")),
            (["/opt/ssm/sophos-ssh-manager"], Path("/l/a\nb/err")),
        ):
            with self.subTest(argv=argv, err=err), self.assertRaises(ToolError):
                systemd_run_args(ID1, at, argv, err)
        # Spaces are fine: every value is its own argument.
        systemd_run_args(ID1, at, ["/opt/my tools/sophos-ssh-manager"], Path("/l/my logs/err"))

    def test_lingering(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "luch").touch()
            self.assertTrue(lingering("luch", Path(d)))
            self.assertFalse(lingering("other", Path(d)))
        self.assertFalse(lingering("luch", Path("/nonexistent/linger")))

    def test_keep_on_hint(self) -> None:
        # Without lingering, ending the last session (SSH too) drops the timer: the hint must say how to avoid it.
        user = pwd.getpwuid(os.getuid()).pw_name
        with tempfile.TemporaryDirectory() as d, mock.patch.object(jobsched_linux, "LINGER_DIR", Path(d)):
            hint = SystemdScheduler().keep_on_hint()
            self.assertIn("stay logged in", hint)
            self.assertIn("loginctl enable-linger", hint)
            (Path(d) / user).touch()
            linger_hint = SystemdScheduler().keep_on_hint()
            self.assertIn("logging out is fine", linger_hint)
        for h in (hint, linger_hint):
            self.assertNotIn("Mac", h)
        self.assertIn("Mac", LaunchdScheduler(Path("/x"), Path("/x")).keep_on_hint())


class WindowsImportTests(DataDirTestCase):
    def windows_folder(self, entries: list[dict[str, object]], known_hosts: str) -> Path:
        src = self.tmp / "windows copy"
        src.mkdir()
        (src / "firewalls.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(entries, indent=4).encode())
        (src / "known_hosts").write_bytes(known_hosts.replace("\n", "\r\n").encode())
        return src

    def test_import(self) -> None:
        self.paths.known_hosts.write_text("")
        entries = [
            {"Id": ID1, "Name": "pinned", "Host": "fw01", "Port": 22, "User": "admin",
             "HostKeys": [{"Type": "ssh-ed25519", "Fingerprint": ED25519_FP, "Added": "x", "Note": "initial"}]},
            {"Id": ID2, "Name": "mismatch", "Host": "fw02", "Port": 2222, "User": "admin",
             "HostKeys": [{"Type": "ssh-ed25519", "Fingerprint": ED25519_FP, "Added": "x", "Note": "initial"}]},
        ]
        src = self.windows_folder(entries, f"fw01 ssh-ed25519 {ED25519}\n[fw02]:2222 ecdsa-sha2-nistp256 {ECDSA}\n")
        report = import_windows(src, self.paths)
        self.assertEqual((report.imported, report.unpinned, report.skipped), (["pinned", "mismatch"], ["mismatch"], []))
        self.assertEqual(self.paths.known_hosts.read_text(), f"fw01 ssh-ed25519 {ED25519}\n")
        loaded = {f.name: f for f in load_firewalls(self.paths)}
        self.assertEqual(loaded["mismatch"].host_keys, [])
        self.assertNotIn(ECDSA_FP, self.paths.known_hosts.read_text())
        again = import_windows(src, self.paths)
        self.assertEqual(len(again.skipped), 2)
        self.assertEqual(again.imported, [])

    def test_invalid_entry_writes_nothing(self) -> None:
        src = self.windows_folder([{"Id": ID1, "Name": "x", "Host": "fw\nevil", "Port": 22, "User": "admin"}], "")
        with self.assertRaises(ToolError):
            import_windows(src, self.paths)
        self.assertFalse(self.paths.firewalls.exists())

    def test_missing_folder(self) -> None:
        with self.assertRaisesRegex(ToolError, "not found"):
            import_windows(self.tmp / "nope", self.paths)


if __name__ == "__main__":
    unittest.main()
