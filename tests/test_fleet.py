"""Fleet command: Pester cases of the Windows repo (critical rules, run state), helpers, logs, and the worker
against the fake SFOS console (prompts, auto-yes, --More--, Ctrl+C, force stop, reboot, Device Console)."""

import io
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from sophos_ssh_manager.engine import SshSession
from sophos_ssh_manager.fleet import (
    CRITICAL_LIMIT,
    MAX_OUTPUT,
    ExecResult,
    Live,
    append_log,
    critical_matches,
    exec_block_reason,
    firewall_log_path,
    is_command_text,
    remove_echo,
    response_summary,
    run_command,
    run_log_entry,
    run_state,
    shell_command,
    shell_end_problem,
)
from sophos_ssh_manager.fleetui import FleetConfig, show_dry_run
from sophos_ssh_manager.store import Firewall

FAKE = str(Path(__file__).resolve().parent / "fake_sfos.py")


class DryRunTests(unittest.TestCase):
    def show(self, command: str) -> str:
        with tempfile.TemporaryDirectory() as d:
            cfg = FleetConfig(log_dir=Path(d), dry_run=True)
            out = io.StringIO()
            with redirect_stdout(out):
                show_dry_run([Firewall.new("fw01", "10.0.0.1", 22)], "shell", command, False,
                             critical_matches("shell", command), cfg, [])
            return out.getvalue()

    def test_names_what_the_check_cannot_see(self) -> None:
        # Without a match the dry run says what a text pattern check misses (Windows edition 1.1.0).
        text = self.show("echo cmVib290 | base64 -d | sh")
        self.assertIn(f"Critical : no match. {CRITICAL_LIMIT}", text)
        self.assertIn("hidden in a script, a variable or encoded text", CRITICAL_LIMIT)
        text = self.show("reboot")
        self.assertIn("Critical : YES", text)
        self.assertNotIn(CRITICAL_LIMIT, text)


class CriticalTests(unittest.TestCase):
    def test_flags(self) -> None:
        cases = [
            ("shell", "reboot"), ("shell", "shutdown -h now"), ("shell", "systemctl reboot"),
            ("shell", "service ips:restart -ds nosync"), ("shell", "rm -rf /tmp/x"),
            ("shell", "find /var -name x -delete"),
            ("shell", "dd if=/dev/zero of=/dev/sda"), ("shell", "echo x > /etc/passwd"), ("shell", "iptables -F"),
            ("shell", "ip link set eth0 down"), ("shell", "kill -9 1234"), ("shell", "crontab -r"),
            ("shell", "chmod -R 777 /"), ("shell", "REBOOT"), ("console", "system reboot"),
            ("shell", "cat /log/reboot.log"),  # known false positive: costs one extra prompt, by design
        ]
        for mode, cmd in cases:
            with self.subTest(mode=mode, cmd=cmd):
                self.assertTrue(critical_matches(mode, cmd))

    def test_lets_through(self) -> None:
        cases = [
            ("shell", "uptime"), ("shell", "ls -la /tmp"), ("shell", "iptables -L -n"), ("shell", "ip addr show"),
            ("shell", "systemctl status sshd"), ("shell", "crontab -l"), ("shell", "chmod 644 /tmp/x"),
            ("console", "system diagnostics show version-info"),
            ("console", "rm -rf /tmp/x"),  # shell-only rules do not apply to the device console
        ]
        for mode, cmd in cases:
            with self.subTest(mode=mode, cmd=cmd):
                self.assertEqual(critical_matches(mode, cmd), [])

    def test_names_the_matched_text(self) -> None:
        self.assertIn("matched: 'reboot'", critical_matches("shell", "sleep 5; reboot")[0])

    def test_command_text(self) -> None:
        self.assertTrue(is_command_text("df -h | grep /var"))
        for bad in ["", "x" * 1001, "\uff52eboot", "iptables \u2013F", "ls\tx", "echo \u00e4"]:
            with self.subTest(bad=bad):
                self.assertFalse(is_command_text(bad))


class ShellEndTests(unittest.TestCase):
    """The end marker follows the command on the same line: anything that swallows it turns the run into a
    TIMEOUT. Verdicts cross-checked against /bin/sh."""

    def test_marker_runs(self) -> None:
        for ok in ["uptime", "echo a#b", "echo $#", "echo ${#HOME}", 'echo "#x"', "echo '#x'", "echo \\#x",
                   'echo "a"#b', "echo 'it''s'", 'echo "a\\"b"', "ls;", "ls ;;", "sleep 5 &", "df -h | grep /var",
                   r"find /tmp -name x -exec ls {} \;", "printf '%s\\n' x", "ls ; ;"]:
            with self.subTest(ok=ok):
                self.assertIsNone(shell_end_problem(ok))

    def test_marker_swallowed(self) -> None:
        cases = [("uptime # note", "comment"), ("#x", "comment"), ("ls;#x", "comment"), ("ls|#x", "comment"),
                 ("echo 'a#b' # c", "comment"), ('echo "abc', 'unclosed " quote'), ("echo 'abc", "unclosed ' quote"),
                 ('echo "a\\"', 'unclosed " quote'), ("ls |", "ends with |"), ("ls ||", "ends with |"),
                 ("ls \\", "backslash"), (";", "no command"), (" ; ; ", "no command"),
                 # "false && echo marker": the marker would run only on success
                 ("false &&", "ends with &&"), ("ls && ;", "ends with &&"), ("a && b &&", "ends with &&")]
        for bad, why in cases:
            with self.subTest(bad=bad):
                self.assertIn(why, shell_end_problem(bad) or "")

    def test_shell_command_keeps_escaped_semicolon(self) -> None:
        self.assertEqual(shell_command(" uptime ;; "), "uptime")
        self.assertEqual(shell_command("uptime ; ; "), "uptime")  # " ; ;" is a syntax error in sh
        self.assertEqual(shell_command(r"find . -exec ls {} \; ;"), r"find . -exec ls {} \;")
        self.assertEqual(shell_command(r"find . -exec ls {} \;"), r"find . -exec ls {} \;")
        self.assertEqual(shell_command(r"find . -exec ls {} \;;"), r"find . -exec ls {} \;")


class RunStateTests(unittest.TestCase):
    def test_run_state(self) -> None:
        cases = [
            ("OK", None, False, "OK"), ("OK", 0, False, "OK"), ("OK", 1, False, "FAILED"),
            ("CLOSED", None, False, "OK"),
            ("STOPPED", None, False, "STOPPED"), ("NOTRUN", None, False, "NOT RUN"), ("TIMEOUT", None, True, "TIMEOUT"),
            ("TIMEOUT", 0, True, "TIMEOUT"), ("TIMEOUT", 1, True, "FAILED"), ("TIMEOUT", None, False, "FAILED"),
            ("FAIL", None, False, "FAILED"),
        ]
        for status, rc, clean, run in cases:
            with self.subTest(status=status, rc=rc, clean=clean):
                self.assertEqual(run_state(ExecResult(status=status, rc=rc, clean=clean)), run)

    def test_response_summary(self) -> None:
        self.assertEqual(response_summary(ExecResult(status="OK", output="a\nb\nc")), "a  (+2 lines)")
        self.assertEqual(response_summary(ExecResult(status="OK", rc=2, output="")), "rc=2: (no response)")
        self.assertEqual(response_summary(ExecResult(status="TIMEOUT", output="x\n3 packets")), "timeout: 3 packets")
        self.assertEqual(response_summary(ExecResult(status="PROMPT", prompt="Sure? (y/n)")),
                         "asks for input, not answered: Sure? (y/n)")
        self.assertEqual(response_summary(ExecResult(status="OK", output="done", answered=["q -> y"])),
                         "[auto-yes x1] done")

    def test_remove_echo(self) -> None:
        sent = 'uptime ; echo "SSM_END_$((1+1))_abc rc=$?"'
        self.assertEqual(remove_echo('uptime ; echo "SSM_END_$((1+1))_abc\n rc=$?"\nup 3 days\n', sent), "up 3 days")
        self.assertEqual(remove_echo("other\nup\n", sent), "other\nup")  # echo not recognized: kept
        self.assertEqual(remove_echo("uptime\nline1\n --More-- line2\n", "uptime"), "line1\nline2")

    def test_block_reason(self) -> None:
        self.assertIsNone(exec_block_reason("OK", "Shell OK", ""))
        self.assertIsNone(exec_block_reason("WARN", "Shell OK", "HA peer missing"))
        self.assertEqual(exec_block_reason("OK", "checking", ""), "check running - try again in a few seconds")
        self.assertEqual(exec_block_reason("PENDING", "...", "x"), "not checked yet")
        self.assertEqual(exec_block_reason("FAIL", "Denied", "Key login denied"), "Key login denied")


class LogTests(unittest.TestCase):
    def test_paths_and_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            fw = Firewall.new("HA lab", "172.17.1.1", 22)
            self.assertEqual(firewall_log_path(d, fw).name, "HA_lab_172.17.1.1.log")
            self.assertEqual(firewall_log_path(d, Firewall.new("fw", "fw", 2222)).name, "fw_2222.log")
            self.assertEqual(firewall_log_path(d, Firewall.new("a/b", "2001:db8::1", 22)).name, "a_b_2001_db8__1.log")
            log = d / "fleet-runs.log"
            run_log_entry(log, ["Advanced Shell > uptime", "1 firewall(s)"], ["nothing sent"], ["     targets: x"])
            text = log.read_text()
            self.assertRegex(text, r"^\n==== \d{4}-\d\d-\d\d \d\d:\d\d:\d\d \| Advanced Shell > uptime \| "
                                   r"1 firewall\(s\) \| "
                                   r".+ on .+ \| v\d+\.\d+\.\d+ \| nothing sent\n     targets: x\n$")
            self.assertEqual(stat.S_IMODE(os.stat(log).st_mode), 0o600)
            link = d / "link.log"
            link.symlink_to(log)
            with self.assertRaises(OSError):
                append_log(link, ["x"])


class WorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "sent.log"
        self.log.touch()

    def run_cmd(self, cmd: str, mode: str = "shell", scenario: str = "ha", cmd_timeout: int = 20,
                answer_yes: bool = False, live: Live | None = None) -> ExecResult:
        live = live or Live()

        def opener(on_text):  # type: ignore[no-untyped-def]
            args = ["-I", FAKE, scenario, str(self.log)]
            return SshSession(sys.executable, args, max_text=MAX_OUTPUT, on_text=on_text)

        return run_command(mode, cmd, opener, 3, cmd_timeout, live, answer_yes)

    def test_shell_ok_with_exit_code(self) -> None:
        live = Live()
        r = self.run_cmd("uptime", live=live)
        self.assertEqual((r.status, r.rc, run_state(r)), ("OK", 0, "OK"))
        self.assertEqual(r.output.strip(), "14:25:01 up 12 days,  3:04,  1 user,  load average: 0.15, 0.20, 0.18")
        self.assertEqual(r.header.get("firmware"), "SFOS 23.0.0 GA-Build371")
        self.assertGreaterEqual(live.mark, 0)
        self.assertTrue(live.frozen)
        self.assertEqual(self.log.read_text().splitlines()[-2:], ["0", "0"])  # left both menus cleanly

    def test_non_zero_exit_code(self) -> None:
        r = self.run_cmd("false")
        self.assertEqual((r.status, r.rc, run_state(r)), ("OK", 1, "FAILED"))

    def test_question_not_answered_by_default(self) -> None:
        r = self.run_cmd("ask")
        self.assertEqual((r.status, r.prompt), ("PROMPT", "Are you sure? (y/n)"))
        self.assertNotIn("y", self.log.read_text().splitlines())

    def test_auto_yes_answers_y_n_never_passwords(self) -> None:
        r = self.run_cmd("ask", answer_yes=True)
        self.assertEqual((r.status, r.rc, r.answered), ("OK", 0, ["Are you sure? (y/n) -> y"]))
        self.assertIn("done", r.output)
        r = self.run_cmd("askpass", answer_yes=True)
        self.assertEqual((r.status, r.prompt, r.answered), ("PROMPT", "Password:", []))

    def test_more_is_paged(self) -> None:
        r = self.run_cmd("more")
        self.assertEqual((r.status, r.output), ("OK", "line1\nline2"))

    def test_timeout_interrupts_with_ctrl_c(self) -> None:
        r = self.run_cmd("sleepy", cmd_timeout=2)
        self.assertEqual((r.status, r.clean, r.rc, run_state(r)), ("TIMEOUT", True, 0, "TIMEOUT"))
        self.assertEqual(response_summary(r), "timeout: 3 packets transmitted")

    def test_stop_and_force_stop(self) -> None:
        live = Live()
        threading.Timer(1.5, lambda: setattr(live, "stop", True)).start()
        r = self.run_cmd("sleepy", live=live)
        self.assertEqual((r.status, run_state(r)), ("STOPPED", "STOPPED"))

        live = Live()

        def force() -> None:
            live.stop = True
            time.sleep(1)
            live.kill = True
            if live.session:
                live.session.kill()

        threading.Timer(1.5, force).start()
        start = time.monotonic()
        r = self.run_cmd("stubborn", live=live)
        self.assertEqual(r.status, "STOPPED")
        self.assertIn("Force stop pressed", r.reason)
        self.assertLess(time.monotonic() - start, 8)

    def test_reboot_closes_the_session(self) -> None:
        r = self.run_cmd("reboot")
        self.assertEqual((r.status, run_state(r)), ("CLOSED", "OK"))
        self.assertEqual(response_summary(r), "Rebooting... - session closed by firewall")

    def test_device_console(self) -> None:
        r = self.run_cmd("system diagnostics show version-info", mode="console")
        self.assertEqual(r.status, "OK")
        self.assertIn("SFOS 23.0.0", r.output)
        self.assertEqual(self.log.read_text().splitlines()[0], "4")  # menu number read from the menu

    def test_nothing_sent(self) -> None:
        live = Live(stop=True)
        self.assertEqual(self.run_cmd("uptime", live=live).status, "NOTRUN")
        r = self.run_cmd("uptime", scenario="noshell")
        self.assertEqual(r.status, "FAIL")
        self.assertTrue(r.reason.endswith("Nothing sent."))
        r = self.run_cmd("uptime", scenario="denied")
        self.assertIn("SSH login failed: admin@192.0.2.1: Permission denied (publickey).", r.reason)
        self.assertNotIn("uptime", self.log.read_text())


class SelectionTests(unittest.TestCase):
    def test_parse_selection(self) -> None:
        from sophos_ssh_manager.fleetui import parse_selection

        self.assertEqual(parse_selection("all", 3), [1, 2, 3])
        self.assertEqual(parse_selection("3, 1 2-2", 5), [1, 2, 3])
        self.assertEqual(parse_selection("5-3", 5), [3, 4, 5])
        self.assertEqual(parse_selection("0", 5), "Out of range: 0 (1-5)")
        self.assertEqual(parse_selection("2-9", 5), "Out of range: 2-9 (1-5)")
        self.assertEqual(parse_selection("x", 5), "Invalid selection: x")


class RunFleetTests(unittest.TestCase):
    def test_run_logs_every_firewall(self) -> None:
        import contextlib
        import io

        from sophos_ssh_manager.fleetui import FleetConfig, run_fleet

        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp) / "logs"
            logs.mkdir(mode=0o700)
            sent = Path(tmp) / "sent.log"
            sent.touch()
            targets = [Firewall.new("fw-a", "192.0.2.1", 22), Firewall.new("fw-b", "192.0.2.2", 22)]
            scenario = {targets[0].id: "ha", targets[1].id: "noshell"}

            def opener(fw):  # type: ignore[no-untyped-def]
                args = ["-I", FAKE, scenario[fw.id], str(sent)]
                return lambda on_text: SshSession(sys.executable, args, max_text=MAX_OUTPUT, on_text=on_text)

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                done = run_fleet(None, targets, "shell", "uptime", False, [],  # type: ignore[arg-type]
                                 FleetConfig(2, 3, 20, logs), [], opener)
            self.assertEqual(done, "Done: OK 1  FAILED 1")
            index = (logs / "fleet-runs.log").read_text()
            self.assertIn("| Advanced Shell > uptime | 2 firewall(s) |", index)
            self.assertIn("OK     fw-a (192.0.2.1)", index)
            self.assertIn("FAILED fw-b (192.0.2.2)", index)
            self.assertTrue(index.rstrip().endswith("Done: OK 1  FAILED 1"))
            fw_log = (logs / "fw-a_192.0.2.1.log").read_text()
            self.assertIn("| Advanced Shell > uptime | RUN: OK |", fw_log)
            self.assertIn("Firmware SFOS 23.0.0 GA-Build371", fw_log)
            self.assertIn("load average: 0.15, 0.20, 0.18", fw_log)
            for f in logs.iterdir():
                self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o600)
            self.assertIn("RUN: FAILED", out.getvalue())


if __name__ == "__main__":
    unittest.main()
