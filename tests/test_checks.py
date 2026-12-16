"""Session engine and check worker against a fake SFOS console, plus the parsing and status helpers."""

import contextlib
import io
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

from sophos_ssh_manager import commands
from sophos_ssh_manager.checks import (
    CheckResult,
    get_ha_role,
    is_internal_ip,
    resolve_check_result,
    run_check,
    ssh_failure,
    update_ha_info,
)
from sophos_ssh_manager.engine import _ANSI_RX, SshSession, kill_all_sessions, read_menu_header
from sophos_ssh_manager.store import Firewall

FAKE = str(Path(__file__).resolve().parent / "fake_sfos.py")
MONITOR_ONLY = {"", "5", "3", "uptime", "exit", "0"}


class FakeConsoleTestCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "sent.log"
        self.log.touch()
        # Something must accept TCP before the session starts: a listening socket on localhost.
        self.server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(self.server.close)
        self.port = self.server.getsockname()[1]

    def check(self, scenario: str, mode: str = "full", timeout: int = 2) -> CheckResult:
        def open_session() -> SshSession:
            return SshSession(sys.executable, ["-I", FAKE, scenario, str(self.log)])

        return run_check("127.0.0.1", self.port, mode, timeout, open_session)

    def sent(self) -> list[str]:
        return self.log.read_text().splitlines()


class CheckTests(FakeConsoleTestCase):
    def test_ha_primary_full_check(self) -> None:
        r = self.check("ha")
        self.assertEqual((r.status, r.ssh, r.reason), ("OK", "Shell OK", ""))
        self.assertEqual(r.uptime, "up 12 days, 3:04 | load 0.15 0.20 0.18")
        self.assertEqual((r.ha_role, r.ha_node, r.ha_state), ("Primary", "Node1", "Active"))
        self.assertEqual((r.firmware, r.model), ("SFOS 23.0.0 GA-Build371", "XGS3380"))
        self.assertIsNotNone(r.latency_ms)
        # Monitor-only: menu numbers read from the menu, uptime, then a clean exit.
        self.assertEqual(self.sent(), ["5", "3", "uptime", "exit", "0", "0"])

    def test_standalone(self) -> None:
        r = self.check("standalone")
        self.assertEqual((r.status, r.ssh, r.ha_role, r.ha_node, r.model), ("OK", "Shell OK", None, None, "XGS2100"))

    def test_press_enter_banner(self) -> None:
        r = self.check("banner")
        self.assertEqual(r.status, "OK")
        self.assertEqual(self.sent()[0], "")

    def test_no_advanced_shell_in_menu(self) -> None:
        r = self.check("noshell")
        self.assertEqual((r.status, r.ssh), ("WARN", "Login OK"))
        self.assertIn("Advanced Shell not reached", r.reason)
        self.assertNotIn("3", self.sent())  # never guesses a menu number

    def test_denied(self) -> None:
        r = self.check("denied")
        self.assertEqual((r.status, r.ssh), ("FAIL", "Denied"))
        self.assertIn("Public key authentication for admin", r.reason)

    def test_key_changed_and_ha_pair(self) -> None:
        r = self.check("keychanged")
        self.assertEqual((r.status, r.ssh), ("FAIL", "KEY-CHG!"))
        single = Firewall.new("fw", "fw", 22)
        resolve_check_result(r, single)
        self.assertEqual(r.ssh, "KEY-CHG!")
        pair = Firewall.new("fw", "fw", 22)
        pair.ha_role, pair.ha_node = "Primary", "Node1"
        resolve_check_result(r, pair)
        self.assertEqual((r.status, r.ssh), ("WARN", "HA-Key?"))
        self.assertIn("Node1 / Primary", r.reason)

    def test_no_menu(self) -> None:
        r = self.check("silent", timeout=1)
        self.assertEqual((r.status, r.ssh), ("WARN", "Login OK"))
        self.assertIn("main menu did not appear", r.reason)

    def test_flood_is_cut(self) -> None:
        start = time.monotonic()
        r = self.check("flood", timeout=1)
        self.assertEqual(r.status, "FAIL")
        self.assertLess(time.monotonic() - start, 10)

    def test_probe_does_not_log_in(self) -> None:
        r = self.check("ha", mode="probe")
        self.assertEqual(r.status, "UP")
        self.assertEqual(self.sent(), [])

    def test_monitor_only_over_all_scenarios(self) -> None:
        for scenario in ["ha", "standalone", "banner", "noshell"]:
            self.check(scenario)
        self.assertLessEqual(set(self.sent()), MONITOR_ONLY)


class NetworkTests(unittest.TestCase):
    def test_closed_port(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
        r = run_check("127.0.0.1", port, "probe", 2, lambda: self.fail("no session on a closed port"))
        self.assertEqual(r.status, "FAIL")
        self.assertTrue(r.reason.startswith(f"TCP/{port} refused"))

    def test_dns_failure(self) -> None:
        r = run_check("nonexistent.invalid", 22, "probe", 3, lambda: self.fail("no session"))
        self.assertEqual(r.reason, "DNS lookup failed for 'nonexistent.invalid' - check FQDN / DNS server.")
        r = run_check("fw.lab.internal", 22, "probe", 3, lambda: self.fail("no session"))
        self.assertIn("internal name 'fw.lab.internal'", r.reason)

    def test_internal_addresses(self) -> None:
        import ipaddress

        for addr, internal in [("10.1.2.3", True), ("172.16.0.1", True), ("172.32.0.1", False), ("192.168.1.1", True),
                               ("100.64.0.1", True), ("169.254.1.1", True), ("8.8.8.8", False), ("fd00::1", True),
                               ("fe80::1", True), ("2001:db8::1", False), ("::ffff:10.0.0.1", True)]:
            with self.subTest(addr=addr):
                self.assertEqual(is_internal_ip(ipaddress.ip_address(addr)), internal)


class ParsingTests(unittest.TestCase):
    def test_ssh_failure(self) -> None:
        cases = [
            ("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!", "KEY-CHG!"),
            ("No ED25519 host key is known for fw01 and you have requested strict checking.", "Unpinned"),
            ("Host key verification failed.", "KEY-CHG!"),
            ("admin@fw: Permission denied (publickey).", "Denied"),
            ("Received disconnect: Too many authentication failures", "Denied"),
            ('Load key "/x/id_sshmgr": incorrect passphrase supplied to decrypt private key', "LocalKey"),
            ("WARNING: UNPROTECTED PRIVATE KEY FILE!", "LocalKey"),
            ("Unable to negotiate with 1.2.3.4 port 22: no matching cipher found.", "NoCipher"),
            ("kex_exchange_identification: read: Connection reset by peer", "Closed"),
            ("ssh: connect to host fw port 22: Operation timed out", "-"),
            ("ssh: connect to host fw port 22: Connection refused", "-"),
            ("ssh: Could not resolve hostname fw: nodename nor servname provided", "-"),
            ("something else\nlast words", "Error"),
            ("", "Error"),
        ]
        for err, code in cases:
            with self.subTest(err=err):
                self.assertEqual(ssh_failure(err, 2222)[0], code)
        self.assertEqual(ssh_failure("no matching cipher found", 22)[1][:23], "No common SSH cipher - ")
        self.assertIn("TCP/2222", ssh_failure("Connection refused", 2222)[1])
        self.assertEqual(ssh_failure("x\nlast words\n", 22)[1], "last words")

    def test_ha_role(self) -> None:
        cases = [
            ("Current status    : Auxiliary (Standby) from x", None),  # "Current status:" needs the colon right after
            ("Current status: Auxiliary (Standby)", "Auxiliary"),
            ("fw01_SFOS 21.0.0 GA-Build169 HA-Primary# ", "Primary"),
            ("fw01_SFOS 21.0.0 GA-Build169 HA-STANDALONE#", "Standalone"),
            ("HA Mode: Faulty", "Faulty"),
            ("XGS2100_RL01_SFOS 21.0.0 GA-Build169# ", None),
        ]
        for text, role in cases:
            with self.subTest(text=text):
                self.assertEqual(get_ha_role(text), role)

    def test_menu_header(self) -> None:
        h = read_menu_header(
            "Sophos Firmware Version SFOS 21.5.1 MR-1-Build261\nModel : XGS4300\nSerial Number: X4300ABC123\n"
            "Hostname fw-hq\nHA node name: Node2\nCurrent status: Auxiliary (STANDBY) from now\n"
        )
        self.assertEqual(h, {"firmware": "SFOS 21.5.1 MR-1-Build261", "model": "XGS4300", "serial": "X4300ABC123",
                             "hostname": "fw-hq", "ha_node": "Node2", "ha_state": "Standby"})

    def test_terminal_controls_are_stripped(self) -> None:
        raw = "a\x1b[31mred\x1b[0m\x1b]52;c;ZXZpbA==\x07\x1b(B\x9b\x08b\tc\n"
        self.assertEqual(_ANSI_RX.sub("", raw), "ared]52;c;ZXZpbA==b\tc\n")

    def test_update_ha_info(self) -> None:
        fw = Firewall.new("fw01", "fw01", 22)
        self.assertIsNone(update_ha_info(fw, CheckResult()))
        self.assertEqual(update_ha_info(fw, CheckResult(ha_role="Primary", ha_node="Node1")), "")
        self.assertEqual((fw.ha_role, fw.ha_node), ("Primary", "Node1"))
        self.assertIsNotNone(fw.ha_seen)
        self.assertIsNone(update_ha_info(fw, CheckResult(ha_role="Primary", ha_node="Node1")))
        event = update_ha_info(fw, CheckResult(ha_role="Primary", ha_node="Node2"))
        self.assertEqual(event, "fw01: HA failover - now answered by Node2 (was Node1).")


class SessionTests(unittest.TestCase):
    def test_kill_all_sessions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s = SshSession(sys.executable, ["-I", FAKE, "silent", str(Path(tmp) / "log")])
            kill_all_sessions()
            self.assertTrue(s.exited(5))
            s.close()


class CommandOutputTests(unittest.TestCase):
    def test_check_output_cannot_drive_the_terminal(self) -> None:
        # A name from a hand-edited or imported firewalls.json: OSC 52 would write the clipboard, CSI clears.
        fw = Firewall.new("fw\x1b]52;c;cm0gLXJmIH4=\x07\x1b[2J", "192.0.2.1", 22)
        r = CheckResult(status="FAIL", reason="closed\x1b[31m by peer", firmware="SFOS 23\x9b1m", model="XGS\x07")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            commands._print_result(fw, r)
        self.assertNotRegex(out.getvalue(), r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
        self.assertIn("fw]52;c;", out.getvalue())


if __name__ == "__main__":
    unittest.main()
