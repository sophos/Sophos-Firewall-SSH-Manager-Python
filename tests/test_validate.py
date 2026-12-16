"""Same cases as Test-HostInput / Split-HostPort in the Windows repo, so both editions agree."""

import unittest

from sophos_ssh_manager.validate import (
    is_valid_host,
    is_valid_port,
    is_valid_user,
    same_target,
    split_host_port,
    target_host_problem,
)


class HostTests(unittest.TestCase):
    def test_accepts_host(self) -> None:
        for host in ["192.168.1.1", "10.0.0.0", "fw01.example.com", "fw01.example.com.", "localhost",
                     "2001:db8::1", "::1"]:
            with self.subTest(host=host):
                self.assertTrue(is_valid_host(host))

    def test_rejects_host(self) -> None:
        cases = [
            ("", "empty"),
            ("   ", "blank"),
            ("-oProxyCommand=calc", "ssh option injection"),
            ("010.0.0.1", "leading zero (octal)"),
            ("256.1.1.1", "octet out of range"),
            ("10.1", "IPv4 shorthand"),
            ("fw01\n", "trailing newline"),
            ("fw 01", "space"),
            ("fw01;calc", "shell metacharacter"),
            ("user@fw01", "user part"),
            ("fe80::1%12", "IPv6 scope id"),
            ("-fw01", "leading dash"),
            ("fw01-.example.com", "label ending in dash"),
            ("a" * 64 + ".example.com", "label over 63 chars"),
            ("١٠.0.0.1", "non-ASCII digits"),  # noqa: RUF001 - deliberate look-alike digits
            ("für.example.com", "non-ASCII letter"),
        ]
        for host, why in cases:
            with self.subTest(why=why):
                self.assertFalse(is_valid_host(host))


class SplitHostPortTests(unittest.TestCase):
    def test_split(self) -> None:
        cases = [
            ("fw01.example.com", "fw01.example.com", 22),
            (" FW01.Example.COM. ", "fw01.example.com", 22),
            ("10.0.0.1:2222", "10.0.0.1", 2222),
            ("[2001:db8::1]", "2001:db8::1", 22),
            ("[2001:db8::1]:2200", "2001:db8::1", 2200),
            ("2001:db8::1", "2001:db8::1", 22),
            # one spelling per address, so the duplicate check sees the same firewall
            ("2001:0DB8:0::1", "2001:db8::1", 22),
            ("[2001:db8:0:0::1]:2200", "2001:db8::1", 2200),
        ]
        for text, host, port in cases:
            with self.subTest(text=text):
                self.assertEqual(split_host_port(text), (host, port))

    def test_same_target(self) -> None:
        self.assertTrue(same_target("FW01.Example.com.", 22, "fw01.example.com", 22))
        self.assertTrue(same_target("2001:0db8::1", 22, "2001:db8:0::1", 22))
        self.assertFalse(same_target("fw01", 22, "fw01", 2222))
        self.assertFalse(same_target("fw01", 22, "fw02", 22))


class TargetHostTests(unittest.TestCase):
    """Syntactically valid, but not one firewall: refused when adding, still loaded from existing files."""

    def test_refused_targets(self) -> None:
        for host in ["0.0.0.0", "::", "::ffff:0.0.0.0", "255.255.255.255", "224.0.0.1", "ff02::1",  # noqa: S104
                     "0x7f000001", "0x7f.1", "0x7f.0.0.1.", "0xc0.0xa8.0x1.0x1"]:
            with self.subTest(host=host):
                self.assertTrue(is_valid_host(host))
                self.assertIsNotNone(target_host_problem(host))

    def test_allowed_targets(self) -> None:
        for host in ["192.168.1.1", "127.0.0.1", "10.0.0.0", "2001:db8::1", "::1", "fw01.example.com",
                     "0xfw.example.com", "1e100.net", "x0.example.com"]:
            with self.subTest(host=host):
                self.assertIsNone(target_host_problem(host))


class UserAndPortTests(unittest.TestCase):
    def test_accepts_user(self) -> None:
        for user in ["admin", "fw_admin", "a.b-c", "_x"]:
            with self.subTest(user=user):
                self.assertTrue(is_valid_user(user))

    def test_rejects_user(self) -> None:
        for user in ["", "-admin", "ad min", "admin\n", "a" * 33, "ädmin"]:
            with self.subTest(user=user):
                self.assertFalse(is_valid_user(user))

    def test_port_range(self) -> None:
        for port, ok in [(0, False), (1, True), (22, True), (65535, True), (65536, False)]:
            with self.subTest(port=port):
                self.assertIs(is_valid_port(port), ok)


if __name__ == "__main__":
    unittest.main()
