"""Hardened ssh arguments and algorithm selection, plus a check against the local ssh client."""

import os
import unittest
from pathlib import Path

from sophos_ssh_manager.errors import ToolError
from sophos_ssh_manager.paths import Paths
from sophos_ssh_manager.sshargs import (
    PREF_ALGOS,
    SSH,
    base_ssh_args,
    login_ssh_args,
    parse_ssh_version,
    query_algorithms,
    scan_ssh_args,
    scp_download_args,
    select_algorithms,
)
from sophos_ssh_manager.store import Firewall

ALGOS = {"KexAlgorithms": "curve25519-sha256", "Ciphers": "aes256-gcm@openssh.com",
         "MACs": "hmac-sha2-256-etm@openssh.com", "HostKeyAlgorithms": "ssh-ed25519"}
PATHS = Paths.under("/Users/u/Library/Application Support/sophos-ssh-manager")
FW = Firewall("3f2504e0-4f89-41d3-9a0c-0305e82c3301", "a", "fw01.example.com", 2222)


def options(args: list[str]) -> dict[str, str]:
    return dict(args[i + 1].split("=", 1) for i, a in enumerate(args) if a == "-o")


class VersionTests(unittest.TestCase):
    def test_parse(self) -> None:
        cases = [
            ("OpenSSH_10.5p1, LibreSSL 3.3.6", (10, 5)),
            ("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024", (9, 6)),
            ("OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2", (9, 5)),
            ("Dropbear v2022.83", None),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(parse_ssh_version(text), expected)


class AlgorithmTests(unittest.TestCase):
    def test_keeps_preference_order_and_drops_unsupported(self) -> None:
        offered = {
            "kex": "diffie-hellman-group1-sha1 curve25519-sha256 mlkem768x25519-sha256",
            "cipher": "3des-cbc aes128-ctr aes256-gcm@openssh.com",
            "mac": "hmac-sha1 hmac-sha2-256 umac-64@openssh.com",
            "key-sig": "ssh-rsa rsa-sha2-256 ssh-ed25519",
        }
        algos = select_algorithms(lambda q: offered[q])
        self.assertEqual(algos, {
            "KexAlgorithms": "mlkem768x25519-sha256,curve25519-sha256",
            "Ciphers": "aes256-gcm@openssh.com,aes128-ctr",
            "MACs": "hmac-sha2-256",
            "HostKeyAlgorithms": "ssh-ed25519,rsa-sha2-256",
        })

    def test_refuses_when_nothing_modern_is_left(self) -> None:
        everything = " ".join(a for _, preferred in PREF_ALGOS.values() for a in preferred)
        with self.assertRaisesRegex(ToolError, "MACs"):
            select_algorithms(lambda q: "hmac-sha1" if q == "mac" else everything)

    @unittest.skipUnless(os.path.isfile(SSH), "no system ssh client")
    def test_local_client_supports_modern_algorithms(self) -> None:
        algos = query_algorithms()
        self.assertEqual(set(algos), set(PREF_ALGOS))


class BaseArgsTests(unittest.TestCase):
    def test_hardened_options(self) -> None:
        args = base_ssh_args("admin", 22, PATHS.known_hosts, "yes", 10, ALGOS)
        self.assertEqual(args[:2], ["-F", "none"])
        o = options(args)
        for key, value in {
            "StrictHostKeyChecking": "yes", "IdentitiesOnly": "yes", "IdentityAgent": "none",
            "PasswordAuthentication": "no", "KbdInteractiveAuthentication": "no", "ForwardAgent": "no",
            "ProxyCommand": "none", "ProxyJump": "none", "PermitLocalCommand": "no", "ControlPath": "none",
            "GlobalKnownHostsFile": "none", "UpdateHostKeys": "no", "ConnectTimeout": "10", **ALGOS,
        }.items():
            with self.subTest(option=key):
                self.assertEqual(o[key], value)
        # Quoted: the macOS data folder contains a space.
        self.assertEqual(o["UserKnownHostsFile"], f'"{PATHS.known_hosts}"')

    def test_refuses_unsafe_input(self) -> None:
        cases = [
            (("root;x", 22, PATHS.known_hosts, "yes"), "bad user"),
            (("admin", 0, PATHS.known_hosts, "yes"), "bad port"),
            (("admin", 22, PATHS.known_hosts, "no"), "StrictHostKeyChecking=no"),
            (("admin", 22, Path("/tmp/%h"), "yes"), "token in path"),
            (("admin", 22, Path("known_hosts"), "yes"), "relative path"),
        ]
        for (user, port, kh, strict), why in cases:
            with self.subTest(why=why), self.assertRaises(ValueError):
                base_ssh_args(user, port, kh, strict, 10, ALGOS)
        with self.assertRaises(ValueError):
            base_ssh_args("admin", 22, PATHS.known_hosts, "yes", 10, {**ALGOS, "MACs": ""})

    def test_login_args(self) -> None:
        args = login_ssh_args(FW, PATHS, 10, ALGOS)
        self.assertEqual(args[-2:], ["--", "fw01.example.com"])
        self.assertEqual(args[args.index("-i") + 1], str(PATHS.key))
        o = options(args)
        self.assertEqual(o["PreferredAuthentications"], "publickey")
        self.assertEqual(o["PubkeyAcceptedAlgorithms"], "rsa-sha2-512,rsa-sha2-256")
        self.assertEqual(o["BatchMode"], "no")
        self.assertEqual((o["User"], o["Port"]), ("admin", "2222"))
        self.assertEqual(o["RequestTTY"], "force")
        # scp reads -l as a bandwidth limit and -p as "preserve times": user and port go as -o options.
        self.assertFalse({"-l", "-p", "-P"} & set(args))

    def test_scp_download_args(self) -> None:
        local = Path("/tmp/x y/a.bin")
        args = scp_download_args(FW, PATHS, 10, ALGOS, "/tmp/ssm-xfer-0123456789ab", local)
        self.assertEqual(args[-3:], ["--", "fw01.example.com:/tmp/ssm-xfer-0123456789ab", str(local)])
        self.assertEqual(args[args.index("-S") + 1], "/usr/bin/ssh")
        self.assertEqual(args[args.index("-i") + 1], str(PATHS.key))
        self.assertEqual(args[args.index("-F") + 1], "none")
        o = options(args)
        self.assertEqual((o["StrictHostKeyChecking"], o["IdentitiesOnly"], o["User"], o["Port"]),
                         ("yes", "yes", "admin", "2222"))
        self.assertNotIn("RequestTTY", o)
        for bad in ("-l", "-p", "-P", "-O", "-q", "-r", "-3"):
            with self.subTest(flag=bad):
                self.assertNotIn(bad, args)

    def test_scp_download_args_ipv6_and_refusals(self) -> None:
        v6 = Firewall(FW.id, "v6", "2001:db8::1", 22)
        args = scp_download_args(v6, PATHS, 10, ALGOS, "/tmp/a.bin", Path("/tmp/a.bin"))
        self.assertEqual(args[-2], "[2001:db8::1]:/tmp/a.bin")
        for remote in ["tmp/a", "/tmp/a b", "/tmp/*", "/tmp/$(id)", "/tmp/a\n"]:
            with self.subTest(remote=remote), self.assertRaises(ValueError):
                scp_download_args(FW, PATHS, 10, ALGOS, remote, Path("/tmp/a"))
        with self.assertRaises(ValueError):
            scp_download_args(FW, PATHS, 10, ALGOS, "/tmp/a", Path("host:a"))

    def test_scan_args_offer_no_credential(self) -> None:
        args = scan_ssh_args(FW, PATHS.known_hosts_scan, 10, ALGOS)
        self.assertEqual(args[-3:], ["--", "fw01.example.com", "exit"])
        self.assertNotIn("-i", args)
        o = options(args)
        self.assertEqual((o["StrictHostKeyChecking"], o["PubkeyAuthentication"], o["BatchMode"]),
                         ("accept-new", "no", "yes"))

    def test_refuses_invalid_host(self) -> None:
        bad = Firewall(FW.id, "a", "-oProxyCommand=x", 22)
        with self.assertRaises(ValueError):
            login_ssh_args(bad, PATHS, 10, ALGOS)


if __name__ == "__main__":
    unittest.main()
