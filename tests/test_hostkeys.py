"""Host key scan, fingerprint check and pinning steps."""

import json
import os
import unittest

from sophos_ssh_manager.hostkeys import (
    add_firewall_pinned,
    fingerprint_matches,
    firewalls_sharing_keys,
    get_host_keys,
    normalize_fingerprint,
    pin_additional,
    pin_replace,
    remove_firewall,
    unpinned_keys,
)
from sophos_ssh_manager.keys import HostKey
from sophos_ssh_manager.sshargs import SSH, query_algorithms
from sophos_ssh_manager.store import Firewall, is_ha_pair, load_firewalls

from .helpers import DataDirTestCase
from .test_keys import ECDSA, ECDSA_FP, ED25519, ED25519_FP

K1 = HostKey("ssh-ed25519", ED25519, ED25519_FP)
K2 = HostKey("ecdsa-sha2-nistp256", ECDSA, ECDSA_FP)


class FingerprintInputTests(unittest.TestCase):
    def test_normalize(self) -> None:
        body = ED25519_FP.removeprefix("SHA256:")
        for text in [ED25519_FP, body, f"  {ED25519_FP}  ", f"sha256:{body}", f"{ED25519_FP}="]:
            with self.subTest(text=text):
                self.assertEqual(normalize_fingerprint(text), ED25519_FP)

    def test_not_a_fingerprint(self) -> None:
        for text in ["", "SHA256:", ED25519_FP[:-1], ED25519_FP + "A", "MD5:aa:bb", ED25519_FP.replace("+", "-")]:
            with self.subTest(text=text):
                self.assertIsNone(normalize_fingerprint(text))

    def test_match_is_case_sensitive(self) -> None:
        self.assertTrue(fingerprint_matches([K1, K2], ECDSA_FP))
        self.assertFalse(fingerprint_matches([K1, K2], ECDSA_FP.lower()))


class HaPairTests(unittest.TestCase):
    def test_is_ha_pair(self) -> None:
        fw = Firewall("3f2504e0-4f89-41d3-9a0c-0305e82c3301", "a", "fw", 22)
        cases = [((None, None), False), (("Standalone", None), False), (("Primary", None), True),
                 (("Standalone", "Node1"), True)]
        for (role, node), expected in cases:
            with self.subTest(role=role, node=node):
                fw.ha_role, fw.ha_node = role, node
                self.assertEqual(is_ha_pair(fw), expected)


class PinningTests(DataDirTestCase):
    def known_hosts(self) -> list[str]:
        return self.paths.known_hosts.read_text().splitlines()

    def test_add_review_replace_remove(self) -> None:
        self.paths.known_hosts.write_text("")
        fw = Firewall.new("fw01", "fw01.example.com", 22)
        add_firewall_pinned(self.paths, fw, [K1])
        self.assertEqual(self.known_hosts(), [f"fw01.example.com ssh-ed25519 {ED25519}"])
        self.assertEqual([k["Note"] for k in load_firewalls(self.paths)[0].host_keys], ["initial"])

        self.assertEqual(unpinned_keys(fw, [K1, K2]), [K2])
        self.assertEqual(firewalls_sharing_keys(load_firewalls(self.paths), [K2, K1]), [fw])

        pin_additional(self.paths, fw, [K2])
        self.assertEqual(len(self.known_hosts()), 2)
        self.assertEqual([k["Note"] for k in load_firewalls(self.paths)[0].host_keys], ["initial", "admin approved"])

        fw.ha_node = "Node1"
        pin_additional(self.paths, fw, [K1])
        self.assertEqual(load_firewalls(self.paths)[0].host_keys[-1]["Note"], "HA node")

        pin_replace(self.paths, fw, [K2])
        self.assertEqual(self.known_hosts(), [f"fw01.example.com ecdsa-sha2-nistp256 {ECDSA}"])
        self.assertEqual([k["Note"] for k in load_firewalls(self.paths)[0].host_keys], ["replaced"])

        other = Firewall.new("fw02", "fw02.example.com", 2222)
        add_firewall_pinned(self.paths, other, [K1])
        remove_firewall(self.paths, fw)
        self.assertEqual([f.name for f in load_firewalls(self.paths)], ["fw02"])
        self.assertEqual(self.known_hosts(), [f"[fw02.example.com]:2222 ssh-ed25519 {ED25519}"])
        self.assertIsInstance(json.loads(self.paths.firewalls.read_text())[0]["HostKeys"], list)


@unittest.skipUnless(os.path.isfile(SSH), "no system ssh client")
class ScanTests(DataDirTestCase):
    def test_closed_port_gives_no_key_and_leaves_no_scratch_file(self) -> None:
        fw = Firewall.new("closed", "127.0.0.1", 1)
        result = get_host_keys(fw, self.paths, 5, query_algorithms())
        self.assertEqual(result.keys, [])
        self.assertIn("refused", result.error.lower())
        self.assertFalse(self.paths.known_hosts_scan.exists())


if __name__ == "__main__":
    unittest.main()
