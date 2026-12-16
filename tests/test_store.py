"""firewalls.json (incl. files written by the Windows edition) and the pinned known_hosts file."""

import json
import tempfile
import unittest
from pathlib import Path

from sophos_ssh_manager.errors import ToolError
from sophos_ssh_manager.fsguard import initialize_owner_only_dir
from sophos_ssh_manager.keys import HostKey
from sophos_ssh_manager.paths import Paths
from sophos_ssh_manager.store import (
    Firewall,
    add_known_hosts,
    format_host_port,
    known_hosts_pattern,
    load_firewalls,
    new_pinned_key_records,
    remove_known_hosts,
    save_firewall,
    save_firewalls,
)

ID1 = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
ID2 = "9b2c7f10-1a2b-4c3d-8e9f-0a1b2c3d4e5f"

# Layout and spacing as Windows PowerShell 5.1 ConvertTo-Json writes it, saved with a BOM by a text editor.
WINDOWS_FILE = """\ufeff[
    {
        "Id":  "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
        "Name":  "Branch (Berlin)",
        "Host":  "fw01.example.com",
        "Port":  22,
        "User":  "admin",
        "Added":  "2026-01-10T09:00:00",
        "HaRole":  "Primary",
        "HaNode":  "Node1",
        "HaSeen":  "2026-01-10T09:01:00",
        "HostKeys":  [
                         {
                             "Type":  "ssh-ed25519",
                             "Fingerprint":  "SHA256:+Bm4dq/9PYLiYprAH0y4qvcEoMc20+a1OZADuQ3Jl0E",
                             "Added":  "2026-01-10T09:00:00",
                             "Note":  "initial"
                         }
                     ]
    },
    {
        "Id":  "9b2c7f10-1a2b-4c3d-8e9f-0a1b2c3d4e5f",
        "Name":  "lab",
        "Host":  "2001:db8::1",
        "Port":  "2222",
        "User":  "admin",
        "HostKeys":  null
    }
]"""


class StoreTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.paths = Paths.under(Path(self._tmp.name) / "data")
        initialize_owner_only_dir(self.paths.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, text: str) -> None:
        self.paths.firewalls.write_text(text, encoding="utf-8")


class LoadTests(StoreTestCase):
    def test_missing_or_empty_file_is_an_empty_list(self) -> None:
        self.assertEqual(load_firewalls(self.paths), [])
        self.write("  \n")
        self.assertEqual(load_firewalls(self.paths), [])

    def test_imports_windows_file(self) -> None:
        self.write(WINDOWS_FILE)
        fw1, fw2 = load_firewalls(self.paths)
        self.assertEqual((fw1.id, fw1.name, fw1.host, fw1.port), (ID1, "Branch (Berlin)", "fw01.example.com", 22))
        self.assertEqual((fw1.ha_role, fw1.ha_node), ("Primary", "Node1"))
        self.assertEqual(fw1.host_keys[0]["Fingerprint"], "SHA256:+Bm4dq/9PYLiYprAH0y4qvcEoMc20+a1OZADuQ3Jl0E")
        # Missing optional fields and a null HostKeys load as empty, a string port as a number.
        self.assertEqual((fw2.port, fw2.ha_role, fw2.ha_node, fw2.host_keys), (2222, None, None, []))

    def test_single_object_without_array(self) -> None:
        self.write(json.dumps({"Id": ID1, "Name": "a", "Host": "10.0.0.1", "Port": 22, "User": "admin"}))
        self.assertEqual([f.host for f in load_firewalls(self.paths)], ["10.0.0.1"])

    def test_invalid_ha_node_is_dropped(self) -> None:
        self.write(json.dumps([{"Id": ID1, "Name": "a", "Host": "fw", "Port": 22, "User": "admin", "HaNode": "x\ny"}]))
        self.assertIsNone(load_firewalls(self.paths)[0].ha_node)

    def test_refuses_invalid_entries_instead_of_skipping(self) -> None:
        good = {"Id": ID1, "Name": "a", "Host": "fw01", "Port": 22, "User": "admin"}
        cases = [
            ({"Host": "fw01\nevil ssh-rsa AAAA"}, "newline in host"),
            ({"Host": "-oProxyCommand=x"}, "option injection"),
            ({"User": "root;x"}, "bad user"),
            ({"Port": 0}, "port 0"),
            ({"Port": 70000}, "port too high"),
            ({"Port": True}, "boolean port"),
            ({"Port": "abc"}, "port not a number"),
            ({"Id": "1"}, "bad id"),
        ]
        for change, why in cases:
            with self.subTest(why=why):
                self.write(json.dumps([{**good, **change}]))
                with self.assertRaisesRegex(ToolError, "invalid Host, User, Port or Id"):
                    load_firewalls(self.paths)

    def test_error_names_entry_without_control_characters(self) -> None:
        self.write(json.dumps([{"Id": "x", "Name": "fw\x1b[31m01", "Host": "fw", "Port": 22, "User": "admin"}]))
        with self.assertRaisesRegex(ToolError, "entry 'fw31m01'"):
            load_firewalls(self.paths)

    def test_broken_json(self) -> None:
        self.write("[{")
        with self.assertRaisesRegex(ToolError, "not valid JSON"):
            load_firewalls(self.paths)


class SaveTests(StoreTestCase):
    def test_round_trip_keeps_unknown_fields(self) -> None:
        self.write(json.dumps([{"Id": ID1, "Name": "a", "Host": "fw", "Port": 22, "User": "admin", "Future": [1]}]))
        save_firewalls(self.paths, load_firewalls(self.paths))
        saved = json.loads(self.paths.firewalls.read_text())
        self.assertEqual(saved[0]["Future"], [1])
        self.assertEqual(list(saved[0])[:5], ["Id", "Name", "Host", "Port", "User"])

    def test_empty_list_is_written_as_array(self) -> None:
        save_firewalls(self.paths, [])
        self.assertEqual(json.loads(self.paths.firewalls.read_text()), [])

    def test_save_one_replaces_by_id(self) -> None:
        a, b = Firewall(ID1, "a", "fw-a", 22), Firewall(ID2, "b", "fw-b", 22)
        save_firewalls(self.paths, [a, b])
        b.ha_role = "Auxiliary"
        save_firewall(self.paths, b)
        loaded = load_firewalls(self.paths)
        self.assertEqual([(f.name, f.ha_role) for f in loaded], [("a", None), ("b", "Auxiliary")])

    def test_new_firewall(self) -> None:
        fw = Firewall.new("lab", "10.0.0.1", 22)
        save_firewalls(self.paths, [fw])
        self.assertEqual(load_firewalls(self.paths)[0].id, fw.id)
        self.assertEqual(fw.user, "admin")


KEY1 = HostKey("ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAAIOgFd+rVoIMEEJFPIu/saWJ3TrbDSETXYXasPAoNhLbx", "SHA256:x")
KEY2 = HostKey("ssh-rsa", "AAAAB3NzaC1yc2EAAAADAQABAAABAQ==", "SHA256:y")


class KnownHostsTests(StoreTestCase):
    def test_pattern_and_display(self) -> None:
        cases = [
            (Firewall(ID1, "a", "fw01", 22), "fw01", "fw01"),
            (Firewall(ID1, "a", "fw01", 2222), "[fw01]:2222", "fw01:2222"),
            (Firewall(ID1, "a", "2001:db8::1", 22), "2001:db8::1", "2001:db8::1"),
            (Firewall(ID1, "a", "2001:db8::1", 2222), "[2001:db8::1]:2222", "[2001:db8::1]:2222"),
        ]
        for fw, pattern, shown in cases:
            with self.subTest(host=fw.host, port=fw.port):
                self.assertEqual(known_hosts_pattern(fw), pattern)
                self.assertEqual(format_host_port(fw), shown)

    def test_add_and_remove_only_touch_that_firewall(self) -> None:
        a, b = Firewall(ID1, "a", "fw01", 22), Firewall(ID2, "b", "fw01", 2222)
        self.paths.known_hosts.write_text("other ssh-ed25519 AAAA")  # no trailing newline
        add_known_hosts(self.paths, a, [KEY1, KEY2])
        add_known_hosts(self.paths, b, [KEY1])
        self.assertEqual(self.paths.known_hosts.read_text().splitlines(), [
            "other ssh-ed25519 AAAA",
            f"fw01 ssh-ed25519 {KEY1.blob}",
            f"fw01 ssh-rsa {KEY2.blob}",
            f"[fw01]:2222 ssh-ed25519 {KEY1.blob}",
        ])
        remove_known_hosts(self.paths, a)
        self.assertEqual(self.paths.known_hosts.read_text(),
                         f"other ssh-ed25519 AAAA\n[fw01]:2222 ssh-ed25519 {KEY1.blob}\n")

    def test_pinned_key_records(self) -> None:
        (rec,) = new_pinned_key_records([KEY1], "initial")
        self.assertEqual(list(rec), ["Type", "Fingerprint", "Added", "Note"])
        self.assertEqual((rec["Type"], rec["Fingerprint"], rec["Note"]), ("ssh-ed25519", "SHA256:x", "initial"))
        self.assertRegex(rec["Added"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$")


if __name__ == "__main__":
    unittest.main()
