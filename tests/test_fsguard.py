"""Owner-only data folder, private writes and script write risk, on the real file system."""

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sophos_ssh_manager import acl, fsguard
from sophos_ssh_manager.errors import ToolError, UnsafePathError


def mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


class OwnerOnlyDirTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.data = self.base / "data dir"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_creates_folder_0700_without_repair(self) -> None:
        self.assertEqual(fsguard.initialize_owner_only_dir(self.data), 0)
        self.assertEqual(mode(self.data), 0o700)

    def test_creates_missing_parents(self) -> None:
        deep = self.base / "a" / "b" / "data"
        fsguard.initialize_owner_only_dir(deep)
        self.assertEqual(mode(deep), 0o700)

    def test_repairs_too_open_modes(self) -> None:
        fsguard.initialize_owner_only_dir(self.data)
        (self.data / "key").mkdir(mode=0o755)
        (self.data / "key" / "id").write_text("x")
        os.chmod(self.data / "key" / "id", 0o644)
        os.chmod(self.data, 0o750)
        (self.data / "ok").write_text("x")
        os.chmod(self.data / "ok", 0o600)
        self.assertEqual(fsguard.initialize_owner_only_dir(self.data), 3)
        self.assertEqual(mode(self.data), 0o700)
        self.assertEqual(mode(self.data / "key"), 0o700)
        self.assertEqual(mode(self.data / "key" / "id"), 0o600)
        self.assertEqual(fsguard.initialize_owner_only_dir(self.data), 0)

    def test_refuses_link_inside(self) -> None:
        fsguard.initialize_owner_only_dir(self.data)
        (self.data / "firewalls.json").symlink_to(self.base)
        with self.assertRaisesRegex(UnsafePathError, "is a link"):
            fsguard.initialize_owner_only_dir(self.data)

    def test_refuses_link_as_data_folder(self) -> None:
        real = self.base / "real"
        real.mkdir(mode=0o700)
        self.data.symlink_to(real)
        with self.assertRaisesRegex(UnsafePathError, "is a link"):
            fsguard.initialize_owner_only_dir(self.data)

    def test_refuses_fifo(self) -> None:
        fsguard.initialize_owner_only_dir(self.data)
        os.mkfifo(self.data / "pipe")
        with self.assertRaises(UnsafePathError):
            fsguard.initialize_owner_only_dir(self.data)

    @unittest.skipUnless(sys.platform == "darwin", "extended ACLs are a macOS feature")
    def test_removes_macos_acl_entries(self) -> None:
        fsguard.initialize_owner_only_dir(self.data)
        f = self.data / "known_hosts"
        fsguard.write_private_file(f, "")
        subprocess.run(["/bin/chmod", "+a", "everyone allow read", str(f)], check=True)
        self.assertTrue(acl.has_extended_acl(f))
        self.assertEqual(mode(f), 0o600)  # the mode alone does not show it
        self.assertEqual(fsguard.initialize_owner_only_dir(self.data), 1)
        self.assertFalse(acl.has_extended_acl(f))


class PrivateFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_writes_0600_utf8_and_replaces(self) -> None:
        f = self.dir / "firewalls.json"
        fsguard.write_private_file(f, "eins")
        fsguard.write_private_file(f, "zwei ä")
        self.assertEqual(f.read_bytes(), "zwei ä".encode())
        self.assertEqual(mode(f), 0o600)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["firewalls.json"])

    def test_replaces_a_planted_link_instead_of_writing_through_it(self) -> None:
        target = self.dir / "target"
        target.write_text("keep")
        f = self.dir / "known_hosts"
        f.symlink_to(target)
        fsguard.write_private_file(f, "new")
        self.assertEqual(target.read_text(), "keep")
        self.assertFalse(f.is_symlink())

    def test_survives_a_stale_temp_file(self) -> None:
        f = self.dir / "x"
        (self.dir / f"x.{os.getpid()}.tmp").write_text("stale")
        fsguard.write_private_file(f, "ok")
        self.assertEqual(f.read_text(), "ok")

    def test_read_strips_bom_and_refuses_links(self) -> None:
        f = self.dir / "fw.json"
        f.write_bytes(b"\xef\xbb\xbf[]")
        self.assertEqual(fsguard.read_private_text(f), "[]")
        self.assertIsNone(fsguard.read_private_text(self.dir / "missing"))
        link = self.dir / "link"
        link.symlink_to(f)
        with self.assertRaises(UnsafePathError):
            fsguard.read_private_text(link)

    def test_read_refuses_oversized_files(self) -> None:
        f = self.dir / "big.json"
        f.write_bytes(b"[]")
        with mock.patch.object(fsguard, "MAX_PRIVATE_FILE", 2):
            self.assertEqual(fsguard.read_private_text(f), "[]")
            f.write_bytes(b"[ ]")
            with self.assertRaises(ToolError):
                fsguard.read_private_text(f)


class ScriptWriteRiskTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tool = Path(self._tmp.name)
        os.chmod(self.tool, 0o755)
        self.script = self.tool / "tool.py"
        self.script.write_text("")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_owner_only_is_fine(self) -> None:
        os.chmod(self.script, 0o644)
        self.assertIsNone(fsguard.script_write_risk([self.tool, self.script], self.tool))

    def test_world_writable_is_flagged(self) -> None:
        os.chmod(self.script, 0o666)
        risk = fsguard.script_write_risk([self.tool, self.script], self.tool)
        self.assertIsNotNone(risk)
        self.assertIn("everyone", risk or "")
        self.assertIn(str(self.tool), risk or "")

    def test_group_writable_depends_on_the_group(self) -> None:
        os.chmod(self.script, 0o664)
        gid = os.stat(self.script).st_gid
        user = fsguard._user_name(os.getuid())
        trusted = gid in acl.trusted_gids() or fsguard._is_user_private_group(gid, user)
        risk = fsguard.script_write_risk([self.script], self.tool)
        self.assertEqual(risk is None, trusted)

    def test_real_tool_files_exist(self) -> None:
        package = Path(fsguard.__file__).resolve().parent
        files = fsguard.tool_files(package)
        self.assertIn(Path(os.path.realpath(sys.executable)), files)
        self.assertIn(package / "fsguard.py", files)


if __name__ == "__main__":
    unittest.main()
