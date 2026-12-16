"""Data and log folders per platform, and the ssh-safe path check."""

import unittest
from pathlib import Path

from sophos_ssh_manager.errors import ToolError
from sophos_ssh_manager.paths import Paths, default_data_dir, default_log_dir, default_transfer_dir, is_ssh_safe_path

HOME = Path("/home/u")


class DefaultDirTests(unittest.TestCase):
    def test_linux_defaults(self) -> None:
        self.assertEqual(default_data_dir("linux", {}, HOME), HOME / ".local/share/sophos-ssh-manager")
        self.assertEqual(default_log_dir("linux", {}, HOME), HOME / ".local/state/sophos-ssh-manager/logs")

    def test_linux_xdg(self) -> None:
        env = {"XDG_DATA_HOME": "/data", "XDG_STATE_HOME": "/state"}
        self.assertEqual(default_data_dir("linux", env, HOME), Path("/data/sophos-ssh-manager"))
        self.assertEqual(default_log_dir("linux", env, HOME), Path("/state/sophos-ssh-manager/logs"))

    def test_linux_relative_xdg_is_ignored(self) -> None:
        env = {"XDG_DATA_HOME": "data", "XDG_STATE_HOME": ""}
        self.assertEqual(default_data_dir("linux", env, HOME), HOME / ".local/share/sophos-ssh-manager")
        self.assertEqual(default_log_dir("linux", env, HOME), HOME / ".local/state/sophos-ssh-manager/logs")

    def test_macos(self) -> None:
        env = {"XDG_DATA_HOME": "/data"}  # not used on macOS
        self.assertEqual(default_data_dir("darwin", env, HOME), HOME / "Library/Application Support/sophos-ssh-manager")
        self.assertEqual(default_log_dir("darwin", env, HOME), HOME / "Library/Logs/sophos-ssh-manager")

    def test_transfer_next_to_the_logs(self) -> None:
        self.assertEqual(default_transfer_dir("linux", {}, HOME), HOME / ".local/state/sophos-ssh-manager/transfer")
        self.assertEqual(default_transfer_dir("linux", {"XDG_STATE_HOME": "/state"}, HOME),
                         Path("/state/sophos-ssh-manager/transfer"))
        self.assertEqual(default_transfer_dir("darwin", {}, HOME), HOME / "Library/Logs/sophos-ssh-manager/transfer")


class PathsTests(unittest.TestCase):
    def test_same_file_names_as_windows(self) -> None:
        p = Paths.under("/data/ssm")
        self.assertEqual(p.key, Path("/data/ssm/key/id_sshmgr"))
        self.assertEqual(p.pub, Path("/data/ssm/key/id_sshmgr.pub"))
        self.assertEqual(p.known_hosts, Path("/data/ssm/known_hosts"))
        self.assertEqual(p.firewalls, Path("/data/ssm/firewalls.json"))

    def test_relative_path_is_made_absolute(self) -> None:
        self.assertTrue(Paths.under("rel").root.is_absolute())

    def test_space_is_fine(self) -> None:
        self.assertTrue(is_ssh_safe_path(Path("/Users/u/Library/Application Support/x")))

    def test_refuses_characters_ssh_expands(self) -> None:
        for bad in ['/a"b', "/a\\b", "/a%d", "/a${HOME}", "/a\nb", "/a\tb"]:
            with self.subTest(path=bad):
                self.assertFalse(is_ssh_safe_path(Path(bad)))
                with self.assertRaises(ToolError):
                    Paths.under(bad)


if __name__ == "__main__":
    unittest.main()
