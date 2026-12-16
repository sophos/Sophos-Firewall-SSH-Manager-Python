"""Repository rules: version in sync with CHANGELOG, source ASCII, standard library only."""

import ast
import re
import sys
import unittest
from pathlib import Path

from sophos_ssh_manager import __version__

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "sophos_ssh_manager"
LAUNCHER = ROOT / "sophos-ssh-manager"
SOURCES = sorted((ROOT / "src").rglob("*.py"))


class RepoTests(unittest.TestCase):
    def test_version_matches_newest_changelog_release(self) -> None:
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        releases = re.findall(r"^## \[(\d+\.\d+\.\d+)\]", text, re.MULTILINE)
        self.assertTrue(releases, "CHANGELOG.md has no release section")
        self.assertEqual(releases[0], __version__)

    def test_source_files_are_ascii(self) -> None:
        for path in [*SOURCES, LAUNCHER]:
            with self.subTest(path=path.name):
                self.assertTrue(path.read_bytes().isascii())

    def test_mac_wording_only_in_darwin_modules(self) -> None:
        # Shared texts reach Linux users too: "Mac" belongs only in the macOS platform modules.
        for path in SOURCES:
            if not path.stem.endswith("_darwin"):
                with self.subTest(path=path.name):
                    self.assertNotRegex(path.read_text(encoding="ascii"), r"\bMac\b")

    def test_standard_library_only(self) -> None:
        # The tool must run on a plain Linux server: python3 + openssh-client, no pip.
        for path in SOURCES:
            for node in ast.walk(ast.parse(path.read_text(encoding="ascii"))):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names = [node.module]
                else:
                    continue
                for name in names:
                    top = name.split(".")[0]
                    with self.subTest(path=path.name, module=name):
                        self.assertTrue(top == PACKAGE or top in sys.stdlib_module_names)

    def test_launcher_uses_absolute_interpreter_paths(self) -> None:
        text = LAUNCHER.read_text(encoding="ascii")
        self.assertIn("PATH=/usr/bin:/bin", text)
        branches = dict(re.findall(r"(?m)^\s*(Linux|Darwin)\)\s+candidates=\"([^\"]+)\"", text))
        self.assertEqual(set(branches), {"Linux", "Darwin"})
        for os_name, paths in branches.items():
            for path in paths.split():
                with self.subTest(os=os_name, path=path):
                    self.assertTrue(path.startswith("/"))
        # Stock macOS python3 is 3.9 and may open an install dialog.
        self.assertNotIn("/usr/bin/python3", branches["Darwin"].split())

    def test_no_runtime_dependencies_declared(self) -> None:
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^dependencies = \[\]$")


if __name__ == "__main__":
    unittest.main()
