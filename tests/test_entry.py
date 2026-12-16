"""Entry point: refuses other platforms with a clear message, on any platform, without POSIX-only imports."""

import ast
import contextlib
import io
import unittest
from pathlib import Path

from sophos_ssh_manager import __main__ as entry

ENTRY_FILE = Path(entry.__file__)


class EntryTests(unittest.TestCase):
    def test_other_platform_is_refused(self) -> None:
        for platform in ("win32", "cygwin", "freebsd14"):
            err = io.StringIO()
            with self.subTest(platform=platform), contextlib.redirect_stderr(err):
                self.assertEqual(entry.main([], platform=platform), 2)
                self.assertIn("Linux and macOS only", err.getvalue())

    def test_refusal_comes_before_argument_parsing(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(entry.main(["--version"], platform="win32"), 2)
            self.assertEqual(entry.main(["--no-such-option"], platform="win32"), 2)

    def test_module_level_imports_are_portable(self) -> None:
        # Everything POSIX-only is reached through .cli, imported only after the platform check.
        tree = ast.parse(ENTRY_FILE.read_text(encoding="ascii"))
        top = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                top.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                top.add("." * node.level + (node.module or ""))
        self.assertEqual(top, {"__future__", "sys"})


if __name__ == "__main__":
    unittest.main()
