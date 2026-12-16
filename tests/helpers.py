"""Shared test fixtures: a data folder and a passphrase store that never touches the user's login keychain."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sophos_ssh_manager import passstore
from sophos_ssh_manager.fsguard import initialize_owner_only_dir
from sophos_ssh_manager.paths import Paths

SECURITY = "/usr/bin/security"


class DataDirTestCase(unittest.TestCase):
    """self.paths: fresh owner-only data folder (with a space, like the macOS default).
    self.store: on macOS backed by a throwaway keychain file, removed again afterwards."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.paths = Paths.under(self.tmp / "data dir")
        initialize_owner_only_dir(self.paths.root)
        initialize_owner_only_dir(self.paths.key_dir)
        self.keychain: Path | None = None
        if sys.platform == "darwin":
            self.keychain = self.tmp / "test.keychain-db"
            subprocess.run([SECURITY, "create-keychain", "-p", "throwaway", str(self.keychain)], check=True)
            self.addCleanup(subprocess.run, [SECURITY, "delete-keychain", str(self.keychain)], check=False)
        self.store = passstore.for_paths(self.paths, keychain=self.keychain)
