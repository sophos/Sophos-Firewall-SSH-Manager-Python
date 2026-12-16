"""Manager key with the real ssh-keygen and the askpass helper: creation, health check, tampering."""

import os
import shutil
import stat
import subprocess
import unittest

from sophos_ssh_manager import passstore
from sophos_ssh_manager.errors import ToolError
from sophos_ssh_manager.keymgr import check_key_health, is_key_file_protected, key_present, new_manager_key
from sophos_ssh_manager.sshargs import SSH_KEYGEN

from .helpers import DataDirTestCase


@unittest.skipUnless(os.path.isfile(SSH_KEYGEN), "no system ssh-keygen")
class ManagerKeyTests(DataDirTestCase):
    def test_create_check_and_refuse_tampering(self) -> None:
        self.assertFalse(key_present(self.paths, self.store))
        info = new_manager_key(self.paths, self.store)
        self.assertTrue(key_present(self.paths, self.store))
        self.assertEqual((info.type, info.label), ("ssh-rsa", "RSA-4096"))
        self.assertTrue(info.comment.startswith("sophos-ssh-manager@"))
        self.assertTrue(is_key_file_protected(self.paths))
        for f in (self.paths.key, self.paths.pub):
            self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o600)
        self.assertEqual(check_key_health(self.paths, self.store).fingerprint, info.fingerprint)

        backup = self.tmp / "backup"
        backup.mkdir()
        for f in (self.paths.key, self.paths.pub):
            shutil.copy2(f, backup / f.name)

        def restore() -> None:
            for f in (self.paths.key, self.paths.pub):
                shutil.copy2(backup / f.name, f)

        with self.subTest("other public key"):
            other = self.tmp / "other"
            subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
            shutil.copy2(other.with_suffix(".pub"), self.paths.pub)
            with self.assertRaisesRegex(ToolError, "does not match"):
                check_key_health(self.paths, self.store)
            restore()

        with self.subTest("unencrypted private key"):
            shutil.copy2(other, self.paths.key)
            with self.assertRaisesRegex(ToolError, "not encrypted"):
                check_key_health(self.paths, self.store)
            restore()

        with self.subTest("wrong passphrase in the store"):
            good = self.store.load()
            self.store.save(passstore.new_passphrase())
            with self.assertRaisesRegex(ToolError, "Cannot unlock"):
                check_key_health(self.paths, self.store)
            self.store.save(good)

        self.assertEqual(check_key_health(self.paths, self.store).fingerprint, info.fingerprint)


if __name__ == "__main__":
    unittest.main()
