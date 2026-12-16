"""Passphrase store (D1): macOS keychain item, Linux systemd-creds credential or owner-only file, and the askpass
helper."""

import io
import os
import stat
import sys
import unittest
from contextlib import redirect_stdout

from sophos_ssh_manager import askpass, passstore
from sophos_ssh_manager.errors import ToolError
from sophos_ssh_manager.native import run_native
from sophos_ssh_manager.passstore_linux import FILE, SEALED, SYSTEMD_CREDS, LinuxStore, SystemdCreds

from .helpers import DataDirTestCase


class PassphraseTests(unittest.TestCase):
    def test_256_random_bits_base64(self) -> None:
        a, b = passstore.new_passphrase(), passstore.new_passphrase()
        self.assertRegex(a, r"^[A-Za-z0-9+/]{43}=$")
        self.assertNotEqual(a, b)


class StoreTests(DataDirTestCase):
    def test_platform_store_round_trip(self) -> None:
        self.assertFalse(self.store.exists())
        with self.assertRaises(ToolError):
            self.store.load()
        first, second = passstore.new_passphrase(), passstore.new_passphrase()
        self.store.save(first)
        self.assertTrue(self.store.exists())
        self.assertEqual(self.store.load(), first)
        self.store.save(second)  # replaces, never a second item
        self.assertEqual(self.store.load(), second)
        self.store.delete()
        self.assertFalse(self.store.exists())
        self.store.delete()  # deleting a missing item is fine

    def test_one_item_per_data_folder(self) -> None:
        from sophos_ssh_manager.paths import Paths

        other = passstore.for_paths(Paths.under(self.tmp / "other"), keychain=self.keychain)
        self.store.save(passstore.new_passphrase())
        self.assertFalse(other.exists())

    @unittest.skipUnless(sys.platform == "darwin", "macOS keychain")
    def test_keychain_refuses_unexpected_text(self) -> None:
        for bad in ["short", "a b" + "c" * 41 + "=", passstore.new_passphrase() + "\nquit"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.store.save(bad)

    def test_file_store_is_owner_only_and_warns(self) -> None:
        store = LinuxStore(self.paths, FakeCreds(works=False))
        store.save(passstore.new_passphrase())
        self.assertEqual(stat.S_IMODE(os.stat(store.file_path).st_mode), 0o600)
        self.assertTrue(store.warning)


class FakeCreds(SystemdCreds):
    """Stands in for systemd-creds: CI runners have systemd 255 or none, which cannot seal with --user."""

    def __init__(self, works: bool = True) -> None:
        self.works = works

    def encrypt(self, secret: str) -> str:
        if not self.works:
            raise ToolError("systemd-creds encrypt failed: Unknown option --user")
        return "sealed:" + secret[::-1] + "\n"

    def decrypt(self, credential: str) -> str:
        if not self.works or not credential.startswith("sealed:"):
            raise ToolError("systemd-creds decrypt failed: Bad credential format.")
        return credential[7:].strip()[::-1]


class LinuxStoreTests(DataDirTestCase):
    def store_with(self, works: bool = True) -> LinuxStore:
        return LinuxStore(self.paths, FakeCreds(works))

    def test_seals_when_systemd_creds_works(self) -> None:
        store, secret = self.store_with(), passstore.new_passphrase()
        store.save(secret)
        self.assertTrue(store.sealed)
        self.assertFalse(store.file_path.exists())
        self.assertEqual(stat.S_IMODE(os.stat(store.sealed_path).st_mode), 0o600)
        self.assertNotIn(secret, store.sealed_path.read_text())
        self.assertEqual((store.description, store.warning), (SEALED, None))
        self.assertEqual(store.load(), secret)

    def test_falls_back_to_the_file_with_a_warning(self) -> None:
        store, secret = self.store_with(works=False), passstore.new_passphrase()
        store.save(secret)
        self.assertFalse(store.sealed_path.exists())
        self.assertEqual(store.description, FILE)
        self.assertIn("not sealed", store.warning or "")
        self.assertEqual(store.load(), secret)

    def test_sealing_removes_an_old_file(self) -> None:
        self.store_with(works=False).save(passstore.new_passphrase())
        store, secret = self.store_with(), passstore.new_passphrase()
        store.save(secret)
        self.assertFalse(store.file_path.exists())
        self.assertEqual(store.load(), secret)

    def test_refuses_unexpected_text(self) -> None:
        for bad in ["short", passstore.new_passphrase() + "\nx"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.store_with().save(bad)

    def test_upgrade_moves_the_file_into_a_credential(self) -> None:
        secret = passstore.new_passphrase()
        self.store_with(works=False).save(secret)
        store = self.store_with()
        self.assertIn("moved", store.upgrade() or "")
        self.assertTrue(store.sealed)
        self.assertFalse(store.file_path.exists())
        self.assertEqual(store.load(), secret)
        self.assertIsNone(store.upgrade())  # nothing left to move

    def test_upgrade_keeps_the_file_without_systemd_creds(self) -> None:
        secret = passstore.new_passphrase()
        store = self.store_with(works=False)
        store.save(secret)
        self.assertIsNone(store.upgrade())
        self.assertTrue(store.file_path.exists())
        self.assertTrue(store.warning)
        self.assertEqual(store.load(), secret)

    def test_upgrade_finishes_an_interrupted_move(self) -> None:
        secret = passstore.new_passphrase()
        store = self.store_with()
        store.save(secret)
        store.file_path.write_text(secret + "\n")  # crash between writing the credential and removing the file
        self.assertTrue(store.upgrade())
        self.assertFalse(store.file_path.exists())
        # A file with another secret is not the one sealed: keep it, the key health check will tell.
        store.file_path.write_text(passstore.new_passphrase() + "\n")
        self.assertIsNone(store.upgrade())
        self.assertTrue(store.file_path.exists())
        self.assertEqual(store.load(), secret)

    def test_unusable_credential_never_falls_back_to_the_file(self) -> None:
        store = self.store_with()
        store.save(passstore.new_passphrase())
        store.file_path.write_text(passstore.new_passphrase() + "\n")
        with self.assertRaisesRegex(ToolError, "copied data folder"):
            self.store_with(works=False).load()

    def test_delete_removes_both(self) -> None:
        store = self.store_with()
        store.save(passstore.new_passphrase())
        store.file_path.write_text("x\n")
        store.delete()
        self.assertFalse(store.exists())
        self.assertFalse(store.sealed_path.exists() or store.file_path.exists())


def _systemd_creds_user_works() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        return SystemdCreds().decrypt(SystemdCreds().encrypt("probe")) == "probe"
    except ToolError:
        return False


@unittest.skipUnless(_systemd_creds_user_works(), "needs systemd-creds --user (systemd 256+)")
class RealSystemdCredsTests(DataDirTestCase):
    def test_round_trip_and_name_binding(self) -> None:
        store, secret = LinuxStore(self.paths), passstore.new_passphrase()
        store.save(secret)
        self.assertTrue(store.sealed)
        credential = store.sealed_path.read_text()
        self.assertNotIn(secret, credential)
        self.assertEqual(store.load(), secret)
        other = run_native(SYSTEMD_CREDS, ["--user", "--name=other", "decrypt", "-", "-"], stdin_text=credential)
        self.assertNotEqual(other.exit, 0)


class AskpassTests(DataDirTestCase):
    def env(self) -> dict[str, str]:
        return askpass.askpass_env(self.paths, self.store)

    def test_environment_forces_the_helper(self) -> None:
        env = self.env()
        self.assertEqual(env["SSH_ASKPASS"], str(askpass.LAUNCHER))
        self.assertTrue(os.path.isabs(env["SSH_ASKPASS"]))
        self.assertEqual(env["SSH_ASKPASS_REQUIRE"], "force")
        self.assertEqual(env["SSM_DATA_PATH"], str(self.paths.root))
        self.assertNotIn(self.store.load() if self.store.exists() else "x" * 44, "".join(env.values()))

    def test_answers_passphrase_prompts_only(self) -> None:
        secret = passstore.new_passphrase()
        self.store.save(secret)
        self.assertNotIn(secret, "".join(self.env().values()))  # never in the environment
        prompts = {
            'Enter passphrase for "/x/key/id_sshmgr" (empty for no passphrase): ': True,
            "Enter same passphrase again: ": True,
            'Enter passphrase for key "/x/key/id_sshmgr": ': True,
            "admin@fw01's password: ": False,
            "(admin@fw01) Password: ": False,
            "Are you sure you want to continue connecting (yes/no/[fingerprint])? ": False,
            "": False,
        }
        for prompt, answered in prompts.items():
            with self.subTest(prompt=prompt):
                out = io.StringIO()
                with redirect_stdout(out):
                    code = askpass.main([prompt] if prompt else [], self.env())
                self.assertEqual((code, out.getvalue()), (0, secret + "\n") if answered else (1, ""))

    def test_fails_without_data_path(self) -> None:
        self.assertEqual(askpass.main(["Enter passphrase: "], {}), 1)


if __name__ == "__main__":
    unittest.main()
