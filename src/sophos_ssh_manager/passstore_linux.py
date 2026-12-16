"""Linux: key passphrase sealed with `systemd-creds --user` (decision D1), else an owner-only file.

systemd-creds (systemd 256+) encrypts with the host secret, plus TPM2 if present, and binds the credential to
this user: a copied data folder or another user cannot unseal it. On older systemd the passphrase stays in an
owner-only file with a warning at every start. A passphrase file from an older version or from a machine that
gained systemd 256 is moved into a credential at the next start (upgrade).
"""

from __future__ import annotations

import os
from pathlib import Path

from .errors import ToolError
from .fsguard import read_private_text, write_private_file
from .native import last_line, run_native
from .passstore import PASSPHRASE_RX
from .paths import Paths

SYSTEMD_CREDS = "/usr/bin/systemd-creds"
# Embedded in the credential and checked on decrypt: a credential of another tool cannot be passed off as ours.
CRED_NAME = "sophos-ssh-manager-passphrase"
SEALED = "systemd-creds credential (bound to this computer and user)"
FILE = "owner-only file (mode 0600)"
FILE_WARNING = (
    "The key passphrase is stored in an owner-only file, not sealed: it protects against other users "
    "on this machine, not against a stolen disk or backup. Sealing needs systemd-creds --user (systemd 256+)."
)


class SystemdCreds:
    """Secrets and credentials go over stdin and stdout only, never on a command line."""

    def _run(self, verb: str, text: str) -> str:
        if not os.path.isfile(SYSTEMD_CREDS):
            raise ToolError("systemd-creds is not installed")
        r = run_native(SYSTEMD_CREDS, ["--user", f"--name={CRED_NAME}", verb, "-", "-"], stdin_text=text)
        if r.exit != 0 or not r.out.strip():
            raise ToolError(f"systemd-creds {verb} failed: {last_line(r.err) or f'exit {r.exit}'}")
        return r.out

    def encrypt(self, secret: str) -> str:
        return self._run("encrypt", secret)

    def decrypt(self, credential: str) -> str:
        return self._run("decrypt", credential).strip()


def _wipe(path: Path) -> None:
    """Overwrite, then delete: a plain unlink leaves the clear text in free disk blocks. Best effort only
    (journaling, copy-on-write file systems and SSD wear leveling may keep copies)."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    except OSError:
        path.unlink(missing_ok=True)
        return
    try:
        os.write(fd, b"\0" * max(os.fstat(fd).st_size, 64))
        os.fsync(fd)
    finally:
        os.close(fd)
    path.unlink(missing_ok=True)


class LinuxStore:
    def __init__(self, paths: Paths, creds: SystemdCreds | None = None) -> None:
        self.sealed_path = paths.key_dir / "passphrase.cred"
        self.file_path = paths.key_dir / "passphrase"
        self.creds = creds or SystemdCreds()

    @property
    def sealed(self) -> bool:
        return self.sealed_path.is_file()

    @property
    def description(self) -> str:
        return SEALED if self.sealed else FILE

    @property
    def warning(self) -> str | None:
        return FILE_WARNING if self.file_path.is_file() and not self.sealed else None

    def exists(self) -> bool:
        return self.sealed or self.file_path.is_file()

    def _seal(self, passphrase: str) -> None:
        """Written only after a successful round trip, so an existing credential always holds a usable secret."""
        credential = self.creds.encrypt(passphrase)
        if self.creds.decrypt(credential) != passphrase:
            raise ToolError("systemd-creds round trip returned another value")
        write_private_file(self.sealed_path, credential)

    def save(self, passphrase: str) -> None:
        if not PASSPHRASE_RX.fullmatch(passphrase):
            raise ValueError("unexpected passphrase format")
        try:
            self._seal(passphrase)
        except ToolError:
            # D1 fallback; `warning` reports it at every start.
            self.sealed_path.unlink(missing_ok=True)
            write_private_file(self.file_path, passphrase + "\n")
            return
        _wipe(self.file_path)

    def load(self) -> str:
        # Never falls back to the file while a credential exists: the credential is the newer secret.
        credential = read_private_text(self.sealed_path)
        if credential is not None:
            try:
                return self.creds.decrypt(credential)
            except ToolError as e:
                raise ToolError(
                    f"Cannot unseal the key passphrase ({e}). The credential works only for this user on this "
                    "computer: a copied data folder needs a new key."
                ) from None
        text = read_private_text(self.file_path)
        if text is None:
            raise ToolError(f"The key passphrase is missing ({self.sealed_path} or {self.file_path}).")
        return text.strip()

    def delete(self) -> None:
        self.sealed_path.unlink(missing_ok=True)
        _wipe(self.file_path)

    def upgrade(self) -> str | None:
        """Moves a passphrase file into a credential when systemd-creds works here. Returns a notice or None."""
        text = read_private_text(self.file_path)
        if text is None:
            return None
        passphrase = text.strip()
        if self.sealed:
            # Left over by an interrupted upgrade: the file goes only once the credential holds the same secret.
            try:
                same = self.creds.decrypt(read_private_text(self.sealed_path) or "") == passphrase
            except ToolError:
                same = False
            if not same:
                return None
        else:
            try:
                self._seal(passphrase)
            except ToolError:
                return None
        _wipe(self.file_path)
        return f"The key passphrase moved from the owner-only file into a {SEALED}."

    def askpass_env(self) -> dict[str, str]:
        return {}
