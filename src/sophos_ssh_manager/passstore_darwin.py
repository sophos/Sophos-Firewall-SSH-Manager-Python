"""macOS: key passphrase as a generic password item in the login keychain, via /usr/bin/security."""

from __future__ import annotations

from pathlib import Path

from .errors import ToolError
from .native import NativeResult, run_native
from .passstore import PASSPHRASE_RX
from .paths import Paths

SECURITY = "/usr/bin/security"
SERVICE = "sophos-ssh-manager"
LABEL = "SSH Manager for Sophos Firewall - key passphrase"
_NOT_FOUND = 44  # errSecItemNotFound


class KeychainStore:
    description: str = "macOS login keychain"
    warning: str | None = None

    def __init__(self, paths: Paths, keychain: Path | None = None) -> None:
        # One item per data folder. Paths.under refuses quotes, backslashes and control characters,
        # so the account name is safe inside the double quotes of a `security -i` command line.
        self.account = str(paths.root)
        self.keychain = keychain

    def _target(self) -> list[str]:
        return [str(self.keychain)] if self.keychain else []

    def _find(self, *extra: str) -> NativeResult:
        return run_native(SECURITY, ["find-generic-password", "-a", self.account, "-s", SERVICE, *extra,
                                     *self._target()])

    def exists(self) -> bool:
        return self._find().exit == 0

    def save(self, passphrase: str) -> None:
        if not PASSPHRASE_RX.fullmatch(passphrase):
            raise ValueError("unexpected passphrase format")
        target = f' "{self.keychain}"' if self.keychain else ""
        # Delete + add, not -U: updating an item rewrites its access list, which needs a GUI
        # confirmation (and fails over SSH); a partly failed update could even keep the old secret.
        self.delete()
        # Over stdin (`security -i`): as an argument it would be visible in `ps` to every user.
        # -T: only /usr/bin/security may read it without a prompt.
        command = (
            f'add-generic-password -a "{self.account}" -s "{SERVICE}" -l "{LABEL}" '
            f"-T {SECURITY} -w {passphrase}{target}\n"
        )
        r = run_native(SECURITY, ["-i"], stdin_text=command)
        if r.exit != 0 or r.err.strip() or self.load() != passphrase:
            detail = r.err.strip() or "read-back failed"
            raise ToolError(f"Cannot store the key passphrase in the macOS keychain: {detail}")

    def load(self) -> str:
        r = self._find("-w")
        if r.exit == _NOT_FOUND:
            raise ToolError("The key passphrase is missing from the macOS keychain.")
        if r.exit != 0:
            raise ToolError(
                f"Cannot read the key passphrase from the macOS keychain ({r.err.strip() or f'exit {r.exit}'}). "
                "Over SSH the login keychain is locked: unlock it first with: security unlock-keychain"
            )
        return r.out.strip()

    def delete(self) -> None:
        run_native(SECURITY, ["delete-generic-password", "-a", self.account, "-s", SERVICE, *self._target()])

    def askpass_env(self) -> dict[str, str]:
        return {"SSM_KEYCHAIN": str(self.keychain)} if self.keychain else {}

    def upgrade(self) -> str | None:
        return None
