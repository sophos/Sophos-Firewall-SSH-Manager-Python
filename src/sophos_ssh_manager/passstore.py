"""Where the key passphrase is sealed (decision D1; replaces DPAPI). Selected by platform.

The passphrase is 256 random bits, base64. It reaches ssh and ssh-keygen only through the askpass
helper, never through a command line, an environment variable or a clear-text file (Linux fallback aside).
"""

from __future__ import annotations

import base64
import re
import secrets
import sys
from pathlib import Path
from typing import Protocol

from .paths import Paths

PASSPHRASE_RX = re.compile(r"[A-Za-z0-9+/]{43}=", re.ASCII)


class PassStore(Protocol):
    @property
    def description(self) -> str: ...
    @property
    def warning(self) -> str | None:
        """Shown at every start when the store is weaker than the platform's best option."""
        ...

    def exists(self) -> bool: ...
    def save(self, passphrase: str) -> None: ...
    def load(self) -> str: ...
    def delete(self) -> None: ...
    def askpass_env(self) -> dict[str, str]: ...
    def upgrade(self) -> str | None:
        """Moves the passphrase into a stronger store if one became available. Returns a notice or None."""
        ...


def new_passphrase() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def for_paths(paths: Paths, platform: str = sys.platform, keychain: Path | None = None) -> PassStore:
    """keychain: another keychain file than the login keychain (tests only)."""
    if platform == "darwin":
        from .passstore_darwin import KeychainStore

        return KeychainStore(paths, keychain)
    from .passstore_linux import LinuxStore

    return LinuxStore(paths)
