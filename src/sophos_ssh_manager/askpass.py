"""Askpass helper: ssh and ssh-keygen call it to obtain the key passphrase. Port of askpass.cmd.

ssh runs $SSH_ASKPASS with the prompt as its only argument. That program is the tool's own launcher
(already covered by the script write-risk check) in askpass mode, so no extra executable file exists
that could be swapped. It answers ONLY passphrase prompts, never password, host-key or
keyboard-interactive prompts, and reads the passphrase itself from the store.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from . import passstore
from .errors import ToolError
from .fsguard import TOOL_DIR
from .paths import Paths

ENV_FLAG = "SSM_ASKPASS"
PROMPTS = ("Enter passphrase", "Enter same passphrase")
LAUNCHER = TOOL_DIR / "sophos-ssh-manager"


def is_askpass_call(env: Mapping[str, str] = os.environ) -> bool:
    return env.get(ENV_FLAG) == "1"


def askpass_env(paths: Paths, store: passstore.PassStore) -> dict[str, str]:
    """Environment for ssh / ssh-keygen so they ask the helper, never the terminal."""
    if not os.access(LAUNCHER, os.X_OK):
        raise ToolError(f"{LAUNCHER} is missing or not executable (chmod +x). It also serves as the askpass helper.")
    return {
        "SSH_ASKPASS": str(LAUNCHER),
        "SSH_ASKPASS_REQUIRE": "force",
        "DISPLAY": "none",
        ENV_FLAG: "1",
        "SSM_DATA_PATH": str(paths.root),
        **store.askpass_env(),
    }


def main(args: Sequence[str], env: Mapping[str, str] = os.environ) -> int:
    prompt = args[0] if args else ""
    if not prompt.startswith(PROMPTS):
        return 1
    data_path, keychain = env.get("SSM_DATA_PATH"), env.get("SSM_KEYCHAIN")
    if not data_path:
        return 1
    try:
        store = passstore.for_paths(Paths.under(data_path), keychain=Path(keychain) if keychain else None)
        passphrase = store.load()
    except ToolError as e:
        print(f"sophos-ssh-manager askpass: {e}", file=sys.stderr)
        return 1
    sys.stdout.write(passphrase + "\n")
    return 0
