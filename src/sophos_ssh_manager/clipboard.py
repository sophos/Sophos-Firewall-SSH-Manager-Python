"""Copy the public key line, per platform. macOS: /usr/bin/pbcopy. Linux: none (often no desktop at all);
the line is printed and the user copies it from the terminal."""

from __future__ import annotations

import sys

from .native import run_native

PBCOPY = "/usr/bin/pbcopy"


def available(platform: str = sys.platform) -> bool:
    return platform == "darwin"


def copy(text: str, platform: str = sys.platform) -> bool:
    if not available(platform):
        return False
    return run_native(PBCOPY, [], stdin_text=text, timeout=10).exit == 0
