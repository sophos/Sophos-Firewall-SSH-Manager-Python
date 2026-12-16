"""Entry point for the launcher, the askpass helper, scheduled jobs and python -m sophos_ssh_manager.

Imports nothing POSIX-only: on another platform the user gets a clear refusal, not an ImportError
for grp, pwd, fcntl or termios.
"""

from __future__ import annotations

import sys

SUPPORTED_PLATFORMS = ("linux", "darwin")
REFUSAL = "This edition runs on Linux and macOS only. On Windows use the PowerShell edition."


def main(argv: list[str] | None = None, platform: str = sys.platform) -> int:
    if platform not in SUPPORTED_PLATFORMS:
        print(f"sophos-ssh-manager: {REFUSAL}", file=sys.stderr)
        return 2
    from .cli import main as cli_main

    return cli_main(argv)


if __name__ == "__main__":
    sys.exit(main())
