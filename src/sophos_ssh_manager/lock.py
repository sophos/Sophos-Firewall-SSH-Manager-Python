"""One dashboard per data folder: a second one doubles every firewall login and races on firewalls.json.
Port of Lock-Dashboard. flock is released by the kernel when the process ends, even if killed."""

from __future__ import annotations

import fcntl
import os

from .errors import ToolError
from .paths import Paths


class DashboardLock:
    def __init__(self, paths: Paths) -> None:
        self.path = paths.root / "dashboard.lock"
        self.fd: int | None = None

    def __enter__(self) -> DashboardLock:
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise ToolError(
                "The dashboard already runs for this data folder in another window. Use that window."
            ) from None
        self.fd = fd
        return self

    def __exit__(self, *exc: object) -> None:
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None
