"""Steady clock for when a check is due and how old a result is.

The wall clock can jump: an NTP step, a restored VM snapshot, a daylight saving change. A jump back would hold
every check for that long, a jump forward would show wrong ages. This clock never jumps, but keeps counting while
the computer sleeps, so a check that fell due during sleep runs right after wake-up (time.monotonic() stops during
sleep on macOS). Linux: CLOCK_BOOTTIME. macOS: CLOCK_MONOTONIC, which counts sleep there.
"""

from __future__ import annotations

import time

_CLOCK = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)


def steady() -> float:
    """Seconds since an arbitrary point. Only differences mean anything."""
    return time.clock_gettime(_CLOCK)
