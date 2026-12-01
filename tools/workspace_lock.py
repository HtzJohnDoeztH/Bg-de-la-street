"""Probe AEF's advisory workspace-mutation lock.

AEF locks the lock file with ``flock`` and never deletes it, so the file's
existence means nothing: a lock is active only while some process holds the
advisory lock. Probing is non-blocking and only observes; it never creates a
lock file.
"""

from __future__ import annotations

import os
from pathlib import Path

LOCK_PATHS = (".agent/state/.workspace-mutation.lock", ".aef-workspace-mutation.lock")


def lock_held(path: str | Path) -> bool:
    path = Path(path)
    if not path.is_file():
        return False
    if os.name != "posix":
        return True
    import fcntl

    try:
        descriptor = os.open(path, os.O_RDWR)
    except OSError:
        return True
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        return False
    finally:
        os.close(descriptor)


def active_locks(root: str | Path) -> list[str]:
    root = Path(root)
    return [relative for relative in LOCK_PATHS if lock_held(root / relative)]
