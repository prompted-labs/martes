"""Private report files: a directory only the owner can enter and files only the owner can read.

The commands that write a result and its reports under ``<data_dir>/reports/<run_id>/`` share
these two helpers, so the modes and the refusals are the same everywhere:

* ``private_directory`` makes the directory (mode 0700) when it is absent and checks it either
  way: it must be a real directory (not a link), owned by the effective user, with no group or
  other permission bits. Anything else is an ``OSError`` and nothing is written into it.
* ``write_private`` creates one file (mode 0600) that must not exist yet, and refuses a link at
  that path. A file is never overwritten.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

__all__ = ["private_directory", "write_private"]


def private_directory(parent: Path, name: str) -> Path:
    """``parent / name`` as a private directory, created if absent; ``OSError`` if it is not one."""
    path = parent / name
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise OSError("the reports directory is not a private directory")
    return path


def write_private(path: Path, text: str) -> None:
    """Create ``path`` (mode 0600, never overwriting, never through a link) holding ``text``."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
