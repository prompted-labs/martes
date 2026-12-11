"""The data directory (design T-5 "Data-directory access"; plan S-06a).

Mode 0700 and owned by the engine's own user: anyone who can act as that user can read every
run, so the directory is created private and an existing one is refused unless it already is.
The layout at M0 is the SQLite metadata database and the engine lock; ``martes.obs`` creates its
own subdirectories (``obs/logs``, the SDK directories) under this root. CAS, spool and the
graph directory arrive with the milestones that use them.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from martes.state.errors import DataDirectoryUnsafe

__all__ = [
    "DATA_DIR_MODE",
    "DB_FILE_NAME",
    "FILE_MODE",
    "LOCK_FILE_NAME",
    "DataDirectory",
    "ensure_private_file",
    "prepare_data_directory",
]

DATA_DIR_MODE: Final = 0o700
FILE_MODE: Final = 0o600
DB_FILE_NAME: Final = "martes.sqlite3"
LOCK_FILE_NAME: Final = "engine.lock"


@dataclass(frozen=True)
class DataDirectory:
    """A prepared data directory. Construct it only through ``prepare_data_directory``."""

    root: Path

    @property
    def db_path(self) -> Path:
        return self.root / DB_FILE_NAME

    @property
    def lock_path(self) -> Path:
        return self.root / LOCK_FILE_NAME


def _check_directory(st: os.stat_result) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise DataDirectoryUnsafe("data_dir_symlink")
    if not stat.S_ISDIR(st.st_mode):
        raise DataDirectoryUnsafe("data_dir_not_directory")
    if st.st_uid != os.geteuid():
        raise DataDirectoryUnsafe("data_dir_owner")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise DataDirectoryUnsafe("data_dir_mode")


def prepare_data_directory(root: Path) -> DataDirectory:
    """Create the data directory (mode 0700) or accept an existing, correct one.

    An existing directory is never repaired: a symbolic link, a non-directory, a foreign owner
    or any group/other permission bit is refused with ``DataDirectoryUnsafe``. Only the final
    path component is created; its parent must already exist.
    """
    if not root.is_absolute():
        raise DataDirectoryUnsafe("data_dir_not_absolute")
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        if not root.parent.is_dir():
            raise DataDirectoryUnsafe("data_dir_parent_missing") from None
        try:
            os.mkdir(root, DATA_DIR_MODE)
        except FileExistsError:
            st = os.lstat(root)  # created by a concurrent starter: judge it like any other
        else:
            os.chmod(root, DATA_DIR_MODE)  # the process umask may only have removed bits
            st = os.lstat(root)
    _check_directory(st)
    return DataDirectory(root=root)


def ensure_private_file(path: Path) -> None:
    """Create ``path`` (mode 0600) if absent; refuse anything but a private regular file we own.

    The file is opened without following links, so a planted symbolic link is never created
    through or read.
    """
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, FILE_MODE)
    except OSError:  # ELOOP for a symbolic link, or the directory is not usable
        raise DataDirectoryUnsafe("data_file_unsafe") from None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) & 0o077
        ):
            raise DataDirectoryUnsafe("data_file_unsafe")
    finally:
        os.close(fd)
