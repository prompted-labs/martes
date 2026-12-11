"""Before-and-after listings of a file tree (G1 DoD 1: the sink set "is enumerated
mechanically, by a before-and-after listing").

A listing maps each path under a root (POSIX, relative) to its type, size, mtime and SHA-256.
Symbolic links are listed, never followed. A file with an env-style or key-material name
(the S-11 rule ``is_sensitive_name``) is listed by name and **never opened**: it gets no digest,
and the scanner reports it as unopened.

``diff`` gives the paths written during the run: added or changed (by size, mtime or digest).
A file created and removed again inside the run cannot appear in an after-listing; that limit
is stated in every report (``proving.sinks.enumerator``).
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from scans.code.product_scans import is_sensitive_name

__all__ = ["FileEntry", "Listing", "TreeDiff", "diff", "list_tree"]

_CHUNK: Final = 1 << 20

EntryType = Literal["file", "symlink", "other", "sensitive"]


@dataclass(frozen=True)
class FileEntry:
    kind: EntryType
    size: int
    mtime_ns: int
    sha256: str | None


Listing = Mapping[str, FileEntry]


def _digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def list_tree(root: Path) -> dict[str, FileEntry]:
    """Every non-directory entry under ``root`` (empty if ``root`` does not exist)."""
    out: dict[str, FileEntry] = {}
    if not root.is_dir():
        return out
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        names = list(filenames) + [d for d in dirnames if (base / d).is_symlink()]
        for name in sorted(names):
            path = base / name
            rel = path.relative_to(root).as_posix()
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = FileEntry("symlink", st.st_size, st.st_mtime_ns, None)
            elif is_sensitive_name(name):
                out[rel] = FileEntry("sensitive", st.st_size, st.st_mtime_ns, None)
            elif stat.S_ISREG(st.st_mode):
                out[rel] = FileEntry("file", st.st_size, st.st_mtime_ns, _digest(path))
            else:
                out[rel] = FileEntry("other", 0, st.st_mtime_ns, None)
    return out


@dataclass(frozen=True)
class TreeDiff:
    added: tuple[str, ...]
    changed: tuple[str, ...]
    removed: tuple[str, ...]

    @property
    def written(self) -> tuple[str, ...]:
        return tuple(sorted({*self.added, *self.changed}))


def diff(before: Listing, after: Listing) -> TreeDiff:
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(p for p in set(before) & set(after) if before[p] != after[p])
    return TreeDiff(tuple(added), tuple(changed), tuple(removed))
