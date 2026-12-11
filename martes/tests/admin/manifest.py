"""Per-session tag manifests (design T-4 steps 1, 5 and 6; plan v6 C2: **a hint, not evidence**).

Each proving session writes ``<directory>/<run_id>.json`` and adds a name to it **before** the
tag is created, so a session killed mid-copy still leaves the name for the next session to find.
The delete guard requires a name to appear in a manifest, but that is only a necessary
condition: the run id and digest it trusts come from the chained creation row, never from here.
An edited or hand-written manifest can therefore only make the guard *consider* a name; it can
never make the guard delete one.

Files are written atomically (temporary file, ``fsync``, ``os.replace``) with mode 0600 in a
mode-0700 directory. A file that does not parse is reported as unreadable and contributes no
name.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from admin.errors import AdminRefused
from admin.names import check_run_id
from martes.obs.context import RUN_ID_PATTERN

__all__ = [
    "MANIFEST_FORMAT",
    "ManifestScan",
    "TagManifest",
    "open_manifest",
    "scan_manifests",
]

MANIFEST_FORMAT: Final = "martes.test_tag_manifest/1"
MAX_MANIFEST_BYTES: Final = 64 * 1024
MAX_MANIFEST_NAMES: Final = 256
_DIR_MODE: Final = 0o700
_FILE_MODE: Final = 0o600
_NAME_TEXT: Final = re.compile(r"[\x21-\x7e]{1,200}", re.ASCII)


def _prepare_directory(directory: Path) -> Path:
    directory.mkdir(mode=_DIR_MODE, parents=True, exist_ok=True)
    if directory.is_symlink() or not directory.is_dir():
        raise AdminRefused("manifest_directory_unsafe")
    os.chmod(directory, _DIR_MODE)
    return directory


def _write_atomically(path: Path, payload: dict[str, object]) -> None:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    temporary = path.with_name(f".{path.name}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    descriptor = os.open(temporary, flags, _FILE_MODE)
    try:
        os.write(descriptor, data)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.replace(temporary, path)


def _read(path: Path) -> tuple[str, tuple[str, ...]] | None:
    """(run id hint, names) from one manifest file, or ``None`` if it does not parse."""
    try:
        if path.is_symlink() or path.stat().st_size > MAX_MANIFEST_BYTES:
            return None
        payload = json.loads(path.read_bytes())
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict) or payload.get("format") != MANIFEST_FORMAT:
        return None
    run_id = payload.get("run_id")
    names = payload.get("names")
    if (
        not isinstance(run_id, str)
        or RUN_ID_PATTERN.fullmatch(run_id) is None
        or not isinstance(names, list)
        or len(names) > MAX_MANIFEST_NAMES
        or not all(isinstance(n, str) and _NAME_TEXT.fullmatch(n) for n in names)
    ):
        return None
    return run_id, tuple(names)


class TagManifest:
    """This session's manifest. ``create`` refuses if a manifest for the run already exists."""

    def __init__(self, path: Path, run_id: str, names: Iterable[str] = ()) -> None:
        self._path = path
        self._run_id = run_id
        self._names: list[str] = list(names)

    @classmethod
    def create(cls, directory: Path, run_id: str) -> TagManifest:
        run = check_run_id(run_id)
        path = _prepare_directory(directory) / f"{run}.json"
        if path.exists() or path.is_symlink():
            raise AdminRefused("manifest_exists")
        manifest = cls(path, run)
        manifest._save()
        return manifest

    @property
    def path(self) -> Path:
        return self._path

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(self._names)

    def add(self, tag_name: str) -> None:
        """Record ``tag_name`` (before it is created: T-4 step 1)."""
        if tag_name in self._names:
            raise AdminRefused("manifest_name_duplicate")
        if len(self._names) >= MAX_MANIFEST_NAMES:
            raise AdminRefused("manifest_full")
        self._names.append(tag_name)
        self._save()

    def discard(self, tag_name: str) -> None:
        """Drop ``tag_name`` once it is gone from the daemon."""
        if tag_name in self._names:
            self._names.remove(tag_name)
            self._save()

    def _save(self) -> None:
        _write_atomically(
            self._path,
            {"format": MANIFEST_FORMAT, "run_id": self._run_id, "names": list(self._names)},
        )


@dataclass(frozen=True)
class ManifestScan:
    """Every manifest in a directory: the names each lists, and the files that did not parse."""

    by_file: tuple[tuple[Path, str, tuple[str, ...]], ...]
    unreadable: tuple[Path, ...]

    @property
    def names(self) -> frozenset[str]:
        return frozenset(name for _, _, names in self.by_file for name in names)


def scan_manifests(directory: Path) -> ManifestScan:
    """Read every ``<run_id>.json`` manifest in ``directory`` (none if it does not exist)."""
    if not directory.is_dir():
        return ManifestScan(by_file=(), unreadable=())
    found: list[tuple[Path, str, tuple[str, ...]]] = []
    unreadable: list[Path] = []
    for path in sorted(directory.glob("*.json")):
        parsed = _read(path)
        if parsed is None or parsed[0] != path.stem:
            unreadable.append(path)
            continue
        found.append((path, parsed[0], parsed[1]))
    return ManifestScan(by_file=tuple(found), unreadable=tuple(unreadable))


def open_manifest(path: Path) -> TagManifest | None:
    """Re-open an existing manifest file (an earlier session's), or ``None`` if unreadable."""
    parsed = _read(path)
    if parsed is None or parsed[0] != path.stem:
        return None
    return TagManifest(path, parsed[0], parsed[1])
