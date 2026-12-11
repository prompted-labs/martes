"""The live snapshot tool.

A live unit takes a snapshot pair around its work: ``before`` and ``after``, under
the run record. One snapshot holds:

* ``head``: the git HEAD sha;
* ``tracked``: the sha256 of every tracked file's working-tree bytes (``git ls-files``),
  optionally narrowed by pathspecs. A file with an env-style or key-material name is listed by
  name with the marker ``<sensitive:not-opened>`` and **is never opened**
  (``martes/deploy/.env`` is never opened); a symbolic link is listed as ``<symlink>``;
* ``images``: the observed local image id of each built image (the caller supplies a reader, usually
  ``ComposeLauncher.image_id``; this module runs no docker command itself and never uses
  ``docker inspect`` or ``docker compose config``);
* ``tags``: the daemon's ``GET /api/tags`` listing (name, digest, size), and ``daemon_version``,
  both through the read-only observer (``proving.observer``).

``diff_snapshots`` compares a pair and names the tracked files added, changed or removed, the
images whose id moved, and the tags whose digest moved or that appeared or vanished. Output is
paths, ids and hashes: no file content and no text.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from proving.runner.errors import RunnerRefused
from proving.runner.ids import check_run_id, check_step_id

if TYPE_CHECKING:
    from proving.observer import ReadOnlyObserver

__all__ = [
    "SENSITIVE_MARKER",
    "SNAPSHOT_SCHEMA",
    "SYMLINK_MARKER",
    "diff_snapshots",
    "head_sha",
    "live_snapshot",
    "tracked_file_shas",
    "write_snapshot",
]

SNAPSHOT_SCHEMA: Final = "martes.gatedr-live/1"
SENSITIVE_MARKER: Final = "<sensitive:not-opened>"
SYMLINK_MARKER: Final = "<symlink>"
_LABELS: Final = ("before", "after")
_SHA: Final = re.compile(r"[0-9a-f]{40}", re.ASCII)
_IMAGE_ID: Final = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_CHUNK: Final = 1 << 20


def _git(root: Path, *args: str) -> bytes:
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, read-only git subcommands
            ["git", "-C", str(root), *args],  # noqa: S607
            capture_output=True,
            check=False,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        raise RunnerRefused("snapshot_git_unavailable") from None
    if done.returncode != 0:
        raise RunnerRefused("snapshot_git_failed")
    return done.stdout


def head_sha(root: Path) -> str:
    sha = _git(root, "rev-parse", "HEAD").decode("ascii", "replace").strip()
    if _SHA.fullmatch(sha) is None:
        raise RunnerRefused("snapshot_head_invalid")
    return sha


def _digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def tracked_file_shas(root: Path, pathspecs: Sequence[str] = ()) -> dict[str, str]:
    """``path -> sha256`` of every tracked file under ``pathspecs`` (see the module docstring)."""
    from scans.code.product_scans import is_sensitive_name  # noqa: PLC0415

    args = ["ls-files", "-z"]
    if pathspecs:
        args += ["--", *pathspecs]
    listing = _git(root, *args)
    out: dict[str, str] = {}
    for raw in listing.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", "surrogateescape")
        path = root / rel
        try:
            info = os.lstat(path)
        except OSError:
            out[rel] = "<missing>"
            continue
        if stat.S_ISLNK(info.st_mode):
            out[rel] = SYMLINK_MARKER
        elif is_sensitive_name(path.name):
            out[rel] = SENSITIVE_MARKER
        elif stat.S_ISREG(info.st_mode):
            out[rel] = _digest(path)
        else:
            out[rel] = "<other>"
    return dict(sorted(out.items()))


def live_snapshot(
    *,
    root: Path,
    step_id: str,
    run_id: str,
    label: str,
    image_id: Callable[[str], str] | None = None,
    image_references: Mapping[str, str] | None = None,
    observer: ReadOnlyObserver | None = None,
    pathspecs: Sequence[str] = (),
) -> dict[str, Any]:
    """One snapshot (see the module docstring). Images and daemon facts are omitted, and said to
    be, when no reader or observer is given."""
    if label not in _LABELS:
        raise RunnerRefused("snapshot_label_invalid", label)
    images: dict[str, str] | None = None
    if image_id is not None:
        if not image_references:
            raise RunnerRefused("snapshot_image_references_missing")
        images = {}
        for kind, reference in sorted(image_references.items()):
            observed = image_id(reference)
            if _IMAGE_ID.fullmatch(observed) is None:
                raise RunnerRefused("snapshot_image_id_invalid", kind)
            images[kind] = observed
    tags: list[dict[str, Any]] | None = None
    version: str | None = None
    if observer is not None:
        tags = [
            {"name": t.name, "digest": t.digest, "size": t.size}
            for t in sorted(observer.tags(), key=lambda t: t.name)
        ]
        version = observer.version()
    return {
        "schema": SNAPSHOT_SCHEMA,
        "step_id": check_step_id(step_id),
        "run_id": check_run_id(run_id),
        "label": label,
        "taken_at": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "head": head_sha(root),
        "tracked": tracked_file_shas(root, pathspecs),
        "images": images,
        "tags": tags,
        "daemon_version": version,
    }


def diff_snapshots(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, Any]:
    """What moved between two snapshots (paths, ids and hashes only)."""
    if before.get("schema") != SNAPSHOT_SCHEMA or after.get("schema") != SNAPSHOT_SCHEMA:
        raise RunnerRefused("snapshot_schema_mismatch")
    b, a = before["tracked"], after["tracked"]
    added = sorted(set(a) - set(b))
    removed = sorted(set(b) - set(a))
    changed = sorted(p for p in set(a) & set(b) if a[p] != b[p])
    bi, ai = before.get("images") or {}, after.get("images") or {}
    images_moved = sorted(k for k in set(bi) | set(ai) if bi.get(k) != ai.get(k))
    bt = {t["name"]: t["digest"] for t in before.get("tags") or []}
    at = {t["name"]: t["digest"] for t in after.get("tags") or []}
    tags_moved = sorted(n for n in set(bt) | set(at) if bt.get(n) != at.get(n))
    return {
        "head_before": before["head"],
        "head_after": after["head"],
        "head_moved": before["head"] != after["head"],
        "tracked_added": added,
        "tracked_removed": removed,
        "tracked_changed": changed,
        "images_moved": images_moved,
        "tags_moved": tags_moved,
        "daemon_version_moved": before.get("daemon_version") != after.get("daemon_version"),
    }


def write_snapshot(snapshot: Mapping[str, Any], directory: Path) -> Path:
    """``<directory>/<label>.json``, written once (``O_EXCL``), 0600."""
    label = str(snapshot.get("label"))
    if label not in _LABELS:
        raise RunnerRefused("snapshot_label_invalid", label)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{label}.json"
    data = (json.dumps(snapshot, sort_keys=True, indent=1) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return path
