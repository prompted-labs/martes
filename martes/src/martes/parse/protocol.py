"""The engine <-> parser spool protocol: paths, atomic writes, and the two job documents.

The engine has no Docker socket and the parser runs under ``network_mode: none``, so the only
channel is a file protocol on two named volumes (design §B.2):

* ``spool/admit/<parse_job_id>/`` holds ``paper.pdf`` and ``request.json`` (``kind = "request"``);
* ``spool/out/<parse_job_id>/`` holds the parser's outputs and ``status.json``
  (``kind = "status"``), written last.

Every write here is atomic (``.tmp`` in the same directory, ``os.replace``) and refuses to follow
a symlink (``O_NOFOLLOW`` + ``fstat``), because the spool is writable by the other side of the
trust boundary. ``parse_job_id`` is a path component only: it never becomes a log field
(design §B.2.1). No paper text passes through this module; it moves the two closed contracts
and the parser's output bytes.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from martes.contracts.parse_job import ParseJob

__all__ = [
    "CROPS_DIRNAME",
    "MARKDOWN_NAME",
    "PARSER_WALL_CLOCK_S",
    "POLL_INTERVAL_S",
    "REQUEST_NAME",
    "SIDECAR_NAME",
    "SPOOL_ADMIT",
    "SPOOL_OUT",
    "STATUS_NAME",
    "VISUALS_NAME",
    "JobPaths",
    "admit_dir",
    "iter_requests",
    "out_dir",
    "publish_output_dir",
    "read_request",
    "remove_job_dirs",
    "request_path",
    "status_path",
    "write_bytes_atomic",
    "write_json_atomic",
    "write_status",
]

SPOOL_ADMIT: Final = Path("/spool/admit")
SPOOL_OUT: Final = Path("/spool/out")

# The parser reports first (300 s) so the engine's 320 s deadline can read the failure reason.
PARSER_WALL_CLOCK_S: Final = 300
ENGINE_DEADLINE_S: Final = 320
POLL_INTERVAL_S: Final = 0.25

REQUEST_NAME: Final = "request.json"
STATUS_NAME: Final = "status.json"
SIDECAR_NAME: Final = "sidecar.json"
MARKDOWN_NAME: Final = "markdown.md"
VISUALS_NAME: Final = "visuals.json"
CROPS_DIRNAME: Final = "crops"

MAX_REQUEST_BYTES: Final = 64 * 1024
_TMP_SUFFIX: Final = ".tmp"


@dataclass(frozen=True)
class JobPaths:
    """The three paths of one job: its admit dir, its out dir, and its published status file."""

    parse_job_id: str
    admit: Path
    out: Path

    @property
    def request(self) -> Path:
        return self.admit / REQUEST_NAME

    @property
    def status(self) -> Path:
        return self.out / STATUS_NAME

    def output(self, name: str) -> Path:
        return self.out / name


def admit_dir(root: Path, parse_job_id: str) -> Path:
    """``<admit root>/<parse_job_id>``; the id is a path component, never a free string."""
    return root / parse_job_id


def out_dir(root: Path, parse_job_id: str) -> Path:
    """``<out root>/<parse_job_id>``."""
    return root / parse_job_id


def request_path(admit_root: Path, parse_job_id: str) -> Path:
    return admit_dir(admit_root, parse_job_id) / REQUEST_NAME


def status_path(out_root: Path, parse_job_id: str) -> Path:
    return out_dir(out_root, parse_job_id) / STATUS_NAME


def iter_requests(admit_root: Path) -> Iterator[Path]:
    """Every ``request.json`` under the admit root, sorted for a deterministic scan order.

    A directory entry that is a symlink is skipped: only a real job directory is a request.
    """
    try:
        entries = sorted(os.scandir(admit_root), key=lambda entry: entry.name)
    except FileNotFoundError:
        return
    for entry in entries:
        try:
            if not entry.is_dir(follow_symlinks=False):
                continue
        except OSError:  # pragma: no cover - a vanished entry mid-scan
            continue
        candidate = Path(entry.path) / REQUEST_NAME
        if candidate.is_file() and not candidate.is_symlink():
            yield candidate


def _read_regular_file(path: Path, limit: int) -> bytes:
    """Read a bounded regular file without following a symlink, or raise ``OSError``."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        if info.st_size > limit:
            raise OSError("over the size limit")
        return os.read(descriptor, info.st_size)
    finally:
        os.close(descriptor)


def read_request(path: Path) -> ParseJob:
    """Read and validate a ``kind = "request"`` document (``ContractInvalid`` on a bad shape)."""
    raw = _read_regular_file(path, MAX_REQUEST_BYTES)
    parsed = ParseJob.from_untrusted_json(raw)
    if parsed.kind != "request":
        raise ValueError("not a request")
    return parsed


def _write_atomic(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically, never following or clobbering a symlink."""
    directory = path.parent
    temporary = directory / f".{path.name}.{os.getpid()}{_TMP_SUFFIX}"
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def write_bytes_atomic(path: Path, data: bytes) -> None:
    """Write a file atomically inside an existing directory."""
    _write_atomic(path, data)


def write_json_atomic(path: Path, document: object) -> None:
    """Serialise ``document`` as canonical JSON (sorted keys, one line) and write it atomically."""
    text = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    _write_atomic(path, text.encode("utf-8"))


def publish_output_dir(temporary: Path, final: Path) -> None:
    """Rename a fully-written ``<id>.tmp`` directory to its final name; never replace a job."""
    if final.exists() or final.is_symlink():
        raise FileExistsError(final)
    os.replace(temporary, final)


def write_status(paths: JobPaths, status: ParseJob) -> None:
    """Write ``status.json`` last, after the output directory is published.

    The engine polls for this file, so an output directory without it is never read as complete.
    The out directory is created when a failure status is all the parser has to say.
    """
    paths.out.mkdir(mode=0o700, parents=False, exist_ok=True)
    write_json_atomic(paths.status, json.loads(status.model_dump_json()))


def remove_job_dirs(admit_root: Path, out_root: Path, parse_job_id: str) -> None:
    """Delete both job directories (the parser's own cleanup of a terminal failure)."""
    _remove_tree(admit_dir(admit_root, parse_job_id))
    _remove_tree(out_dir(out_root, parse_job_id))


def _remove_tree(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
        return
    if not path.is_dir():
        return
    for child in sorted(path.iterdir(), key=lambda item: item.name):
        _remove_tree(child)
    path.rmdir()
