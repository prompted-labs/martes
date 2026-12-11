"""The host side of the PT-3 / doctor real-key byte count (S28-02; S-13 handoff H-b).

The runner never holds the real key. It sends candidate bytes to the one place that does, an
``engine`` one-off launched with ``secrets_file`` (S-20, S-26), and gets back counts only.

``real_key_count(launcher, ...)`` is the one call the cases make. It:

1. frames every captured stream (stdout, stderr and ``docker logs`` of the real-key legs) and
   every regular file under the run's staging tree (``encode_frames``), in memory only. An
   env-style or key-material file name in staging is refused unopened;
2. runs ``proving/runner/engine/prog_real_key_count.py`` as ``python -c <source>`` in an
   ``engine`` one-off (``run -T``), with the frames on stdin. The program also reads the
   engine data directory (``/var/lib/martes``) in place, and each ``otlp_dirs`` entry;
3. removes the container. It reads no container logs, because the log driver holds the same
   single line;
4. accepts exactly one ``martes.result/1`` line on stdout, with command ``real_key_count`` and
   exactly the fields ``outcome``, ``matches``, ``frames``, ``files`` and ``bytes``. Any other
   stdout line shape, or a missing line, is refused (``RunnerRefused``). stderr (Compose's own
   progress lines) is not kept; only its byte count is.

``RealKeyCount.clean`` is the PT-3 limb: ``outcome == counted``, ``matches == 0``,
``frames > 0`` and ``files > 0``, and the OTLP receiver either scanned or recorded as not
running during the real-key legs.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from proving.runner.compose import ComposeLauncher
from proving.runner.errors import RunnerRefused
from proving.runner.results import parse_cli_output
from scans.code.product_scans import is_sensitive_name

__all__ = [
    "ENGINE_DATA_DIR",
    "PROGRAM_PATH",
    "REAL_KEY_FIELDS",
    "REAL_KEY_OUTCOMES",
    "RealKeyCount",
    "encode_frames",
    "parse_real_key_result",
    "program_source",
    "real_key_count",
    "staging_files",
]

PROGRAM_PATH: Final = Path(__file__).resolve().parent / "engine" / "prog_real_key_count.py"
ENGINE_DATA_DIR: Final = "/var/lib/martes"
COMMAND: Final = "real_key_count"
MAGIC: Final = b"MARTES-RKC/1\n"
REAL_KEY_OUTCOMES: Final = frozenset(
    {
        "counted",
        "credential_absent",
        "credential_is_canary",
        "credential_too_short",
        "input_malformed",
    }
)
REAL_KEY_FIELDS: Final = frozenset({"outcome", "matches", "frames", "files", "bytes"})


@dataclass(frozen=True)
class RealKeyCount:
    outcome: str
    matches: int
    frames: int
    files: int
    bytes: int
    otlp_scanned: bool
    receiver_ran: bool
    stderr_bytes: int

    @property
    def clean(self) -> bool:
        """The PT-3 real-key limb holds."""
        return (
            self.outcome == "counted"
            and self.matches == 0
            and self.frames > 0
            and self.files > 0
            and (self.otlp_scanned or not self.receiver_ran)
        )

    def as_data(self) -> dict[str, object]:
        return {
            "outcome": self.outcome,
            "matches": self.matches,
            "frames": self.frames,
            "files": self.files,
            "bytes": self.bytes,
            "otlp_scanned": self.otlp_scanned,
            "receiver_ran": self.receiver_ran,
            "clean": self.clean,
        }


def program_source() -> str:
    return PROGRAM_PATH.read_text(encoding="utf-8")


def _frame(kind: bytes, payload: bytes) -> bytes:
    return kind + len(payload).to_bytes(8, "big") + payload


def staging_files(staging: Path) -> list[Path]:
    """Every regular file under ``staging``, sorted; symlinks are skipped, and an env-style or
    key-material name is refused without being opened."""
    found: list[Path] = []
    for directory, dirs, names in os.walk(staging, followlinks=False):
        dirs.sort()
        for name in sorted(names):
            if is_sensitive_name(name):
                raise RunnerRefused("staging_sensitive_name")
            path = Path(directory) / name
            if stat.S_ISREG(os.lstat(path).st_mode):
                found.append(path)
    return found


def encode_frames(streams: Iterable[bytes], files: Iterable[Path]) -> bytes:
    """``MAGIC`` + one ``s`` frame per stream + one ``f`` frame per file (bytes read once)."""
    parts = [MAGIC]
    parts += [_frame(b"s", data) for data in streams]
    for path in files:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            parts.append(_frame(b"f", handle.read()))
    return b"".join(parts)


def parse_real_key_result(stdout: bytes) -> dict[str, str | int]:
    """The single result line's fields; ``RunnerRefused`` on any other shape."""
    output = parse_cli_output(stdout)
    if output.log_records or output.unadmitted or len(output.results) != 1:
        raise RunnerRefused("real_key_result_invalid", "line_shape")
    line = output.results[0]
    fields = dict(line.fields)
    if line.command != COMMAND or set(fields) != REAL_KEY_FIELDS:
        raise RunnerRefused("real_key_result_invalid", "fields")
    if fields["outcome"] not in REAL_KEY_OUTCOMES:
        raise RunnerRefused("real_key_result_invalid", "outcome")
    checked: dict[str, str | int] = {"outcome": str(fields["outcome"])}
    for name in sorted(REAL_KEY_FIELDS - {"outcome"}):
        value = fields[name]
        if type(value) is not int or value < 0:
            raise RunnerRefused("real_key_result_invalid", name)
        checked[name] = value
    return checked


def real_key_count(
    launcher: ComposeLauncher,
    *,
    name: str,
    streams: Sequence[bytes],
    staging: Path,
    receiver_ran: bool,
    otlp_dirs: Sequence[str] = (),
    data_dir: str = ENGINE_DATA_DIR,
) -> RealKeyCount:
    """Count the real key's forms across ``streams``, the staging tree, the engine data
    directory and ``otlp_dirs``, inside an engine one-off that holds the key (see module doc).

    ``launcher`` must carry a secrets file (S-20 or S-26) and be entered. ``otlp_dirs`` are
    engine-side paths (a read-only ``otlp-received`` mount); when the receiver ran during the
    real-key legs and no directory is given, ``clean`` is false.
    """
    if launcher.secrets_file is None:
        raise RunnerRefused("secrets_file_required")
    for path in (data_dir, *otlp_dirs):
        if not path.startswith("/") or any(c in path for c in "\n\r\x00"):
            raise RunnerRefused("engine_path_invalid")
    command = ["python", "-c", program_source(), "--data-dir", data_dir]
    for path in otlp_dirs:
        command += ["--otlp-dir", path]
    invocation = launcher.run("engine", command, name=name, stdin=True)
    payload = encode_frames(streams, staging_files(staging))
    try:
        result = launcher.execute_with_input(invocation, payload)
    finally:
        launcher.execute(launcher.remove_command(name))
    del payload
    fields = parse_real_key_result(result.stdout)
    if result.returncode != 0:
        raise RunnerRefused("real_key_result_invalid", "exit_status")
    return RealKeyCount(
        outcome=str(fields["outcome"]),
        matches=int(fields["matches"]),
        frames=int(fields["frames"]),
        files=int(fields["files"]),
        bytes=int(fields["bytes"]),
        otlp_scanned=bool(otlp_dirs),
        receiver_ran=receiver_ran,
        stderr_bytes=len(result.stderr),
    )
