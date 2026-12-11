"""PT-3 / doctor real-key byte count, run inside the engine (S28-02; S-13 handoff H-b).

Passed to a one-off ``engine`` container as ``python -c <source>`` by
``proving.runner.real_key.real_key_count``, on a launcher with ``secrets_file`` (S-20, S-26).
The engine is the only place the real Materials Project key is held. This program reads it
only through C-01 (``load_config(...).credentials``) and never writes, prints or logs it.

It imports only ``martes`` and the standard library, because the engine image holds no test
code.

Inputs:

* **stdin.** Length-prefixed frames. ``MAGIC``, then any number of frames. Each frame is one
  kind byte, an 8-byte big-endian length, then the payload. The kinds are ``s`` (a captured
  stream: stdout, stderr or ``docker logs`` of a real-key leg) and ``f`` (a staging-tree file).
  The candidate bytes never touch disk.
* **``--data-dir DIR``.** The engine data directory, read in place. Every regular file is
  scanned raw. Each SQLite main file is also scanned through its logical dump, read with
  ``immutable=1`` so nothing is written; its ``-wal`` file is scanned raw.
* **``--otlp-dir DIR``** (optional, repeatable). A directory read in place, the same way.

What it counts: occurrences of each form of the key (raw, JSON-escaped, percent-encoded, as
``capture.scrub.forms_of``). Each frame, each file's raw bytes and each SQLite dump is one
scanned unit, and ``matches`` is the sum over all units.

Output: exactly one ``martes.result/1`` line, command ``real_key_count``. Its fields are
``outcome`` (one of ``OUTCOMES``) and the integers ``matches``, ``frames`` (stream frames),
``files`` (file frames plus files read in place) and ``bytes``. Nothing else is reported: no
sink names, no offsets, and no length or hash of the key.

``--preflight`` (the container preflight, ``python -m proving.runner preflight``): no key, no
config, no file is read. The program checks that a ``real_key_count`` line of every outcome
validates and that an empty frame stream parses, then prints one ``preflight`` result line
(``program``, ``ok``) and exits 0.

On any failure the program prints nothing and exits 3. The runner then refuses the count
(fail closed). Logging is disabled so that no log line reaches stdout.
"""

from __future__ import annotations

import contextlib
import io
import json
import logging
import os
import sqlite3
import stat
import sys
import warnings
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import BinaryIO
from urllib.parse import quote

from martes.config import ConfigSources, load_config
from martes.obs import emit_result

COMMAND = "real_key_count"
MAGIC = b"MARTES-RKC/1\n"
KINDS = {b"s": "stream", b"f": "file"}
OUTCOMES = (
    "counted",
    "credential_absent",
    "credential_is_canary",
    "credential_too_short",
    "input_malformed",
)
CREDENTIAL = "MARTES_MP_KEY"
CANARY_PREFIX = "CANARY-"
MIN_CHECKABLE = 8
CHUNK = 1 << 20
SQLITE_HEADER = b"SQLite format 3\x00"


class InputMalformed(Exception):
    """The stdin frames do not parse."""


def forms_of(value: str) -> tuple[bytes, ...]:
    """Raw, JSON-escaped and percent-encoded forms (the same as ``capture.scrub.forms_of``)."""
    escaped = json.dumps(value, ensure_ascii=True)[1:-1]
    forms = {value.encode("utf-8"), escaped.encode("ascii"), quote(value, safe="").encode("ascii")}
    return tuple(sorted(f for f in forms if f))


class Scanner:
    """Overlap-safe occurrence counting over a sequence of chunks of one scanned unit."""

    def __init__(self, forms: tuple[bytes, ...]) -> None:
        self._forms = forms
        self._keep = max(len(f) for f in forms) - 1

    def count(self, chunks: Iterable[bytes]) -> tuple[int, int]:
        """(occurrences, bytes) over ``chunks``. An occurrence ending inside the carried tail
        was counted with the previous chunk."""
        matches = 0
        total = 0
        tail = b""
        for chunk in chunks:
            total += len(chunk)
            buffer = tail + chunk
            for form in self._forms:
                start = buffer.find(form)
                while start != -1:
                    if start + len(form) > len(tail):
                        matches += 1
                    start = buffer.find(form, start + 1)
            tail = buffer[-self._keep :] if self._keep else b""
        return matches, total


@dataclass
class Counts:
    matches: int = 0
    frames: int = 0
    files: int = 0
    bytes: int = 0
    seen: set[tuple[int, int]] = field(default_factory=set)

    def fields(self, outcome: str) -> dict[str, str | int]:
        return {
            "outcome": outcome,
            "matches": self.matches,
            "frames": self.frames,
            "files": self.files,
            "bytes": self.bytes,
        }


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size)
    if data is None or len(data) != size:
        raise InputMalformed
    return data


def _frame_chunks(stream: BinaryIO, length: int) -> Iterator[bytes]:
    remaining = length
    while remaining:
        chunk = stream.read(min(CHUNK, remaining))
        if not chunk:
            raise InputMalformed
        remaining -= len(chunk)
        yield chunk


def count_frames(stream: BinaryIO, scanner: Scanner, counts: Counts) -> None:
    """Every frame on ``stream``; ``InputMalformed`` on a bad magic, kind or truncation."""
    if _read_exact(stream, len(MAGIC)) != MAGIC:
        raise InputMalformed
    while True:
        kind = stream.read(1)
        if not kind:
            return
        if kind not in KINDS:
            raise InputMalformed
        length = int.from_bytes(_read_exact(stream, 8), "big")
        matches, size = scanner.count(_frame_chunks(stream, length))
        counts.matches += matches
        counts.bytes += size
        if KINDS[kind] == "stream":
            counts.frames += 1
        else:
            counts.files += 1


def _file_chunks(path: str) -> Iterator[bytes]:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as handle:
        while chunk := handle.read(CHUNK):
            yield chunk


def _sqlite_dump(path: str) -> Iterator[bytes]:
    uri = "file:" + quote(path) + "?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True)
    try:
        for line in connection.iterdump():
            yield line.encode("utf-8", "surrogatepass") + b"\n"
    finally:
        connection.close()


def count_tree(root: str, scanner: Scanner, counts: Counts) -> None:
    """Every regular file under ``root``, read in place (symlinks are not followed)."""
    for directory, dirs, names in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(directory, name)
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) in counts.seen:
                continue
            counts.seen.add((info.st_dev, info.st_ino))
            matches, size = scanner.count(_file_chunks(path))
            counts.matches += matches
            counts.bytes += size
            counts.files += 1
            with open(path, "rb") as handle:
                is_sqlite = handle.read(len(SQLITE_HEADER)) == SQLITE_HEADER
            if is_sqlite:
                matches, _ = scanner.count(_sqlite_dump(path))
                counts.matches += matches


def classify(key: str | None) -> str | None:
    """The refusal outcome for ``key``, or ``None`` when it can be counted."""
    if key is None or not key.strip():
        return "credential_absent"
    if key.strip().startswith(CANARY_PREFIX):
        return "credential_is_canary"
    if len(key.strip()) < MIN_CHECKABLE:
        return "credential_too_short"
    return None


def count_all(
    key: str | None, stream: BinaryIO, roots: Iterable[str]
) -> tuple[str, dict[str, str | int]]:
    """The outcome and the result fields; the key is used only to build the scanner."""
    counts = Counts()
    refused = classify(key)
    if refused is not None or key is None:
        return refused or "credential_absent", counts.fields(refused or "credential_absent")
    scanner = Scanner(forms_of(key.strip()))
    try:
        count_frames(stream, scanner, counts)
    except InputMalformed:
        return "input_malformed", Counts().fields("input_malformed")
    for root in roots:
        count_tree(root, scanner, counts)
    return "counted", counts.fields("counted")


def _roots(argv: list[str]) -> list[str]:
    roots: list[str] = []
    data_dir: str | None = None
    it = iter(argv)
    for word in it:
        value = next(it, None)
        if value is None or not os.path.isabs(value):
            raise SystemExit(3)
        if word == "--data-dir" and data_dir is None:
            data_dir = value
        elif word == "--otlp-dir":
            roots.append(value)
        else:
            raise SystemExit(3)
    if data_dir is None:
        raise SystemExit(3)
    return [data_dir, *roots]


PREFLIGHT = "preflight"
PROGRAM = "prog_real_key_count"


def preflight() -> int:
    """Validate every line this program writes, and the frame parser, with no input at all."""
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink):
        for outcome in OUTCOMES:
            emit_result(COMMAND, Counts().fields(outcome))
    counts = Counts()
    count_frames(io.BytesIO(MAGIC), Scanner(forms_of("preflight-only-value")), counts)
    if sink.getvalue().count("\n") != len(OUTCOMES) or counts.frames or counts.files:
        return 3
    emit_result(PREFLIGHT, {"program": PROGRAM, "ok": True})
    return 0


def main(argv: list[str]) -> int:
    logging.disable(logging.CRITICAL)
    if argv == ["--preflight"]:
        return preflight()
    warnings.simplefilter("ignore")
    roots = _roots(argv)
    config = load_config(ConfigSources(environ=dict(os.environ)))
    key = config.credentials.get(CREDENTIAL)
    _, fields = count_all(key, sys.stdin.buffer, roots)
    del key
    emit_result(COMMAND, fields)
    return 0


if __name__ == "__main__":
    try:
        code = main(sys.argv[1:])
    except BaseException:  # noqa: BLE001 - fail closed: no line, no traceback
        code = 3
    sys.stdout.flush()
    os._exit(code)
