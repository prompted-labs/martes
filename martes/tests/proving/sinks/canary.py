"""The exact-value canary scanner (G1 DoD 1; CP-D1 item 6; CP-D0 C5; plan S-12b).

``CanarySet`` holds every canary of a proving run: the credential canaries of the run's
``CanaryEnvironment`` (the G1 credential set plus ``LOGFIRE_API_KEY``) and the request-text
canary of the ``canary.request_text`` fixture (its ``CANARY-`` token, and its whole text in raw
and JSON-escaped form). Values stay in memory; ``repr`` shows only how many there are.

The scanner counts exact byte occurrences. A file is read in chunks with an overlap, so a value
split across two reads is still found. A SQLite database is also scanned **logically**: the
database and its ``-wal``/``-shm`` files are copied to a private temporary directory and every
table is dumped and scanned (``<path>#logical``), so a value stored in overflow pages, or only in
the WAL, is not missed by the raw scan.

**Reports carry a sink path and a match count only** (C5): never the matched bytes, never which
canary matched, never surrounding text.
"""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Final

from capture.scrub import forms_of
from martes.fixtures.loader import package_fixture_manifest
from proving.runner.canary_env import REQUEST_TEXT_CANARY_ID, CanaryEnvironment, request_text_canary

__all__ = ["CHUNK_BYTES", "SQLITE_HEADER", "CanarySet", "is_sqlite"]

CHUNK_BYTES: Final = 1 << 20
SQLITE_HEADER: Final = b"SQLite format 3\x00"


def is_sqlite(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(len(SQLITE_HEADER)) == SQLITE_HEADER
    except OSError:
        return False


class CanarySet:
    """The exact byte forms of every canary of one run."""

    __slots__ = ("_forms",)

    def __init__(self, values: Iterable[str]) -> None:
        forms: set[bytes] = set()
        for value in values:
            if not isinstance(value, str) or len(value) < 8:
                raise ValueError("a canary is a string of at least 8 characters")
            forms |= forms_of(value)
        if not forms:
            raise ValueError("a canary set holds at least one canary")
        self._forms: frozenset[bytes] = frozenset(forms)

    @classmethod
    def for_run(cls, canary: CanaryEnvironment, *, request_text: bool = True) -> CanarySet:
        values = [value for _name, value in canary.items()]
        if request_text:
            values.append(request_text_canary())
            values.append(package_fixture_manifest().load(REQUEST_TEXT_CANARY_ID).text().strip())
        return cls(values)

    def __repr__(self) -> str:
        return f"CanarySet(forms={len(self._forms)})"

    # ------------------------------------------------------------------ counting

    def count_chunks(self, chunks: Iterable[bytes]) -> int:
        keep = max(len(f) for f in self._forms) - 1
        tail = b""
        total = 0
        for chunk in chunks:
            buf = tail + chunk
            for form in self._forms:
                start = 0
                while (i := buf.find(form, start)) != -1:
                    if i + len(form) > len(tail):
                        total += 1
                    start = i + 1
            tail = buf[-keep:] if keep else b""
        return total

    def count_bytes(self, data: bytes) -> int:
        return self.count_chunks([data])

    def count_file(self, path: Path) -> int:
        def chunks() -> Iterator[bytes]:
            with path.open("rb") as handle:
                while chunk := handle.read(CHUNK_BYTES):
                    yield chunk

        return self.count_chunks(chunks())

    def count_sqlite_logical(self, path: Path) -> int:
        """Matches in a logical dump of the database at ``path`` (with its WAL), on a copy."""
        with tempfile.TemporaryDirectory(prefix="martes-sinkscan-") as scratch:
            copy = Path(scratch) / "copy.sqlite3"
            shutil.copyfile(path, copy)
            for suffix in ("-wal", "-shm"):
                side = path.with_name(path.name + suffix)
                if side.is_file():
                    shutil.copyfile(side, copy.with_name(copy.name + suffix))
            conn = sqlite3.connect(copy)
            try:
                lines = (line.encode("utf-8") + b"\n" for line in conn.iterdump())
                return self.count_chunks(lines)
            finally:
                conn.close()
