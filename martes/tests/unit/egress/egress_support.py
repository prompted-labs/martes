"""Shared helpers for the C-04 egress tests (S-05).

``CaptureListener`` is a loopback capture listener (plan A1): bound to 127.0.0.1 on an ephemeral
port inside the test process, it records the bytes it receives and closes the connection. It
never sends a byte back, so no service response is synthesised; an admitted request therefore
ends in ``DependencyUnavailable``, and a refused one never reaches it at all.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import TracebackType
from typing import Any

from martes.audit import AuditWriter, read_key_file, read_rows
from martes.state import Database

RUN_ID = "egresstest1"
_READ_TIMEOUT = 2.0


class CaptureListener:
    """Records every byte received on 127.0.0.1:<ephemeral>; answers nothing."""

    def __init__(self) -> None:
        self.connections = 0
        self.received = bytearray()
        self.port = 0
        self._server: asyncio.Server | None = None

    async def __aenter__(self) -> CaptureListener:
        self._server = await asyncio.start_server(self._handle, host="127.0.0.1", port=0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _READ_TIMEOUT)
            self.received += head
            length = 0
            for line in head.split(b"\r\n"):
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"content-length":
                    length = int(value.strip())
            if length:
                self.received += await asyncio.wait_for(reader.readexactly(length), _READ_TIMEOUT)
        except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()

    @property
    def text(self) -> str:
        return self.received.decode("latin-1")


_AUDIT_KEY_FILES: dict[int, tuple[Path, Path]] = {}


def audit_writer(database: Database, key_file: Path, data_dir: Path) -> AuditWriter:
    """A writer under a per-test key file, generated at first use (never a real key)."""
    _AUDIT_KEY_FILES[id(database)] = (key_file, data_dir)
    return AuditWriter.from_key_file(database, key_file, data_dir=data_dir)


def chain_rows(database: Database, **filters: Any) -> list[Any]:
    """The audit rows in chain order under the test's key file (the chain is verified first)."""
    key_file, data_dir = _AUDIT_KEY_FILES[id(database)]
    return read_rows(database, read_key_file(key_file, data_dir=data_dir), **filters)


def denials(database: Database) -> list[dict[str, object]]:
    """The ``egress_denied`` rows' fields, in chain order (the chain is verified first)."""
    return [dict(row.fields) for row in chain_rows(database, kind="egress_denied")]
