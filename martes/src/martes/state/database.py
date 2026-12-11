"""The SQLite metadata database (design T-5: SQLite in WAL mode in the data directory).

The engine is the only writer, behind the data-directory lock (``martes.state.lock``). One
``Database`` owns one connection. Transactions are explicit (``BEGIN IMMEDIATE``, with
savepoints when nested) so that a state transition and its audit row can commit together.

Components own their own tables: each declares a versioned schema and applies it through
``apply_schema``. A recorded version that differs from the code's version raises
``SchemaMismatch``; no migration code exists at M0 because no schema has a second version.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any, Final

from martes.obs import counter, get_logger
from martes.obs.context import is_snake_case
from martes.obs.records import format_ts
from martes.state.datadir import DataDirectory, ensure_private_file
from martes.state.errors import SchemaMismatch, StoreUnavailable

__all__ = ["Database"]

_STORE: Final = "metadata"
_BUSY_TIMEOUT_MS: Final = 5000
_PRAGMAS: Final = (
    "PRAGMA foreign_keys = ON",
    "PRAGMA synchronous = FULL",
    "PRAGMA secure_delete = ON",
    "PRAGMA trusted_schema = OFF",
    "PRAGMA cell_size_check = ON",
)
_SCHEMA_VERSIONS_DDL: Final = (
    "CREATE TABLE IF NOT EXISTS schema_versions ("
    " component TEXT PRIMARY KEY,"
    " version INTEGER NOT NULL CHECK (version >= 1),"
    " applied_at TEXT NOT NULL"
    ") STRICT"
)
_log = get_logger("martes.state")


class Database:
    """The open metadata database. Create it with ``Database.open``; close it when the run ends."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._conn = connection
        self._lock = threading.RLock()
        self._depth = 0
        self._closed = False

    @classmethod
    def open(cls, directory: DataDirectory) -> Database:
        """Open (creating, mode 0600) the database file and bootstrap it: WAL and the pragmas."""
        ensure_private_file(directory.db_path)
        try:
            conn = sqlite3.connect(
                directory.db_path,
                isolation_level=None,  # autocommit: transactions are explicit (see transaction)
                check_same_thread=False,  # guarded by Database's own lock
                timeout=_BUSY_TIMEOUT_MS / 1000,
            )
        except sqlite3.Error:
            raise StoreUnavailable(_STORE) from None
        try:
            conn.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()
            if mode is None or str(mode[0]).lower() != "wal":
                raise StoreUnavailable(_STORE)
            for pragma in _PRAGMAS:
                conn.execute(pragma)
            conn.execute(_SCHEMA_VERSIONS_DDL)
        except sqlite3.Error:
            conn.close()
            raise StoreUnavailable(_STORE) from None
        except StoreUnavailable:
            conn.close()
            raise
        counter("state_database_opened_count").add()
        return cls(conn)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """One transaction: commit on success, roll back on any exception.

        The outermost call takes the write lock at once (``BEGIN IMMEDIATE``); a nested call is
        a savepoint, so an inner failure rolls back only the inner work.
        """
        with self._lock:
            outer = self._depth == 0
            name = f"martes_sp_{self._depth}"
            self._conn.execute("BEGIN IMMEDIATE" if outer else f"SAVEPOINT {name}")
            self._depth += 1
            try:
                yield self._conn
            except BaseException:
                self._depth -= 1
                if outer:
                    self._conn.execute("ROLLBACK")
                else:
                    self._conn.execute(f"ROLLBACK TO {name}")
                    self._conn.execute(f"RELEASE {name}")
                raise
            else:
                self._depth -= 1
                self._conn.execute("COMMIT" if outer else f"RELEASE {name}")

    @contextmanager
    def foreign_keys_disabled(self) -> Iterator[None]:
        """Turn foreign-key enforcement off for the block; restore it in a ``finally``.

        ``state.migrations`` rebuilds a table other tables reference, and SQLite refuses
        ``DROP TABLE`` while any child row points at it. ``PRAGMA foreign_keys`` is a silent no-op
        inside a transaction, so this refuses if one is already open rather than leaving the
        caller to meet the constraint error mid-rebuild; the readback catches a transaction opened
        outside this object. Enforcement is restored to ON on every exit path, rollback included.
        """
        with self._lock:
            if self._depth > 0:
                raise RuntimeError("foreign keys cannot be toggled inside a transaction")
            self._conn.execute("PRAGMA foreign_keys = OFF")
            if self._conn.execute("PRAGMA foreign_keys").fetchone() != (0,):
                raise RuntimeError("foreign keys could not be disabled outside a transaction")
            try:
                yield
            finally:
                self._conn.execute("PRAGMA foreign_keys = ON")

    def query(self, sql: str, parameters: Sequence[Any] = ()) -> list[tuple[Any, ...]]:
        """Run one read statement (parameters bound, never interpolated) and return its rows."""
        with self._lock:
            return [tuple(row) for row in self._conn.execute(sql, tuple(parameters)).fetchall()]

    def apply_schema(self, component: str, version: int, statements: Sequence[str]) -> None:
        """Create a component's tables once and record its schema version.

        Idempotent for an equal recorded version; a different recorded version raises
        ``SchemaMismatch``. The statements are fixed DDL owned by the component, applied with
        the version row in one transaction.
        """
        if not is_snake_case(component) or version < 1:
            raise ValueError("a schema needs a snake_case component name and a version >= 1")
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT version FROM schema_versions WHERE component = ?", (component,)
            ).fetchone()
            if row is not None:
                if row[0] != version:
                    raise SchemaMismatch(component)
                return
            for statement in statements:
                conn.execute(statement)
            conn.execute(
                "INSERT INTO schema_versions (component, version, applied_at) VALUES (?, ?, ?)",
                (component, version, format_ts(time.time())),
            )
        _log.debug("state_schema_applied")
