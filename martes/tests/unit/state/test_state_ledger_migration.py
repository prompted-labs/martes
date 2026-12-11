"""The ledger's v1→v2 migration: every limb, the constraint set, and ``call_id`` continuity.

The v1 schema is rebuilt here as it shipped with S-06a (the code no longer carries it), so the
tests exercise the recorded-v1 half state a real data directory holds.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

import pytest

from martes.state import (
    Database,
    DataDirectory,
    SchemaMismatch,
    ensure_ledger,
    migrate_ledger,
    prepare_data_directory,
    read_llm_calls,
)

TS = "2026-11-27T10:00:00.000Z"
SHA = "a" * 64

_V1_DDL_TABLE: Final = """
    CREATE TABLE llm_call_ledger (
        call_id INTEGER PRIMARY KEY AUTOINCREMENT,
        started_at TEXT NOT NULL,
        run_id TEXT NOT NULL,
        role TEXT NOT NULL,
        call_kind TEXT NOT NULL CHECK (call_kind IN ('chat', 'embed')),
        model_tag TEXT NOT NULL,
        model_digest TEXT,
        output_mode TEXT NOT NULL
            CHECK (output_mode IN ('tool', 'prompted', 'native', 'embedding')),
        prompt_id TEXT,
        prompt_version TEXT,
        prompt_sha256 TEXT,
        input_tokens INTEGER CHECK (input_tokens IS NULL OR input_tokens >= 0),
        output_tokens INTEGER CHECK (output_tokens IS NULL OR output_tokens >= 0),
        duration_ms REAL NOT NULL CHECK (duration_ms >= 0),
        status TEXT NOT NULL CHECK (status IN ('ok', 'failed')),
        reason_code TEXT,
        CHECK ((call_kind = 'chat') = (output_mode <> 'embedding')),
        CHECK ((prompt_id IS NULL) = (prompt_version IS NULL)),
        CHECK ((prompt_id IS NULL) = (prompt_sha256 IS NULL)),
        CHECK ((call_kind = 'chat') = (prompt_id IS NOT NULL)),
        CHECK ((status = 'failed') = (reason_code IS NOT NULL))
    ) STRICT
    """
_V1_INSERT: Final = """
    INSERT INTO llm_call_ledger (
        call_id, started_at, run_id, role, call_kind, model_tag, output_mode, prompt_id,
        prompt_version, prompt_sha256, input_tokens, output_tokens, duration_ms, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

# The six table CHECKs the v2 schema must carry after any migration, whitespace-free.
_V2_CHECKS: Final = (
    "((prompt_idISNULL)=(prompt_versionISNULL))",
    "((prompt_idISNULL)=(prompt_sha256ISNULL))",
    "((status='failed')=(reason_codeISNOTNULL))",
    "((call_kind='embed')=(output_mode='embedding'))",
    "((call_kind='decision')=(output_mode='decision'))",
    "((call_kindIN('chat','decision'))=(prompt_idISNOTNULL))",
)


def _v1_chat_row(call_id: int) -> tuple[Any, ...]:
    return (call_id, TS, "run1", "martes", "chat", "deepseek-v4.1-flash:cloud", "tool",
            "martes.prompt.write_up", "0.1.0", SHA, 120, 40, 812.5, "ok")  # fmt: skip


def _build_v1(database: Database) -> None:
    """A data directory as a pre-S-84 engine left it: a recorded v1 and a v1 table."""
    with database.transaction() as conn:
        conn.execute(_V1_DDL_TABLE)
        conn.execute("CREATE INDEX llm_call_ledger_run ON llm_call_ledger (run_id, call_id)")
        conn.execute(
            "INSERT INTO schema_versions (component, version, applied_at)"
            " VALUES ('llm_call_ledger', 1, ?)",
            (TS,),
        )
        conn.execute(_V1_INSERT, _v1_chat_row(1))
        conn.execute(_V1_INSERT, _v1_chat_row(2))
        conn.execute(_V1_INSERT, _v1_chat_row(7))


@pytest.fixture
def directory(tmp_path: Path) -> DataDirectory:
    return prepare_data_directory(tmp_path / "data")


@pytest.fixture
def database(directory: DataDirectory) -> Iterator[Database]:
    db = Database.open(directory)
    try:
        yield db
    finally:
        db.close()


def _table_sql(database: Database) -> str:
    """The stored CREATE's body, whitespace-free: a fresh build's and a renamed one's compare.

    ``ALTER TABLE RENAME`` rewrites the stored statement's header with a quoted table name, so
    the body from the columns on is what the constraint set lives in.
    """
    rows = database.query("SELECT sql FROM sqlite_master WHERE name = 'llm_call_ledger'")
    assert len(rows) == 1
    sql = str(rows[0][0])
    return "".join(sql[sql.index("(") :].split())


def test_a_v1_database_migrates_once(database: Database, tmp_path: Path) -> None:
    _build_v1(database)
    ensure_ledger(database)
    assert database.query(
        "SELECT version FROM schema_versions WHERE component = 'llm_call_ledger'"
    ) == [(2,)]  # fmt: skip
    # F-new3: the migrated table's stored SQL equals exactly what a fresh v2 build stores.
    fresh = Database.open(prepare_data_directory(tmp_path / "fresh"))
    try:
        ensure_ledger(fresh)
        assert _table_sql(database) == _table_sql(fresh)
    finally:
        fresh.close()
    table_sql = _table_sql(database)
    assert all(check in table_sql for check in _V2_CHECKS)  # every v1 CHECK carried or widened
    assert "STRICT" in table_sql
    assert database.query("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name") == [
        ("llm_call_ledger",),
        ("schema_versions",),
        ("sqlite_sequence",),
    ]
    # The id set survives, gap included; the next insert takes MAX + 1, no collision.
    assert [r.call_id for r in read_llm_calls(database)] == [1, 2, 7]
    with database.transaction() as conn:
        cursor = conn.execute(
            "INSERT INTO llm_call_ledger (started_at, run_id, role, call_kind, model_tag,"
            " output_mode, prompt_id, prompt_version, prompt_sha256, input_tokens,"
            " output_tokens, duration_ms, status) VALUES (?, 'run1', 'classifier', 'decision',"
            " 'qwen3:4b', 'decision', 'p', '1', ?, 9, NULL, 1.0, 'ok')",
            (TS, SHA),
        )
        assert cursor.lastrowid == 8
    # The migration runs once: on the recorded v2 it is a no-op.
    after = _table_sql(database)
    migrate_ledger(database)
    assert _table_sql(database) == after


def test_a_v2_database_is_a_no_op(database: Database) -> None:
    ensure_ledger(database)
    before = _table_sql(database)
    migrate_ledger(database)
    ensure_ledger(database)
    assert _table_sql(database) == before


def test_a_fresh_directory_records_v2(database: Database) -> None:
    migrate_ledger(database)  # no version row and no table: a no-op
    ensure_ledger(database)
    assert database.query(
        "SELECT version FROM schema_versions WHERE component = 'llm_call_ledger'"
    ) == [(2,)]  # fmt: skip


def test_a_table_without_a_version_row_is_refused(database: Database) -> None:
    with database.transaction() as conn:
        conn.execute(_V1_DDL_TABLE)
    with pytest.raises(SchemaMismatch):
        migrate_ledger(database)


def test_a_recorded_version_without_a_table_is_refused(database: Database) -> None:
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO schema_versions (component, version, applied_at)"
            " VALUES ('llm_call_ledger', 1, ?)",
            (TS,),
        )
    with pytest.raises(SchemaMismatch):
        migrate_ledger(database)


def test_an_unknown_future_version_is_refused(database: Database) -> None:
    with database.transaction() as conn:
        conn.execute(_V1_DDL_TABLE)
        conn.execute(
            "INSERT INTO schema_versions (component, version, applied_at)"
            " VALUES ('llm_call_ledger', 3, ?)",
            (TS,),
        )
    with pytest.raises(SchemaMismatch):
        migrate_ledger(database)


def test_the_migration_leaves_other_components_alone(database: Database) -> None:
    database.apply_schema("probe", 1, ("CREATE TABLE probe (x INTEGER) STRICT",))
    with database.transaction() as conn:
        conn.execute("INSERT INTO probe (x) VALUES (7)")
    _build_v1(database)
    ensure_ledger(database)
    assert database.query("SELECT x FROM probe") == [(7,)]
    assert database.query("SELECT component, version FROM schema_versions ORDER BY component") == [
        ("llm_call_ledger", 2),
        ("probe", 1),
    ]
