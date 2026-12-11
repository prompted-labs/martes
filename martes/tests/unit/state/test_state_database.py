"""The SQLite database: WAL bootstrap, private files, transactions, versioned schemas."""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from martes.state import Database, DataDirectory, SchemaMismatch, prepare_data_directory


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


def test_open_bootstraps_wal_with_a_private_database_file(
    directory: DataDirectory, database: Database
) -> None:
    assert database.query("PRAGMA journal_mode") == [("wal",)]
    assert database.query("PRAGMA foreign_keys") == [(1,)]
    assert database.query("PRAGMA synchronous") == [(2,)]  # FULL
    assert database.query("PRAGMA secure_delete") == [(1,)]
    assert stat.S_IMODE(os.stat(directory.db_path).st_mode) == 0o600
    database.apply_schema("probe", 1, ("CREATE TABLE probe (x INTEGER) STRICT",))
    with database.transaction() as conn:
        conn.execute("INSERT INTO probe (x) VALUES (1)")
    for sidecar in ("-wal", "-shm"):
        path = directory.db_path.with_name(directory.db_path.name + sidecar)
        assert path.exists()
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_reopening_keeps_the_data_and_the_mode(directory: DataDirectory) -> None:
    first = Database.open(directory)
    first.apply_schema("probe", 1, ("CREATE TABLE probe (x INTEGER) STRICT",))
    with first.transaction() as conn:
        conn.execute("INSERT INTO probe (x) VALUES (7)")
    first.close()
    second = Database.open(directory)
    try:
        assert second.query("SELECT x FROM probe") == [(7,)]
        assert second.query("PRAGMA journal_mode") == [("wal",)]
    finally:
        second.close()


def test_a_transaction_commits_or_rolls_back_as_one(database: Database) -> None:
    database.apply_schema("probe", 1, ("CREATE TABLE probe (x INTEGER) STRICT",))
    with database.transaction() as conn:
        conn.execute("INSERT INTO probe (x) VALUES (1)")
        conn.execute("INSERT INTO probe (x) VALUES (2)")
    with pytest.raises(RuntimeError, match="boom"), database.transaction() as conn:
        conn.execute("INSERT INTO probe (x) VALUES (3)")
        raise RuntimeError("boom")
    assert database.query("SELECT x FROM probe ORDER BY x") == [(1,), (2,)]


def test_a_nested_transaction_is_a_savepoint(database: Database) -> None:
    database.apply_schema("probe", 1, ("CREATE TABLE probe (x INTEGER) STRICT",))
    with database.transaction() as outer:
        outer.execute("INSERT INTO probe (x) VALUES (1)")
        with pytest.raises(RuntimeError), database.transaction() as inner:
            inner.execute("INSERT INTO probe (x) VALUES (2)")
            raise RuntimeError
        with database.transaction() as inner:
            inner.execute("INSERT INTO probe (x) VALUES (3)")
    assert database.query("SELECT x FROM probe ORDER BY x") == [(1,), (3,)]

    with pytest.raises(RuntimeError), database.transaction() as outer:
        outer.execute("INSERT INTO probe (x) VALUES (4)")
        with database.transaction() as inner:
            inner.execute("INSERT INTO probe (x) VALUES (5)")
        raise RuntimeError
    assert database.query("SELECT x FROM probe ORDER BY x") == [(1,), (3,)]


def test_foreign_keys_disabled_restores_enforcement(database: Database) -> None:
    assert database.query("PRAGMA foreign_keys") == [(1,)]
    with database.foreign_keys_disabled():
        assert database.query("PRAGMA foreign_keys") == [(0,)]
    assert database.query("PRAGMA foreign_keys") == [(1,)]


def test_foreign_keys_disabled_restores_enforcement_on_exception(database: Database) -> None:
    with pytest.raises(RuntimeError, match="boom"), database.foreign_keys_disabled():
        assert database.query("PRAGMA foreign_keys") == [(0,)]
        raise RuntimeError("boom")
    assert database.query("PRAGMA foreign_keys") == [(1,)]


def test_foreign_keys_disabled_refuses_inside_a_transaction(database: Database) -> None:
    with database.transaction() as conn:
        with pytest.raises(RuntimeError, match="inside a transaction"):
            with database.foreign_keys_disabled():
                pass
        # The refused toggle never changed the in-transaction pragma.
        assert conn.execute("PRAGMA foreign_keys").fetchone() == (1,)
    assert database.query("PRAGMA foreign_keys") == [(1,)]


def test_apply_schema_is_idempotent_for_the_same_version(database: Database) -> None:
    ddl = ("CREATE TABLE probe (x INTEGER) STRICT",)
    database.apply_schema("probe", 1, ddl)
    database.apply_schema("probe", 1, ddl)  # would raise "table already exists" if re-run
    assert database.query("SELECT component, version FROM schema_versions") == [("probe", 1)]


def test_apply_schema_refuses_a_different_recorded_version(database: Database) -> None:
    database.apply_schema("probe", 1, ("CREATE TABLE probe (x INTEGER) STRICT",))
    with pytest.raises(SchemaMismatch) as excinfo:
        database.apply_schema("probe", 2, ("CREATE TABLE probe_two (x INTEGER) STRICT",))
    assert excinfo.value.reason_code == "schema_version_mismatch"
    assert database.query("SELECT name FROM sqlite_master WHERE name = 'probe_two'") == []


def test_a_failing_schema_leaves_no_partial_tables_and_no_version_row(
    database: Database,
) -> None:
    with pytest.raises(sqlite3.OperationalError):
        database.apply_schema(
            "probe",
            1,
            ("CREATE TABLE first_table (x INTEGER) STRICT", "CREATE TABLE broken ("),
        )
    assert database.query("SELECT name FROM sqlite_master WHERE name = 'first_table'") == []
    assert database.query("SELECT * FROM schema_versions") == []


def test_apply_schema_validates_its_arguments(database: Database) -> None:
    with pytest.raises(ValueError, match="snake_case"):
        database.apply_schema("Not Snake", 1, ())
    with pytest.raises(ValueError, match="version"):
        database.apply_schema("probe", 0, ())


def test_query_binds_parameters_instead_of_interpolating(database: Database) -> None:
    database.apply_schema("probe", 1, ("CREATE TABLE probe (x TEXT) STRICT",))
    with database.transaction() as conn:
        conn.execute("INSERT INTO probe (x) VALUES (?)", ("a'; DROP TABLE probe; --",))
    assert database.query("SELECT x FROM probe WHERE x = ?", ("a'; DROP TABLE probe; --",)) == [
        ("a'; DROP TABLE probe; --",)
    ]
    assert database.query("SELECT count(*) FROM probe") == [(1,)]


def test_close_is_idempotent(directory: DataDirectory) -> None:
    db = Database.open(directory)
    db.close()
    db.close()
