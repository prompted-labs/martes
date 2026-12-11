"""The evidence and snapshot tables (DoD 5 (d)): run-scoped ids, no body column, append-only."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts import EvidenceRecord
from martes.state import (
    EVIDENCE_COLUMNS,
    Database,
    RunStart,
    SchemaMismatch,
    SnapshotRow,
    StoredEvidence,
    ensure_evidence_schema,
    insert_evidence,
    insert_snapshot,
    prepare_data_directory,
    read_evidence_by_ids,
    read_evidence_for_run,
    read_snapshot_members,
    read_snapshot_row,
    start_run,
)

TS = "2026-11-29T10:00:00.000Z"
SHA = "c" * 64


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_evidence_schema(db)
    try:
        yield db
    finally:
        db.close()


def run(db: Database, run_id: str) -> None:
    start_run(
        db,
        RunStart(
            run_id=run_id,
            mode="triage",
            started_at=TS,
            request_byte_length=10,
            request_keyed_hash="a" * 64,
            key_id="b" * 16,
        ),
    )


def stored(evidence_id: str, run_id: str, **over: Any) -> StoredEvidence:
    fields: dict[str, Any] = {
        "evidence_id": evidence_id,
        "kind": "property",
        "provider": "materials_project",
        "source_record_id": "mp-149",
        "formula": "Si",
        "property": "band_gap",
        "value": 1.17,
        "unit": "eV",
        "database_version": "2026.09.28",
        "source_url": "https://next-gen.materialsproject.org/materials/mp-149",
        "retrieved_at": "2026-11-29T10:00:00Z",
        "content_hash": "d" * 64,
    }
    return StoredEvidence(
        record=EvidenceRecord(**{**fields, **over}),
        fetch_run_id=run_id,
        anchor="band_gap",
        body_sha256=SHA,
    )


def test_the_evidence_columns_are_the_design_fields_and_hold_no_body(database: Database) -> None:
    columns = [row[1] for row in database.query("PRAGMA table_info(evidence_record)")]
    assert tuple(columns) == EVIDENCE_COLUMNS
    # C-07: source, anchor, retrieval time, version, fetch_run_id, body sha256, normalised fields
    assert {
        "provider",
        "source_record_id",
        "anchor",
        "retrieved_at",
        "database_version",
        "fetch_run_id",
        "body_sha256",
        "formula",
        "property",
        "value",
        "unit",
    } <= set(columns)
    assert not {"body", "raw", "response", "payload", "text", "request"} & set(columns)


def test_every_row_carries_its_fetch_run_id_and_reads_back(database: Database) -> None:
    run(database, "run1")
    run(database, "run2")
    one = stored("db:materials_project:0000000000000001", "run1")
    two = stored(
        "db:materials_project:0000000000000002",
        "run2",
        kind="composition",
        property=None,
        value=None,
        unit=None,
    )
    assert insert_evidence(database, [one, two]) == 2
    assert read_evidence_for_run(database, "run1") == [one]
    assert read_evidence_for_run(database, "run2") == [two]
    assert read_evidence_for_run(database, "run3") == []
    assert read_evidence_by_ids(
        database, [two.record.evidence_id, "db:nope:1", one.record.evidence_id]
    ) == [
        one,
        two,
    ]
    # the stored value is the unit-bearing number, and a composition row stores no value
    rows = database.query(
        "SELECT kind, value, unit, property FROM evidence_record ORDER BY evidence_id"
    )
    assert rows == [("property", 1.17, "eV", "band_gap"), ("composition", None, None, None)]


def test_a_row_needs_a_real_run_and_a_db_id(database: Database) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        insert_evidence(database, [stored("db:materials_project:0000000000000001", "ghost")])
    run(database, "run1")
    with pytest.raises(ValidationError):
        stored("mp-149", "run1")
    with pytest.raises(ValidationError):
        StoredEvidence(
            record=stored("db:x:1", "run1").record,
            fetch_run_id="Run 1",
            anchor="band_gap",
            body_sha256=SHA,
        )
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(
            "INSERT INTO evidence_record (evidence_id, fetch_run_id, kind, provider,"
            " source_record_id, anchor, formula, source_url, retrieved_at, body_sha256,"
            " content_hash) VALUES ('mp-149', 'run1', 'composition', 'p', 'r', 'a', 'Si',"
            " 'https://x.org/', 't', ?, ?)",
            (SHA, SHA),
        )


def test_a_duplicate_id_rolls_the_whole_batch_back(database: Database) -> None:
    run(database, "run1")
    first = stored("db:materials_project:0000000000000001", "run1")
    second = stored("db:materials_project:0000000000000002", "run1")
    insert_evidence(database, [first])
    with pytest.raises(sqlite3.IntegrityError):
        insert_evidence(database, [second, first])
    assert read_evidence_for_run(database, "run1") == [first]


def test_the_tables_are_append_only(database: Database) -> None:
    run(database, "run1")
    row = stored("db:materials_project:0000000000000001", "run1")
    insert_evidence(database, [row])
    insert_snapshot(
        database,
        SnapshotRow(snapshot_id="e" * 64, registry_version="1.0.0", frozen_at=TS, member_count=1),
        [row.record.evidence_id],
    )
    for statement in (
        "UPDATE evidence_record SET value = 9.9",
        "DELETE FROM evidence_record",
        "UPDATE evidence_snapshot SET registry_version = '2.0.0'",
        "DELETE FROM evidence_snapshot",
        "UPDATE evidence_snapshot_member SET evidence_id = 'db:x'",
        "DELETE FROM evidence_snapshot_member",
    ):
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            conn.execute(statement)
    assert read_evidence_for_run(database, "run1") == [row]


def test_a_snapshot_is_stored_once_with_its_members(database: Database) -> None:
    run(database, "run1")
    rows = [stored(f"db:materials_project:000000000000000{n}", "run1") for n in (1, 2)]
    insert_evidence(database, rows)
    header = SnapshotRow(
        snapshot_id="f" * 64, registry_version="1.0.0", frozen_at=TS, member_count=2
    )
    ids = [r.record.evidence_id for r in rows]
    assert insert_snapshot(database, header, ids) is True
    assert insert_snapshot(database, header, ids) is False
    assert read_snapshot_row(database, "f" * 64) == header
    assert read_snapshot_members(database, "f" * 64) == ids
    assert read_snapshot_row(database, "0" * 64) is None
    with pytest.raises(ValueError):
        insert_snapshot(
            database,
            SnapshotRow(
                snapshot_id="9" * 64, registry_version="1.0.0", frozen_at=TS, member_count=5
            ),
            ids,
        )
    with pytest.raises(sqlite3.IntegrityError):
        insert_snapshot(
            database,
            SnapshotRow(
                snapshot_id="8" * 64, registry_version="1.0.0", frozen_at=TS, member_count=1
            ),
            ["db:unknown:member"],
        )
    assert read_snapshot_row(database, "8" * 64) is None  # rolled back


def test_the_schema_is_versioned(database: Database) -> None:
    ensure_evidence_schema(database)
    assert database.query(
        "SELECT component, version FROM schema_versions WHERE component IN ('evidence', 'runs')"
        " ORDER BY component"
    ) == [("evidence", 2), ("runs", 2)]  # S-96: runs v2 admits the ingest mode
    with pytest.raises(SchemaMismatch):
        database.apply_schema("evidence", 1, ())


def test_the_space_group_round_trips_and_is_checked_by_the_table(database: Database) -> None:
    run(database, "run1")
    known = stored("db:materials_project:0000000000000001", "run1", space_group=221)
    unknown = stored("db:materials_project:0000000000000002", "run1")
    insert_evidence(database, [known, unknown])
    assert [r.record.space_group for r in read_evidence_for_run(database, "run1")] == [221, None]
    assert database.query("SELECT space_group FROM evidence_record ORDER BY evidence_id") == [
        (221,),
        (None,),
    ]
    for bad in (0, 231):
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            conn.execute(
                "INSERT INTO evidence_record (evidence_id, fetch_run_id, kind, provider,"
                " source_record_id, anchor, formula, space_group, source_url, retrieved_at,"
                " body_sha256, content_hash) VALUES ('db:x:9', 'run1', 'composition', 'p', 'r',"
                " 'a', 'Si', ?, 'https://x.org/', 't', ?, ?)",
                (bad, SHA, SHA),
            )
