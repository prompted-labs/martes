"""The evidence snapshot (plan S-43): hash of sorted pairs plus the registry version."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from martes.contracts import EvidenceRecord
from martes.evidence import (
    SNAPSHOT_LABEL,
    EvidenceSnapshot,
    SnapshotMismatch,
    compute_snapshot_id,
    foreign_citations,
    freeze_snapshot,
    load_snapshot,
)
from martes.registry import package_registry
from martes.state import (
    Database,
    RunStart,
    StoredEvidence,
    ensure_evidence_schema,
    insert_evidence,
    prepare_data_directory,
    read_snapshot_members,
    start_run,
)

TS = "2026-11-29T10:00:00.000Z"


def open_database(path: Path) -> Database:
    db = Database.open(prepare_data_directory(path))
    ensure_evidence_schema(db)
    return db


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = open_database(tmp_path / "data")
    try:
        yield db
    finally:
        db.close()


def start(db: Database, run_id: str) -> None:
    start_run(
        db,
        RunStart(
            run_id=run_id,
            mode="triage",
            started_at=TS,
            request_byte_length=9,
            request_keyed_hash="a" * 64,
            key_id="b" * 16,
        ),
    )


def row(n: int, run_id: str, value: float = 1.0) -> StoredEvidence:
    fields: dict[str, Any] = {
        "evidence_id": f"db:materials_project:{n:016x}",
        "kind": "property",
        "provider": "materials_project",
        "source_record_id": f"mp-{n}",
        "formula": "Si",
        "property": "band_gap",
        "value": value,
        "unit": "eV",
        "database_version": "2026.09.28",
        "source_url": f"https://next-gen.materialsproject.org/materials/mp-{n}",
        "retrieved_at": "2026-11-29T10:00:00Z",
        "content_hash": hashlib.sha256(f"{n}:{value}".encode()).hexdigest(),
    }
    return StoredEvidence(
        record=EvidenceRecord(**fields),
        fetch_run_id=run_id,
        anchor="band_gap",
        body_sha256="c" * 64,
    )


def test_the_id_is_the_hash_of_the_sorted_pairs_and_the_registry_version() -> None:
    pairs = [("db:b:2", "2" * 64), ("db:a:1", "1" * 64)]
    expected = hashlib.sha256(
        json.dumps(
            {
                "label": SNAPSHOT_LABEL,
                "evidence": [["db:a:1", "1" * 64], ["db:b:2", "2" * 64]],
                "registry_version": "1.0.0",
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    assert compute_snapshot_id(pairs, "1.0.0") == expected
    assert compute_snapshot_id(reversed(pairs), "1.0.0") == expected  # order does not matter
    assert compute_snapshot_id(pairs, "1.0.1") != expected
    assert compute_snapshot_id([*pairs, ("db:c:3", "3" * 64)], "1.0.0") != expected
    assert compute_snapshot_id([("db:a:1", "9" * 64), pairs[0]][1:], "1.0.0") != expected
    assert compute_snapshot_id([], "1.0.0") == compute_snapshot_id([], "1.0.0")
    with pytest.raises(ValueError):
        compute_snapshot_id([("db:a:1", "1" * 64), ("db:a:1", "2" * 64)], "1.0.0")


def test_freezing_stores_the_snapshot_and_loading_verifies_it(database: Database) -> None:
    start(database, "run1")
    rows = [row(2, "run1"), row(1, "run1")]
    insert_evidence(database, rows)
    snapshot = freeze_snapshot(database, run_id="run1", frozen_at=TS)
    assert isinstance(snapshot, EvidenceSnapshot)
    assert snapshot.registry_version == package_registry().registry_version
    assert [r.record.evidence_id for r in snapshot.records] == sorted(
        r.record.evidence_id for r in rows
    )
    assert snapshot.snapshot_id == compute_snapshot_id(
        ((r.record.evidence_id, r.record.content_hash) for r in rows), snapshot.registry_version
    )
    assert read_snapshot_members(database, snapshot.snapshot_id) == [
        r.record.evidence_id for r in snapshot.records
    ]
    assert load_snapshot(database, snapshot.snapshot_id) == snapshot
    assert freeze_snapshot(database, run_id="run1") == snapshot  # idempotent, same id
    assert database.query("SELECT count(*) FROM evidence_snapshot") == [(1,)]
    with pytest.raises(SnapshotMismatch):
        load_snapshot(database, "0" * 64)


def test_equal_evidence_in_two_databases_freezes_to_one_id(tmp_path: Path) -> None:
    ids = []
    for name in ("one", "two"):
        db = open_database(tmp_path / name)
        try:
            start(db, "run1")
            insert_evidence(db, [row(1, "run1"), row(2, "run1")])
            ids.append(freeze_snapshot(db, run_id="run1").snapshot_id)
        finally:
            db.close()
    assert ids[0] == ids[1]


def test_a_changed_observation_or_registry_version_changes_the_id(database: Database) -> None:
    start(database, "run1")
    start(database, "run2")
    insert_evidence(database, [row(1, "run1")])
    insert_evidence(database, [row(2, "run2", value=2.0)])
    first = freeze_snapshot(database, run_id="run1")
    other = freeze_snapshot(database, run_id="run2")
    assert first.snapshot_id != other.snapshot_id
    bumped = freeze_snapshot(database, run_id="run1", registry_version="1.0.1")
    assert bumped.snapshot_id != first.snapshot_id
    assert load_snapshot(database, bumped.snapshot_id).registry_version == "1.0.1"


def test_a_snapshot_with_no_rows_is_a_snapshot(database: Database) -> None:
    start(database, "run1")
    snapshot = freeze_snapshot(database, run_id="run1")
    assert snapshot.records == ()
    assert load_snapshot(database, snapshot.snapshot_id) == snapshot


def test_a_database_edited_outside_the_engine_fails_the_load(database: Database) -> None:
    start(database, "run1")
    insert_evidence(database, [row(1, "run1")])
    snapshot = freeze_snapshot(database, run_id="run1")
    with database.transaction() as conn:  # an editor who drops the append-only trigger first
        conn.execute("DROP TRIGGER evidence_record_no_update")
        conn.execute("UPDATE evidence_record SET content_hash = ?", ("f" * 64,))
    with pytest.raises(SnapshotMismatch) as exc:
        load_snapshot(database, snapshot.snapshot_id)
    assert exc.value.reason_code == "snapshot_mismatch"


def test_foreign_citations_are_the_ids_another_run_fetched(database: Database) -> None:
    start(database, "run1")
    start(database, "run2")
    mine, theirs = row(1, "run1"), row(2, "run2")
    insert_evidence(database, [mine, theirs])
    cited = [mine.record.evidence_id, theirs.record.evidence_id, "db:materials_project:unknown"]
    assert foreign_citations(database, "run1", cited) == sorted(cited[1:])
    assert foreign_citations(database, "run2", cited) == sorted([cited[0], cited[2]])
    assert foreign_citations(database, "run1", [mine.record.evidence_id]) == []
    assert foreign_citations(database, "run1", []) == []
