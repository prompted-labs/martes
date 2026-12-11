"""The snapshot with paper members: ids and hashes stored, set-scoped, order-free, verified.

Every test opens a real SQLite database under ``tmp_path``. Paper items are stored in
``snapshot_paper_member`` as ``(snapshot_id, evidence_id, publication_id, content_hash)`` and
nothing else; the snapshot id covers them and the published-set id.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from martes.contracts import EvidenceRecord
from martes.contracts.paper_evidence import PaperEvidence
from martes.contracts.publish import Publication
from martes.evidence import SnapshotMismatch
from martes.evidence.snapshot import (
    SNAPSHOT_LABEL,
    PaperMember,
    compute_snapshot_id,
    freeze_snapshot,
    load_snapshot,
)
from martes.fusion.published_set import resolve_published_set
from martes.registry import package_registry
from martes.state import (
    Database,
    RunStart,
    StoredEvidence,
    ensure_evidence_schema,
    insert_evidence,
    prepare_data_directory,
    start_run,
)
from martes.state.fusion_schema import SNAPSHOT_PAPER_MEMBER_COLUMNS, ensure_fusion_schema
from martes.state.publication_schema import write_publication
from martes.state.retraction_schema import ensure_retraction_schema

TS = "2026-12-07T10:00:00Z"
FROZEN_AT = "2026-12-07T10:00:00.000Z"
VERSION = "1.0.0"
SET_A = "a" * 64
SET_B = "b" * 64
DOI = "10.1234/unique-doi-marker"
CLAIM_VALUE = 3.2171


def sha(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory((tmp_path / "data").resolve()))
    ensure_evidence_schema(db)
    try:
        yield db
    finally:
        db.close()


def start(db: Database, run_id: str = "run1") -> None:
    start_run(
        db,
        RunStart(
            run_id=run_id,
            mode="ask",
            started_at="2026-12-07T10:00:00.000Z",
            request_byte_length=9,
            request_keyed_hash="a" * 64,
            key_id="b" * 16,
        ),
    )


def db_row(n: int, run_id: str = "run1") -> StoredEvidence:
    return StoredEvidence(
        record=EvidenceRecord(
            evidence_id=f"db:materials_project:{n:016x}",
            kind="property",
            provider="materials_project",
            source_record_id=f"mp-{n}",
            formula="Si",
            property="band_gap",
            value=1.0,
            unit="eV",
            database_version="2026.09.28",
            source_url=f"https://next-gen.materialsproject.org/materials/mp-{n}",
            retrieved_at="2026-11-29T10:00:00Z",
            content_hash=sha(f"db{n}"),
        ),
        fetch_run_id=run_id,
        anchor="band_gap",
        body_sha256="c" * 64,
    )


def paper(
    n: int, *, publication: int = 1, kind: str = "claim", content: str | None = None
) -> PaperEvidence:
    fields: dict[str, Any] = {
        "evidence_id": f"{'clm' if kind == 'claim' else 'val'}_{n:032x}",
        "kind": kind,
        "publication_id": f"pub_{publication:032x}",
        "doi": DOI,
        "page": 4,
        "span_id": f"spn_{n:032x}",
        "sentence_hash": sha(f"sentence{n}"),
        "material_entity_id": f"mat_{n:032x}",
        "reduced_key": "Ba1|O3|Ti1",
        "match_class": "exact_unique",
        "property_id": "band_gap",
        "retrieved_via": "both",
        "ingested_this_run": False,
        "content_hash": content or sha(f"content{n}"),
    }
    if kind != "claim":
        fields.update(value=CLAIM_VALUE, unit="eV")
    return PaperEvidence.model_validate(fields)


def paper_rows(db: Database) -> list[tuple[Any, ...]]:
    return db.query("SELECT * FROM snapshot_paper_member ORDER BY evidence_id")


def test_the_label_is_version_two() -> None:
    assert SNAPSHOT_LABEL == "martes.evidence_snapshot/2"


def test_paper_members_are_written_as_ids_and_hashes_only(database: Database) -> None:
    start(database)
    items = [paper(2, publication=2, kind="value"), paper(1)]
    snapshot = freeze_snapshot(
        database, run_id="run1", paper_items=items, published_set_id=SET_A, frozen_at=FROZEN_AT
    )
    rows = paper_rows(database)
    assert rows == [
        (snapshot.snapshot_id, i.evidence_id, i.publication_id, i.content_hash)
        for i in sorted(items, key=lambda i: i.evidence_id)
    ]
    columns = tuple(r[1] for r in database.query("PRAGMA table_info(snapshot_paper_member)"))
    assert columns == SNAPSHOT_PAPER_MEMBER_COLUMNS
    # Nothing but those four columns exists to hold a DOI, a value, a unit, a page or a span.
    stored_text = json.dumps(rows)
    for forbidden in (DOI, str(CLAIM_VALUE), "eV", items[0].span_id, items[0].sentence_hash):
        assert forbidden not in stored_text
    assert snapshot.paper_members == tuple(
        PaperMember(i.evidence_id, i.publication_id, i.content_hash)
        for i in sorted(items, key=lambda i: i.evidence_id)
    )
    assert snapshot.published_set_id == SET_A


def test_paper_members_are_not_database_evidence_rows(database: Database) -> None:
    start(database)
    insert_evidence(database, [db_row(1)])
    snapshot = freeze_snapshot(
        database, run_id="run1", paper_items=[paper(1)], published_set_id=SET_A
    )
    assert [r.record.evidence_id for r in snapshot.records] == [
        "db:materials_project:" + "1".zfill(16)
    ]
    assert database.query("SELECT count(*) FROM evidence_record") == [(1,)]
    assert database.query("SELECT count(*), max(member_count) FROM evidence_snapshot") == [(1, 1)]
    assert database.query("SELECT evidence_id FROM evidence_snapshot_member") == [
        ("db:materials_project:" + "1".zfill(16),)
    ]
    assert len(paper_rows(database)) == 1


def test_same_rows_and_same_published_set_freeze_to_one_id_in_one_order(
    database: Database, tmp_path: Path
) -> None:
    start(database)
    insert_evidence(database, [db_row(1), db_row(2)])
    items = [paper(1), paper(2, kind="value"), paper(3, publication=2)]
    first = freeze_snapshot(database, run_id="run1", paper_items=items, published_set_id=SET_A)
    for permutation in itertools.permutations(items):
        again = freeze_snapshot(
            database, run_id="run1", paper_items=list(permutation), published_set_id=SET_A
        )
        assert again == first
    assert [m.evidence_id for m in first.paper_members] == sorted(i.evidence_id for i in items)
    assert len(paper_rows(database)) == 3  # re-freezing wrote nothing more
    assert database.query("SELECT count(*) FROM evidence_snapshot") == [(1,)]

    other = Database.open(prepare_data_directory((tmp_path / "other").resolve()))
    try:
        ensure_evidence_schema(other)
        start(other)
        insert_evidence(other, [db_row(1), db_row(2)])
        elsewhere = freeze_snapshot(
            other, run_id="run1", paper_items=list(reversed(items)), published_set_id=SET_A
        )
    finally:
        other.close()
    assert elsewhere.snapshot_id == first.snapshot_id


def test_the_id_covers_the_paper_hashes_and_the_published_set(database: Database) -> None:
    start(database)
    base = freeze_snapshot(
        database, run_id="run1", paper_items=[paper(1), paper(2)], published_set_id=SET_A
    )
    other_set = freeze_snapshot(
        database, run_id="run1", paper_items=[paper(1), paper(2)], published_set_id=SET_B
    )
    changed = freeze_snapshot(
        database,
        run_id="run1",
        paper_items=[paper(1), paper(2, content=sha("edited"))],
        published_set_id=SET_A,
    )
    fewer = freeze_snapshot(database, run_id="run1", paper_items=[paper(1)], published_set_id=SET_A)
    set_only = freeze_snapshot(database, run_id="run1", published_set_id=SET_A)
    plain = freeze_snapshot(database, run_id="run1")
    ids = [s.snapshot_id for s in (base, other_set, changed, fewer, set_only, plain)]
    assert len(set(ids)) == len(ids)


def test_one_retraction_gives_a_new_set_id_a_new_snapshot_id_and_no_retracted_member(
    database: Database,
) -> None:
    ensure_retraction_schema(database)
    start(database)
    for n in (1, 2):
        write_publication(
            database,
            Publication(
                publication_id=f"pub_{n:032x}",
                doi=f"10.1234/pub-{n}",
                inbox_job_id=f"inbox:run1:{n}",
                pdf_sha256=sha(f"pdf{n}"),
                parse_sha256=sha(f"parse{n}"),
                markdown_sha256=sha(f"md{n}"),
                jsonld_sha256=sha(f"jsonld{n}"),
                ontology_version=None,
                graph_iri=f"https://martes.invalid/graph/{n}",
                value_count=0,
                crop_count=0,
                claim_count=1,
                point_count=1,
                state="committed",
                failed_stage=None,
                reason_code=None,
                staged_at=TS,
                committed_at=TS,
            ),
        )
    items = {1: paper(1, publication=1), 2: paper(2, publication=2)}

    before = resolve_published_set(database)
    first = freeze_snapshot(
        database,
        run_id="run1",
        paper_items=[i for i in items.values() if i.publication_id in before.publication_ids],
        published_set_id=before.published_set_id,
    )
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO retraction (retraction_id, publication_id, doi, state, requested_at)"
            " VALUES ('rtr_1', ?, '10.1234/pub-2', 'requested', ?)",
            (f"pub_{2:032x}", TS),
        )
    after = resolve_published_set(database)
    second = freeze_snapshot(
        database,
        run_id="run1",
        paper_items=[i for i in items.values() if i.publication_id in after.publication_ids],
        published_set_id=after.published_set_id,
    )

    assert before.published_set_id != after.published_set_id
    assert first.snapshot_id != second.snapshot_id
    assert {m.evidence_id for m in first.paper_members} == {i.evidence_id for i in items.values()}
    assert {m.evidence_id for m in second.paper_members} == {items[1].evidence_id}
    assert all(m.publication_id != f"pub_{2:032x}" for m in second.paper_members)


def test_a_stored_snapshot_loads_with_its_published_set_and_only_with_it(
    database: Database,
) -> None:
    start(database)
    insert_evidence(database, [db_row(1)])
    frozen = freeze_snapshot(
        database, run_id="run1", paper_items=[paper(1), paper(2)], published_set_id=SET_A
    )
    assert load_snapshot(database, frozen.snapshot_id, published_set_id=SET_A) == frozen
    for wrong in (None, SET_B):
        with pytest.raises(SnapshotMismatch):
            load_snapshot(database, frozen.snapshot_id, published_set_id=wrong)


def test_an_edited_paper_member_row_fails_the_load(database: Database) -> None:
    start(database)
    frozen = freeze_snapshot(
        database, run_id="run1", paper_items=[paper(1), paper(2)], published_set_id=SET_A
    )
    with database.transaction() as conn:
        conn.execute(
            "UPDATE snapshot_paper_member SET content_hash = ? WHERE evidence_id = ?",
            (sha("tampered"), paper(1).evidence_id),
        )
    with pytest.raises(SnapshotMismatch):
        load_snapshot(database, frozen.snapshot_id, published_set_id=SET_A)


def test_a_dropped_paper_member_row_fails_the_load(database: Database) -> None:
    start(database)
    frozen = freeze_snapshot(
        database, run_id="run1", paper_items=[paper(1), paper(2)], published_set_id=SET_A
    )
    with database.transaction() as conn:
        conn.execute(
            "DELETE FROM snapshot_paper_member WHERE evidence_id = ?", (paper(2).evidence_id,)
        )
    with pytest.raises(SnapshotMismatch):
        load_snapshot(database, frozen.snapshot_id, published_set_id=SET_A)
    with database.transaction() as conn:
        conn.execute("DROP TABLE snapshot_paper_member")
    with pytest.raises(SnapshotMismatch):  # a missing table never reads as "no paper members"
        load_snapshot(database, frozen.snapshot_id, published_set_id=SET_A)


def test_paper_items_need_the_published_set_they_were_read_under(database: Database) -> None:
    start(database)
    with pytest.raises(ValueError):
        freeze_snapshot(database, run_id="run1", paper_items=[paper(1)])
    for malformed in ("", "A" * 64, "a" * 63):
        with pytest.raises(ValueError):
            freeze_snapshot(
                database, run_id="run1", paper_items=[paper(1)], published_set_id=malformed
            )
    assert database.query("SELECT count(*) FROM evidence_snapshot") == [(0,)]


def test_an_item_named_twice_is_refused(database: Database) -> None:
    start(database)
    with pytest.raises(ValueError):
        freeze_snapshot(
            database, run_id="run1", paper_items=[paper(1), paper(1)], published_set_id=SET_A
        )
    assert database.query("SELECT count(*) FROM evidence_snapshot") == [(0,)]


def test_a_failed_paper_write_leaves_no_snapshot_behind(database: Database) -> None:
    start(database)
    items = [paper(1), paper(2)]
    snapshot_id = compute_snapshot_id(
        [],
        package_registry().registry_version,
        paper_pairs=[(i.evidence_id, i.content_hash) for i in items],
        published_set_id=SET_A,
    )
    # A stale row for the same snapshot and item, as a half-written earlier attempt would leave.
    ensure_fusion_schema(database)
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO snapshot_paper_member (snapshot_id, evidence_id, publication_id,"
            " content_hash) VALUES (?, ?, ?, ?)",
            (snapshot_id, items[1].evidence_id, items[1].publication_id, items[1].content_hash),
        )
    with pytest.raises(sqlite3.IntegrityError):
        freeze_snapshot(database, run_id="run1", paper_items=items, published_set_id=SET_A)
    assert database.query(
        "SELECT count(*) FROM evidence_snapshot WHERE snapshot_id = ?", (snapshot_id,)
    ) == [(0,)]
    assert (
        len(
            database.query(
                "SELECT * FROM snapshot_paper_member WHERE snapshot_id = ?", (snapshot_id,)
            )
        )
        == 1
    )


# ---- database-only evidence is unchanged ------------------------------------------------------


def test_a_database_only_snapshot_hashes_the_original_payload(database: Database) -> None:
    start(database)
    rows = [db_row(2), db_row(1)]
    insert_evidence(database, rows)
    snapshot = freeze_snapshot(database, run_id="run1", frozen_at=FROZEN_AT)
    expected = hashlib.sha256(
        json.dumps(
            {
                "label": SNAPSHOT_LABEL,
                "evidence": sorted([r.record.evidence_id, r.record.content_hash] for r in rows),
                "registry_version": package_registry().registry_version,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    assert snapshot.snapshot_id == expected
    assert snapshot.paper_members == ()
    assert snapshot.published_set_id is None
    assert load_snapshot(database, snapshot.snapshot_id) == snapshot


def test_a_database_only_freeze_neither_needs_nor_creates_the_paper_table(
    database: Database,
) -> None:
    start(database)
    insert_evidence(database, [db_row(1)])
    snapshot = freeze_snapshot(database, run_id="run1")
    assert (
        database.query("SELECT name FROM sqlite_master WHERE name = 'snapshot_paper_member'") == []
    )
    assert load_snapshot(database, snapshot.snapshot_id) == snapshot
    assert compute_snapshot_id(snapshot.pairs(), VERSION) == compute_snapshot_id(
        snapshot.pairs(), VERSION, paper_pairs=[], published_set_id=None
    )
