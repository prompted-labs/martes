"""The M4 state components: ``retraction``, ``review_decision`` and ``fusion``.

Every refusal F-R1 names is exercised at the table, with a raw statement, so it is a schema fact
rather than a convention:

* a ``DELETE`` of a retraction row, an ``UPDATE`` of an identity column, a state regression and
  an ``INSERT OR REPLACE`` onto an existing row each raise;
* ``review_decision`` refuses ``DELETE`` and every ``UPDATE``, and a replacement insert;
* the retraction row stores only the canonical DOI (SEC-NA), so case variants reach one row;
* an unreadable retraction table is ``StoreUnavailable("retraction")``, never an empty set.

The fusion tables pin their columns and their closed sets (doi states and reasons, the nine
coverage reasons, the four sources). **Limb (c):** every database this file opens goes through
``_open``, which refuses a path that does not resolve under pytest's ``tmp_path``; no test reads
or writes the operator's data directory.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from martes.contracts.publish import Publication
from martes.state.database import Database
from martes.state.datadir import prepare_data_directory
from martes.state.errors import SchemaMismatch, StoreUnavailable
from martes.state.fusion_schema import (
    COVERAGE_CELL_COLUMNS,
    DOI_OUTCOME_COLUMNS,
    RUN_CITATION_COLUMNS,
    SNAPSHOT_PAPER_MEMBER_COLUMNS,
    STORE_QUERY_COLUMNS,
    ensure_fusion_schema,
)
from martes.state.publication_schema import write_publication
from martes.state.retraction_schema import (
    RETRACTION_COLUMNS,
    RETRACTION_SCHEMA_VERSION,
    PublicationRetracted,
    ensure_retraction_schema,
    normalise_doi,
    retracted_publication_ids,
    retraction_gate,
)
from martes.state.review_schema import (
    REVIEW_DECISION_COLUMNS,
    REVIEW_DECISION_SCHEMA_VERSION,
    ensure_review_decision_schema,
)

PUBLICATION_ID = "pub_" + "a" * 32
OTHER_PUBLICATION_ID = "pub_" + "b" * 32
RETRACTION_ID = "rtr_" + "c" * 32
DECISION_ID = "rvd_" + "d" * 32
CONFLICT_GROUP_ID = "cfg_" + "e" * 32
VALUE_ID = "val_" + "f" * 32
RUN_ID = "run1"
TS = "2026-12-07T10:00:00Z"
LATER = "2026-12-07T10:05:00Z"


def _open(tmp_path: Path) -> Database:
    """Open a database under ``tmp_path`` only (limb (c): never the operator's data directory)."""
    root = (tmp_path / "data").resolve()
    assert root.is_relative_to(tmp_path.resolve()), (
        "limb (c): a test database must live under pytest's tmp_path"
    )
    return Database.open(prepare_data_directory(root))


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = _open(tmp_path)
    ensure_retraction_schema(db)
    ensure_review_decision_schema(db)
    ensure_fusion_schema(db)
    try:
        yield db
    finally:
        db.close()


def _publication(publication_id: str = PUBLICATION_ID, doi: str = "10.1234/example") -> Publication:
    return Publication(
        publication_id=publication_id,
        doi=doi,
        inbox_job_id="inbox:run1:1",
        pdf_sha256=None,
        parse_sha256=None,
        markdown_sha256=None,
        jsonld_sha256=None,
        ontology_version=None,
        graph_iri=None,
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state="staged",
        failed_stage=None,
        reason_code=None,
        staged_at=TS,
        committed_at=None,
    )


def _insert_retraction(
    database: Database,
    *,
    retraction_id: object = RETRACTION_ID,
    publication_id: object = PUBLICATION_ID,
    doi: object = "10.1234/abc",
    state: object = "requested",
    requested_at: object = TS,
    completed_at: object = None,
    pdf_sha256: object = None,
) -> None:
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO retraction (retraction_id, publication_id, doi, state, requested_at,"
            " completed_at, pdf_sha256) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                retraction_id,
                publication_id,
                doi,
                state,
                requested_at,
                completed_at,
                pdf_sha256,
            ),
        )


def _insert_decision(
    database: Database,
    *,
    decision_id: object = DECISION_ID,
    conflict_group_id: object = CONFLICT_GROUP_ID,
    publication_id: object = PUBLICATION_ID,
    decision: object = "accept",
    accepted_value_id: object = VALUE_ID,
    decided_at: object = LATER,
) -> None:
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO review_decision (decision_id, conflict_group_id, publication_id,"
            " decision, accepted_value_id, decided_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                decision_id,
                conflict_group_id,
                publication_id,
                decision,
                accepted_value_id,
                decided_at,
            ),
        )


def _insert_coverage(
    database: Database,
    *,
    candidate_key: object = "LiFePO4",
    property_id: object = "band_gap",
    source: object = "graph",
    state: object = "covered",
    reason_code: object = None,
) -> None:
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO coverage_cell"
            " (run_id, candidate_key, property_id, source, state, reason_code)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (RUN_ID, candidate_key, property_id, source, state, reason_code),
        )


# ---- components and columns ------------------------------------------------------------------


def test_the_three_components_create_at_version_1_and_refuse_another_version(
    database: Database,
) -> None:
    rows = database.query(
        "SELECT component, version FROM schema_versions"
        " WHERE component IN ('retraction', 'review_decision', 'fusion') ORDER BY component"
    )
    assert rows == [
        ("fusion", 1),
        ("retraction", RETRACTION_SCHEMA_VERSION),
        ("review_decision", REVIEW_DECISION_SCHEMA_VERSION),
    ]
    ensure_retraction_schema(database)  # idempotent
    ensure_review_decision_schema(database)
    ensure_fusion_schema(database)
    for component in ("retraction", "review_decision", "fusion"):
        with pytest.raises(SchemaMismatch):
            database.apply_schema(component, 2, ())


def test_the_columns_are_the_designed_ones(database: Database) -> None:
    assert tuple(row[1] for row in database.query("PRAGMA table_info(retraction)")) == (
        RETRACTION_COLUMNS
    )
    assert tuple(row[1] for row in database.query("PRAGMA table_info(review_decision)")) == (
        REVIEW_DECISION_COLUMNS
    )
    for table, columns in (
        ("doi_outcome", DOI_OUTCOME_COLUMNS),
        ("store_query", STORE_QUERY_COLUMNS),
        ("coverage_cell", COVERAGE_CELL_COLUMNS),
        ("snapshot_paper_member", SNAPSHOT_PAPER_MEMBER_COLUMNS),
        ("run_citation", RUN_CITATION_COLUMNS),
    ):
        rows = database.query(f"PRAGMA table_info({table})")  # noqa: S608 -- a fixed literal
        assert tuple(row[1] for row in rows) == columns


def test_every_database_lives_under_tmp_path(tmp_path: Path) -> None:
    """Limb (c), asserted directly: this test file cannot reach the operator's data dir."""
    db = _open(tmp_path)
    try:
        (_, _, path) = db.query("PRAGMA database_list")[0]
        assert Path(str(path)).resolve().is_relative_to(tmp_path.resolve())
    finally:
        db.close()


# ---- retraction: F-R1 and SEC-NA -------------------------------------------------------------


def test_a_retraction_row_cannot_be_deleted(database: Database) -> None:
    write_publication(database, _publication())
    _insert_retraction(database)
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("DELETE FROM retraction")
    assert database.query("SELECT count(*) FROM retraction") == [(1,)]


def test_a_retraction_identity_column_cannot_change(database: Database) -> None:
    write_publication(database, _publication())
    write_publication(database, _publication(OTHER_PUBLICATION_ID, "10.1234/other"))
    _insert_retraction(database)
    for column, value in (
        ("retraction_id", "rtr_" + "9" * 32),
        ("publication_id", OTHER_PUBLICATION_ID),
        ("doi", "10.1234/other"),
        ("requested_at", LATER),
    ):
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            conn.execute(f"UPDATE retraction SET {column} = ?", (value,))  # noqa: S608
    assert database.query("SELECT doi FROM retraction") == [("10.1234/abc",)]


def test_a_retraction_state_can_only_advance(database: Database) -> None:
    write_publication(database, _publication())
    _insert_retraction(database, state="graph_dropped")
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("UPDATE retraction SET state = 'requested'")  # regression
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("UPDATE retraction SET state = 'graph_dropped'")  # no advance
    with database.transaction() as conn:
        conn.execute("UPDATE retraction SET state = 'points_deleted'")
    with database.transaction() as conn:
        conn.execute("UPDATE retraction SET state = 'complete', completed_at = ?", (LATER,))
    assert database.query("SELECT state, completed_at FROM retraction") == [("complete", LATER)]


def test_insert_or_replace_onto_a_retraction_row_is_refused(database: Database) -> None:
    """SEC-NB: ``OR REPLACE`` deletes first, so only a BEFORE INSERT trigger can stop it."""
    write_publication(database, _publication())
    _insert_retraction(database)
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO retraction"
            " (retraction_id, publication_id, doi, state, requested_at, completed_at)"
            " VALUES (?, ?, ?, 'requested', ?, NULL)",
            (RETRACTION_ID, PUBLICATION_ID, "10.1234/abc", TS),
        )
    assert database.query("SELECT count(*) FROM retraction") == [(1,)]


def test_the_retraction_row_keeps_its_canonical_shape(database: Database) -> None:
    write_publication(database, _publication())
    for bad in (
        {"doi": "10.1234/ABC"},  # the stored DOI is already canonical (SEC-NA)
        {"state": "complete", "completed_at": None},  # complete names its completion
        {"state": "requested", "completed_at": LATER},  # only complete does
        {"state": "unknown"},
        {"requested_at": "2026-12-07"},
        {"pdf_sha256": "not-a-hash"},  # SEC-NA's optional provenance pin, when present
    ):
        with pytest.raises(sqlite3.IntegrityError):
            _insert_retraction(database, **bad)
    assert database.query("SELECT count(*) FROM retraction") == [(0,)]


def test_case_variant_dois_hit_one_retraction_row(database: Database) -> None:
    """SEC-NA: one canonical normaliser, so every case variant reaches the one stored row."""
    write_publication(database, _publication())
    canonical = normalise_doi("10.1234/ABC")
    assert canonical == "10.1234/abc"
    assert normalise_doi("  10.1234/AbC\n") == canonical
    assert normalise_doi("10.1234/abc") == canonical
    assert normalise_doi("not-a-doi") is None
    assert normalise_doi(1234) is None
    _insert_retraction(database, doi=canonical)

    for probe in ("10.1234/abc", "10.1234/ABC", "  10.1234/AbC  "):
        with pytest.raises(PublicationRetracted):
            retraction_gate(database, probe)
    assert retracted_publication_ids(database) == frozenset({PUBLICATION_ID})
    assert database.query("SELECT count(*) FROM retraction") == [(1,)]
    retraction_gate(database, "10.1234/other")  # a clear DOI returns None


def test_an_unreadable_retraction_table_is_store_unavailable(database: Database) -> None:
    with database.transaction() as conn:
        conn.execute("DROP TABLE retraction")
    with pytest.raises(StoreUnavailable) as read_failure:
        retracted_publication_ids(database)
    assert read_failure.value.store == "retraction"
    with pytest.raises(StoreUnavailable) as gate_failure:
        retraction_gate(database, "10.1234/abc")
    assert gate_failure.value.store == "retraction"


# ---- review_decision: F-R1 -------------------------------------------------------------------


def test_review_decision_refuses_delete_and_every_update(database: Database) -> None:
    write_publication(database, _publication())
    _insert_decision(database)
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("DELETE FROM review_decision")
    for column, value in (
        ("decision_id", "rvd_" + "1" * 32),
        ("conflict_group_id", "cfg_" + "2" * 32),
        ("publication_id", OTHER_PUBLICATION_ID),
        ("decision", "reject"),
        ("accepted_value_id", None),
        ("decided_at", TS),
    ):
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            conn.execute(f"UPDATE review_decision SET {column} = ?", (value,))  # noqa: S608
    assert database.query("SELECT count(*) FROM review_decision") == [(1,)]


def test_insert_or_replace_onto_a_review_decision_is_refused(database: Database) -> None:
    write_publication(database, _publication())
    _insert_decision(database)
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO review_decision (decision_id, conflict_group_id,"
            " publication_id, decision, accepted_value_id, decided_at)"
            " VALUES (?, ?, ?, 'reject', NULL, ?)",
            (DECISION_ID, CONFLICT_GROUP_ID, PUBLICATION_ID, LATER),
        )
    assert database.query("SELECT count(*) FROM review_decision") == [(1,)]


def test_the_review_decision_row_keeps_its_shape(database: Database) -> None:
    write_publication(database, _publication())
    for bad in (
        {"decision": "maybe"},
        {"decision": "accept", "accepted_value_id": None},  # an accept names its value
        {"decision": "reject", "accepted_value_id": VALUE_ID},  # a reject names none
        {"decided_at": "2026-12-07"},
    ):
        with pytest.raises(sqlite3.IntegrityError):
            _insert_decision(database, **bad)
    assert database.query("SELECT count(*) FROM review_decision") == [(0,)]


# ---- fusion: shapes and closed sets --------------------------------------------------


def test_coverage_cell_keeps_the_closed_sets(database: Database) -> None:
    _insert_coverage(database)
    for bad in (
        {"state": "covered", "reason_code": "no_value"},  # a covered cell has no reason
        {"state": "gap", "reason_code": None},  # a gap names its reason
        {"state": "gap", "reason_code": "made_up"},
        {"state": "covered", "source": "web"},
    ):
        with pytest.raises(sqlite3.IntegrityError):
            _insert_coverage(database, candidate_key="TiO2", **bad)  # a fresh key: no PK clash
    with pytest.raises(sqlite3.IntegrityError):
        _insert_coverage(database)  # one row per (run, candidate, property, source)
    _insert_coverage(database, source="mp", state="gap", reason_code="no_extraction_profile")
    assert database.query("SELECT count(*) FROM coverage_cell") == [(2,)]


def test_doi_outcome_pairs_its_state_with_a_reason(database: Database) -> None:
    def insert(
        doi: str,
        state: str,
        reason_code: str | None,
        publication_id: str | None = None,
        job_id: str | None = None,
    ) -> None:
        with database.transaction() as conn:
            conn.execute(
                "INSERT INTO doi_outcome (run_id, round, doi, publication_id, job_id, state,"
                " reason_code, decided_at) VALUES (?, 1, ?, ?, ?, ?, ?, ?)",
                (RUN_ID, doi, publication_id, job_id, state, reason_code, LATER),
            )

    insert("10.1234/abc", "published", None, publication_id=PUBLICATION_ID)
    insert("10.1234/def", "refused", "retracted")
    insert("10.1234/ghi", "pending", "spend_cap", job_id="inbox:run1:1")
    for state, reason, publication_id, job_id in (
        ("published", "retracted", PUBLICATION_ID, None),  # published carries no reason
        ("published", None, None, None),  # published names its publication
        ("refused", None, None, None),  # a refusal carries its reason
        ("quarantined", None, None, "inbox:run1:2"),
        ("pending", None, None, "inbox:run1:3"),
        ("refused", "retracted", None, "inbox:run1:4"),  # a refusal created no job
        ("unknown", None, None, None),
    ):
        with pytest.raises(sqlite3.IntegrityError):
            insert("10.1234/xyz", state, reason, publication_id, job_id)
    assert database.query("SELECT count(*) FROM doi_outcome") == [(3,)]


def test_store_query_names_its_template_or_collection(database: Database) -> None:
    def insert(**over: object) -> None:
        values: dict[str, object] = {
            "seq": 99,  # not a valid row's seq, so a refusal is the CHECK and never the PK
            "stage": "graph",
            "store": "graph",
            "template_id": "m4.values_by_property",
            "collection": None,
            "binding_sha256": "a" * 64,
            "row_count": 3,
            "duration_ms": 4,
        }
        values.update(over)
        with database.transaction() as conn:
            conn.execute(
                "INSERT INTO store_query (run_id, seq, stage, store, template_id, collection,"
                " binding_sha256, row_count, duration_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (RUN_ID, *values.values()),
            )

    insert(seq=1)
    insert(seq=2, stage="claims", store="claims", template_id=None, collection="martes_claims")
    for bad in (
        {"store": "web"},
        {"binding_sha256": "not-a-hash"},
        {"row_count": -1},
        {"duration_ms": -1},
        {"seq": 0},
        {"template_id": "has a space"},
        {"collection": "martes_claims"},  # a graph read names no collection
        {"store": "claims", "template_id": "m4.values_by_property", "collection": None},
    ):
        with pytest.raises(sqlite3.IntegrityError):
            insert(**bad)
    assert database.query("SELECT count(*) FROM store_query") == [(2,)]


def test_snapshot_and_citation_rows_keep_id_shapes(database: Database) -> None:
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO snapshot_paper_member"
            " (snapshot_id, evidence_id, publication_id, content_hash) VALUES (?, ?, ?, ?)",
            ("a" * 64, "clm_" + "b" * 32, PUBLICATION_ID, "c" * 64),
        )
        conn.execute(
            "INSERT INTO run_citation (run_id, publication_id) VALUES (?, ?)",
            (RUN_ID, PUBLICATION_ID),
        )
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(
            "INSERT INTO snapshot_paper_member"
            " (snapshot_id, evidence_id, publication_id, content_hash)"
            " VALUES ('a', 'ev_1', ?, 'c')",
            (PUBLICATION_ID,),
        )
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(
            "INSERT INTO run_citation (run_id, publication_id) VALUES (?, 'not-a-publication')",
            (RUN_ID,),
        )
    assert database.query("SELECT count(*) FROM snapshot_paper_member") == [(1,)]
    assert database.query("SELECT count(*) FROM run_citation") == [(1,)]
