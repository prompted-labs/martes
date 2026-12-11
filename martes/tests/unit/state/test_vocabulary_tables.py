"""The two vocabulary state tables: ``term_occurrences`` and ``term_mappings`` (V2).

Both are **new** components at version 1. The test pins their columns and the controls the plan
requires (the occurrence index and the mapping index plus the two append-only triggers), proves the
version rows, and exercises the write/read seams the ontology stage (V7) and the mapping layer
(V10) consume: an occurrence set that is replaced per publication, an append that assigns its own
sequence and refuses a wildcard grant, and triggers that make the mapping log append-only.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from martes.contracts.publish import Publication
from martes.state.database import Database
from martes.state.datadir import prepare_data_directory
from martes.state.publication_schema import ensure_publication_schema, write_publication
from martes.state.term_mapping_schema import (
    TERM_MAPPING_COLUMNS,
    TERM_MAPPINGS_COMPONENT,
    TERM_MAPPINGS_SCHEMA_VERSION,
    TermMappingRow,
    append_term_mapping,
    ensure_term_mapping_schema,
    read_term_mappings,
)
from martes.state.term_occurrence_schema import (
    TERM_OCCURRENCE_COLUMNS,
    TERM_OCCURRENCES_COMPONENT,
    TERM_OCCURRENCES_SCHEMA_VERSION,
    ensure_term_occurrence_schema,
    read_publications_for_term,
    write_term_occurrences,
)

PUBLICATION_ID = "pub_" + "a" * 32
OTHER_PUBLICATION_ID = "pub_" + "b" * 32
TERM_ID = "trm_" + "c" * 32
OTHER_TERM_ID = "trm_" + "d" * 32
TS = "2026-12-10T00:00:00Z"


def _publication(publication_id: str) -> Publication:
    return Publication(
        publication_id=publication_id,
        doi="10.1234/example",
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


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_publication_schema(db)
    ensure_term_occurrence_schema(db)
    ensure_term_mapping_schema(db)
    write_publication(db, _publication(PUBLICATION_ID))
    try:
        yield db
    finally:
        db.close()


def test_both_components_create_at_version_one(database: Database) -> None:
    rows = database.query(
        "SELECT component, version FROM schema_versions"
        " WHERE component IN ('term_occurrences', 'term_mappings') ORDER BY component"
    )
    assert rows == [
        (TERM_MAPPINGS_COMPONENT, TERM_MAPPINGS_SCHEMA_VERSION),
        (TERM_OCCURRENCES_COMPONENT, TERM_OCCURRENCES_SCHEMA_VERSION),
    ]
    # Both entry points are idempotent.
    ensure_term_occurrence_schema(database)
    ensure_term_mapping_schema(database)


def test_the_columns_and_controls_are_pinned(database: Database) -> None:
    occurrences = tuple(row[1] for row in database.query("PRAGMA table_info(term_occurrences)"))
    assert occurrences == TERM_OCCURRENCE_COLUMNS == ("term_id", "publication_id")
    mappings = tuple(row[1] for row in database.query("PRAGMA table_info(term_mappings)"))
    assert mappings == TERM_MAPPING_COLUMNS

    controls = {
        row[0]
        for row in database.query(
            "SELECT name FROM sqlite_master WHERE type IN ('trigger', 'index')"
        )
    }
    assert {
        "term_occurrences_publication",
        "sqlite_autoindex_term_occurrences_1",
        "term_mappings_source",
        "term_mappings_are_append_only",
        "term_mappings_cannot_be_deleted",
    } <= controls


def test_occurrences_are_replaced_per_publication_and_read_across_papers(
    database: Database,
) -> None:
    assert write_term_occurrences(database, PUBLICATION_ID, (TERM_ID, OTHER_TERM_ID)) == (
        TERM_ID,
        OTHER_TERM_ID,
    )
    assert write_term_occurrences(database, PUBLICATION_ID, (TERM_ID, TERM_ID)) == (TERM_ID,)
    # The replacement left exactly the new set, not a union with the old one.
    assert read_publications_for_term(database, TERM_ID) == (PUBLICATION_ID,)
    assert read_publications_for_term(database, OTHER_TERM_ID) == ()

    write_publication(database, _publication(OTHER_PUBLICATION_ID))
    write_term_occurrences(database, OTHER_PUBLICATION_ID, (TERM_ID,))
    # One term id, several publications: the cross-paper enumeration.
    assert read_publications_for_term(database, TERM_ID) == (
        PUBLICATION_ID,
        OTHER_PUBLICATION_ID,
    )


def test_an_occurrence_requires_its_publication_and_a_term_id_shape(database: Database) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        write_term_occurrences(database, "pub_" + "f" * 32, (TERM_ID,))
    with pytest.raises(sqlite3.IntegrityError):
        write_term_occurrences(database, PUBLICATION_ID, ("not-a-term",))


def test_an_append_assigns_its_sequence_and_reads_back(database: Database) -> None:
    first = append_term_mapping(
        database,
        TermMappingRow(
            source_term_id=TERM_ID,
            target_kind="property",
            target_ref="martes:band_gap",
            relation="exact",
            status="exact_label",
            evidence_kind="label_equality",
            created_at=TS,
            origin_publication=PUBLICATION_ID,
            confirmed_for=(PUBLICATION_ID,),
        ),
    )
    second = append_term_mapping(
        database,
        TermMappingRow(
            source_term_id=TERM_ID,
            target_kind="property",
            target_ref="martes:band_gap",
            relation="exact",
            status="refused",
            evidence_kind="review",
            created_at=TS,
        ),
    )
    assert (first.entry_seq, second.entry_seq) == (1, 2)
    stored = read_term_mappings(database)
    assert stored == [first, second]
    assert stored[0].confirmed_for == (PUBLICATION_ID,)
    assert stored[1].confirmed_for == ()
    assert stored[1].origin_publication is None


def test_a_wildcard_grant_is_refused_before_and_at_the_table(database: Database) -> None:
    with pytest.raises(ValueError):
        append_term_mapping(
            database,
            TermMappingRow(
                source_term_id=TERM_ID,
                target_kind="class",
                target_ref="martes:material",
                relation="exact",
                status="review_confirmed",
                evidence_kind="review",
                created_at=TS,
                confirmed_for=("*",),
            ),
        )
    # The table's own CHECK refuses the JSON wildcard a raw insert could try.
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute(
            "INSERT INTO term_mappings (source_term_id, target_kind, target_ref, relation,"
            " status, evidence_kind, confirmed_for, created_at)"
            " VALUES (?, 'class', 'martes:material', 'exact', 'review_confirmed', 'review',"
            " '[\"*\"]', ?)",
            (TERM_ID, TS),
        )


def test_the_mapping_log_is_append_only(database: Database) -> None:
    append_term_mapping(
        database,
        TermMappingRow(
            source_term_id=TERM_ID,
            target_kind="unit",
            target_ref="martes:unit/eV",
            relation="exact",
            status="exact_label",
            evidence_kind="label_equality",
            created_at=TS,
        ),
    )
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("UPDATE term_mappings SET status = 'refused'")
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("DELETE FROM term_mappings")
    assert len(read_term_mappings(database)) == 1


def test_an_append_cannot_choose_its_sequence(database: Database) -> None:
    with pytest.raises(ValueError):
        append_term_mapping(
            database,
            TermMappingRow(
                source_term_id=TERM_ID,
                target_kind="condition",
                target_ref="martes:condition/temperature",
                relation="exact",
                status="exact_label",
                evidence_kind="label_equality",
                created_at=TS,
                entry_seq=7,
            ),
        )


def test_the_enumerations_are_closed(database: Database) -> None:
    for column_value in (
        {"target_kind": "unknown"},
        {"relation": "equivalent"},
        {"status": "active"},
        {"evidence_kind": "guess"},
    ):
        row: dict[str, Any] = {
            "source_term_id": TERM_ID,
            "target_kind": "class",
            "target_ref": "martes:material",
            "relation": "exact",
            "status": "exact_label",
            "evidence_kind": "label_equality",
            "created_at": TS,
        }
        row.update(column_value)
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            conn.execute(
                "INSERT INTO term_mappings (source_term_id, target_kind, target_ref, relation,"
                " status, evidence_kind, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                tuple(row.values()),
            )
    assert read_term_mappings(database) == []
