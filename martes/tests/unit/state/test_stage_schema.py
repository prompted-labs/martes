"""The stage-seam state components: ``stages`` and ``publications`` (design §B.6.2).

Both are **new** components at version 1 — except that S63 moved ``publications`` 1 -> 2 with the
document-origin columns and V2 moved it 2 -> 3 with the vocabulary stats and ``stages`` 1 -> 2 with
``stage_order_version``. The test pins the declared column sets (eight for the stage row, twenty-six
for the publication row), round-trips a ``martes.publish/2`` row and a ``martes.stage/2`` row
through the tables, and proves each write is idempotent (one row after a repeated write). A dummy
stage implements the ``Stage`` protocol and is the thing that produces
the stage row the table stores, so the seam and its table are exercised together. The protocol's
annotations are asserted to be the two S04 contract types, so "no new contract type crosses the
seam" is a checked fact, not a claim. A publication's identity columns are fixed and its row
cannot be deleted; a stage row references the publication it belongs to.
"""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any, get_type_hints

import pytest
from pydantic import ValidationError

from martes.contracts.publish import Publication
from martes.contracts.stage import STAGE_ORDER, STAGE_ORDER_V1, StageName, StageState
from martes.contracts.stage import Stage as StageRow
from martes.orchestrate.stage import Stage
from martes.state.database import Database
from martes.state.datadir import prepare_data_directory
from martes.state.errors import SchemaMismatch
from martes.state.publication_schema import (
    PUBLICATION_COLUMNS,
    PUBLICATIONS_COMPONENT,
    PUBLICATIONS_SCHEMA_VERSION,
    VocabularyStats,
    ensure_publication_schema,
    read_publication,
    read_publications,
    read_vocabulary_stats,
    write_publication,
    write_vocabulary_stats,
)
from martes.state.stage_schema import (
    STAGE_COLUMNS,
    STAGES_COMPONENT,
    STAGES_SCHEMA_VERSION,
    clear_stages_for_publication,
    ensure_stage_schema,
    read_stage,
    read_stages_for_publication,
    write_stage,
)

PUBLICATION_ID = "pub_" + "a" * 32
STAGED_AT = "2026-12-07T10:00:00Z"
STARTED_AT = "2026-12-07T10:00:01Z"
COMMITTED_AT = "2026-12-07T10:05:00Z"


def make_staged(**over: Any) -> Publication:
    """A publication row in its first state; ``over`` moves it (an advance or a failure)."""
    values: dict[str, Any] = {
        "publication_id": PUBLICATION_ID,
        "doi": "10.1234/example",
        "inbox_job_id": "inbox:run1:1",
        "pdf_sha256": None,
        "parse_sha256": None,
        "markdown_sha256": None,
        "jsonld_sha256": None,
        "ontology_version": None,
        "graph_iri": None,
        "value_count": 0,
        "crop_count": 0,
        "claim_count": 0,
        "point_count": 0,
        "state": "staged",
        "failed_stage": None,
        "reason_code": None,
        "staged_at": STAGED_AT,
        "committed_at": None,
    }
    values.update(over)
    return Publication(**values)


class DummyStage:
    """A minimal stage: publication context in, its ``martes.stage/1`` row out."""

    def __init__(
        self, name: StageName, *, state: StageState = "ok", reason_code: str | None = None
    ) -> None:
        self._name = name
        self._state = state
        self._reason = reason_code

    async def run(self, context: Publication) -> StageRow:
        return StageRow(
            publication_id=context.publication_id,
            stage=self._name,
            seq=STAGE_ORDER.index(self._name) + 1,
            state=self._state,
            reason_code=self._reason,
            duration_ms=0,
            started_at=STARTED_AT,
        )


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_stage_schema(db)  # creates the publication table first, then the stage table
    try:
        yield db
    finally:
        db.close()


def test_both_components_create_at_their_versions(database: Database) -> None:
    rows = database.query(
        "SELECT component, version FROM schema_versions"
        " WHERE component IN ('publications', 'stages') ORDER BY component"
    )
    # S63 moved publications 1 -> 2 with the document-origin columns; V2 moves it to 3 with the
    # vocabulary stats and moves stages 1 -> 2 with `stage_order_version`.
    assert rows == [
        (PUBLICATIONS_COMPONENT, PUBLICATIONS_SCHEMA_VERSION),
        (STAGES_COMPONENT, STAGES_SCHEMA_VERSION),
    ]
    ensure_publication_schema(database)  # idempotent
    ensure_stage_schema(database)
    for component in (PUBLICATIONS_COMPONENT, STAGES_COMPONENT):
        with pytest.raises(SchemaMismatch):
            database.apply_schema(component, 4, ())


def test_the_publication_columns_are_the_blessed_columns(database: Database) -> None:
    columns = tuple(row[1] for row in database.query("PRAGMA table_info(publications)"))
    assert columns == PUBLICATION_COLUMNS
    assert columns == (
        "publication_id",
        "doi",
        "publication_origin",
        "document_id",
        "document_statement",
        "document_authored_by",
        "inbox_job_id",
        "pdf_sha256",
        "parse_sha256",
        "markdown_sha256",
        "jsonld_sha256",
        "ontology_version",
        "graph_iri",
        "value_count",
        "crop_count",
        "claim_count",
        "point_count",
        "state",
        "failed_stage",
        "reason_code",
        "staged_at",
        "committed_at",
        "vocabulary_term_count",
        "vocabulary_unmapped_count",
        "vocabulary_conflicted_count",
        "vocabulary_append_refused_count",
    )


def test_the_stage_columns_are_the_blessed_seven_plus_the_version(database: Database) -> None:
    columns = tuple(row[1] for row in database.query("PRAGMA table_info(stages)"))
    assert columns == STAGE_COLUMNS
    assert columns == (
        "publication_id",
        "stage",
        "seq",
        "state",
        "reason_code",
        "duration_ms",
        "started_at",
        "stage_order_version",
    )


def test_the_seam_is_typed_to_the_s04_contracts_and_a_dummy_implements_it() -> None:
    hints = get_type_hints(Stage.run)
    assert hints == {"context": Publication, "return": StageRow}
    # a concrete implementation is assignable to the protocol (mypy checks this) and is an
    # instance of it at run time (the protocol is runtime_checkable)
    stage: Stage = DummyStage("parse")
    assert isinstance(stage, Stage)


def test_a_dummy_stage_row_round_trips_through_the_stages_table(database: Database) -> None:
    write_publication(database, make_staged())
    row = asyncio.run(DummyStage("parse").run(make_staged()))
    assert isinstance(row, StageRow) and row.seq == STAGE_ORDER.index("parse") + 1

    write_stage(database, row)
    assert read_stage(database, PUBLICATION_ID, "parse") == row
    assert read_stages_for_publication(database, PUBLICATION_ID) == [row]
    assert read_stage(database, PUBLICATION_ID, "graph") is None


def test_a_publication_row_round_trips_and_advances_idempotently(database: Database) -> None:
    staged = make_staged()
    write_publication(database, staged)
    write_publication(database, staged)  # idempotent
    assert read_publication(database, PUBLICATION_ID) == staged
    assert read_publications(database) == [staged]

    committed = make_staged(
        state="committed",
        pdf_sha256="b" * 64,
        parse_sha256="c" * 64,
        markdown_sha256="d" * 64,
        jsonld_sha256="e" * 64,
        ontology_version="ont-1",
        graph_iri=f"https://martes.invalid/publication/{PUBLICATION_ID}",
        value_count=3,
        crop_count=2,
        claim_count=1,
        point_count=1,
        committed_at=COMMITTED_AT,
    )
    write_publication(database, committed)
    write_publication(database, committed)  # idempotent
    assert read_publication(database, PUBLICATION_ID) == committed
    assert database.query("SELECT count(*) FROM publications") == [(1,)]


def test_a_stage_write_is_idempotent(database: Database) -> None:
    write_publication(database, make_staged())
    row = StageRow(
        publication_id=PUBLICATION_ID,
        stage="parse",
        seq=2,
        state="ok",
        reason_code=None,
        duration_ms=5,
        started_at=STARTED_AT,
    )
    write_stage(database, row)
    write_stage(database, row)
    assert database.query("SELECT count(*) FROM stages") == [(1,)]
    assert read_stages_for_publication(database, PUBLICATION_ID) == [row]


def test_clearing_a_publication_leaves_no_row_from_a_previous_run(database: Database) -> None:
    """A re-run starts with no inherited rows (FU-M3-121).

    The table is keyed by (publication, stage), so a publication re-run under a new stage order
    would otherwise keep the later stages the first run wrote. Clearing removes only that
    publication's rows.
    """
    write_publication(database, make_staged())
    other = "pub_" + "b" * 32
    write_publication(database, make_staged(publication_id=other))
    stale = StageRow(
        publication_id=PUBLICATION_ID,
        stage="publish",
        seq=12,
        state="failed",
        reason_code="publication_without_claims",
        duration_ms=1,
        started_at=STARTED_AT,
    )
    fresh = StageRow(
        publication_id=other,
        stage="parse",
        seq=2,
        state="ok",
        reason_code=None,
        duration_ms=1,
        started_at=STARTED_AT,
    )
    write_stage(database, stale)
    write_stage(database, fresh)
    assert clear_stages_for_publication(database, PUBLICATION_ID) == 1
    assert read_stages_for_publication(database, PUBLICATION_ID) == []
    assert read_stages_for_publication(database, other) == [fresh]


def test_a_stage_row_requires_its_publication(database: Database) -> None:
    orphan = StageRow(
        publication_id="pub_" + "f" * 32,
        stage="parse",
        seq=2,
        state="ok",
        reason_code=None,
        duration_ms=0,
        started_at=STARTED_AT,
    )
    with pytest.raises(sqlite3.IntegrityError):
        write_stage(database, orphan)


def test_a_publication_identity_is_fixed_and_its_row_is_kept(database: Database) -> None:
    write_publication(database, make_staged())
    for column, value in (
        ("publication_id", "pub_" + "c" * 32),
        ("doi", "10.9999/other"),
        ("inbox_job_id", "inbox:run9:1"),
    ):
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            # ``column`` is one of this test's fixed literals, never input (S608 is a false hit).
            conn.execute(f"UPDATE publications SET {column} = ?", (value,))  # noqa: S608
    with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
        conn.execute("DELETE FROM publications")
    assert read_publication(database, PUBLICATION_ID) is not None


def test_a_failed_publication_round_trips_with_its_reason(database: Database) -> None:
    failed = make_staged(state="failed", failed_stage="parse", reason_code="parser_failed")
    write_publication(database, failed)
    assert read_publication(database, PUBLICATION_ID) == failed


def _insert_publication(database: Database, **over: Any) -> None:
    values: dict[str, Any] = {
        "publication_id": PUBLICATION_ID,
        "doi": "10.1234/example",
        "inbox_job_id": "inbox:run1:1",
        "state": "staged",
        "failed_stage": None,
        "reason_code": None,
        "value_count": 0,
        "staged_at": STAGED_AT,
    }
    values.update(over)
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO publications (publication_id, doi, inbox_job_id, pdf_sha256,"
            " parse_sha256, markdown_sha256, jsonld_sha256, ontology_version, graph_iri,"
            " value_count, crop_count, claim_count, point_count, state, failed_stage,"
            " reason_code, staged_at, committed_at)"
            " VALUES (?, ?, ?, NULL, NULL, NULL, NULL, NULL, NULL, ?, 0, 0, 0, ?, ?, ?, ?, NULL)",
            (
                values["publication_id"],
                values["doi"],
                values["inbox_job_id"],
                values["value_count"],
                values["state"],
                values["failed_stage"],
                values["reason_code"],
                values["staged_at"],
            ),
        )


def test_the_publication_table_keeps_the_blessed_failure_pair_and_closed_state(
    database: Database,
) -> None:
    for bad in (
        {"state": "unknown"},
        {"state": "failed", "failed_stage": "parse"},  # a failure names its reason code
        {"state": "failed", "reason_code": "parser_failed"},  # a failure names its stage
        {"state": "staged", "reason_code": "parser_failed"},  # a reason without a stage
        {"value_count": -1},
    ):
        with pytest.raises(sqlite3.IntegrityError):
            _insert_publication(database, **bad)
    assert database.query("SELECT count(*) FROM publications") == [(0,)]


def _insert_stage(database: Database, **over: Any) -> None:
    values: dict[str, Any] = {
        "publication_id": PUBLICATION_ID,
        "stage": "parse",
        "seq": 2,
        "state": "ok",
        "reason_code": None,
        "duration_ms": 0,
        "started_at": STARTED_AT,
    }
    values.update(over)
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO stages (publication_id, stage, seq, state, reason_code, duration_ms,"
            " started_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                values["publication_id"],
                values["stage"],
                values["seq"],
                values["state"],
                values["reason_code"],
                values["duration_ms"],
                values["started_at"],
            ),
        )


def test_the_stage_table_keeps_the_blessed_shapes(database: Database) -> None:
    write_publication(database, make_staged())
    for bad in (
        {"stage": "unknown"},
        {"seq": len(STAGE_ORDER) + 1},
        {"state": "skipped"},  # only transcribe may be skipped
        {"state": "failed"},  # a failure carries its reason code
        {"state": "ok", "reason_code": "parser_failed"},  # a success carries none
        {"reason_code": "Not_A_Code"},  # the reason is a closed lowercase code
        {"duration_ms": -1},
    ):
        with pytest.raises(sqlite3.IntegrityError):
            _insert_stage(database, **bad)
    _insert_stage(database, stage="transcribe", seq=3, state="skipped")  # the one legal skip
    assert database.query("SELECT count(*) FROM stages") == [(1,)]


# --- S-V2: the two-order dispatch and the vocabulary stats -------------------------------------


def test_a_historical_seq_eleven_row_validates_under_v1_and_a_new_row_is_seq_twelve(
    database: Database,
) -> None:
    write_publication(database, make_staged())
    assert STAGE_ORDER_V1.index("publish") + 1 == 11
    assert STAGE_ORDER.index("publish") + 1 == 12

    historical = StageRow(
        publication_id=PUBLICATION_ID,
        stage="publish",
        seq=11,
        state="ok",
        reason_code=None,
        duration_ms=0,
        started_at=STARTED_AT,
        stage_order_version=1,
    )
    write_stage(database, historical)
    assert read_stage(database, PUBLICATION_ID, "publish") == historical

    current = StageRow(
        publication_id=PUBLICATION_ID,
        stage="publish",
        seq=12,
        state="ok",
        reason_code=None,
        duration_ms=0,
        started_at=STARTED_AT,
    )
    assert current.stage_order_version == 2  # the current order is the default
    write_stage(database, current)
    assert read_stage(database, PUBLICATION_ID, "publish") == current


def test_a_v1_row_cannot_name_ontology_and_the_current_order_places_it_at_seq_six() -> None:
    # `ontology` is not in the historical order, so a version-1 row naming it is refused.
    with pytest.raises(ValidationError):
        StageRow(
            publication_id=PUBLICATION_ID,
            stage="ontology",
            seq=6,
            state="ok",
            reason_code=None,
            duration_ms=0,
            started_at=STARTED_AT,
            stage_order_version=1,
        )
    # In the current order `ontology` is seq 6 and shifts `resolve` to 7.
    assert STAGE_ORDER.index("ontology") + 1 == 6
    assert STAGE_ORDER.index("resolve") + 1 == 7


def test_the_vocabulary_stats_round_trip_and_default_to_zero(database: Database) -> None:
    write_publication(database, make_staged())
    # Unwritten stats are stored NULL (the migration helper can only emit NULL)…
    assert database.query(
        "SELECT vocabulary_term_count, vocabulary_unmapped_count,"
        " vocabulary_conflicted_count, vocabulary_append_refused_count FROM publications"
    ) == [(None, None, None, None)]
    # …and the read helper maps NULL to 0.
    assert read_vocabulary_stats(database, PUBLICATION_ID) == VocabularyStats(0, 0, 0, 0)

    stats = VocabularyStats(
        term_count=5, unmapped_count=1, conflicted_count=0, append_refused_count=2
    )
    write_vocabulary_stats(database, PUBLICATION_ID, stats)
    assert read_vocabulary_stats(database, PUBLICATION_ID) == stats

    # Advancing the publication row does not touch the stats (write_publication omits them).
    write_publication(
        database,
        make_staged(state="failed", failed_stage="parse", reason_code="parser_failed"),
    )
    assert read_vocabulary_stats(database, PUBLICATION_ID) == stats


def test_vocabulary_stats_refuse_an_unknown_publication(database: Database) -> None:
    with pytest.raises(ValueError):
        write_vocabulary_stats(database, "pub_" + "f" * 32, VocabularyStats(1, 0, 0, 0))
