"""The ``entity_merges`` component: provenance rows, review status, immutability (plan S12).

The table keeps exactly the contract's ten columns and pins the shapes the contract's fields have:
a deterministic row keeps its key and needs no review, a merge names its rule/prompt/model. The
junctions hold the source and evidence lists (no free-text column). The provenance columns are
immutable and rows are kept; only ``review_status`` moves, so a review confirmation and a repeated
write each leave one row.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

import pytest

from martes.contracts.entity_identity import EntityIdentity
from martes.entity import MergeRefusal, propose_merge, with_review_status
from martes.state.database import Database
from martes.state.datadir import prepare_data_directory
from martes.state.entity_merge_schema import (
    ENTITY_MERGE_COLUMNS,
    ENTITY_MERGE_EVIDENCE_COLUMNS,
    ENTITY_MERGE_SOURCE_COLUMNS,
    ENTITY_MERGES_COMPONENT,
    ENTITY_MERGES_SCHEMA_VERSION,
    ensure_entity_merge_schema,
    read_entity_identities,
    read_entity_identity,
    read_review_status,
    write_entity_identity,
)
from martes.state.errors import SchemaMismatch
from martes.state.migrations import migrate_state

CREATED_AT = "2026-12-07T10:00:00Z"
EVIDENCE = "val_" + "a" * 32


def _deterministic(material_key: str = "O2|Ti1") -> EntityIdentity:
    return EntityIdentity(
        entity_id="mat_" + "1" * 32,
        material_key=material_key,
        model_assisted=False,
        source_entity_ids=[],
        rule_id=None,
        rule_version=None,
        evidence_ids=[],
        review_status="confirmed",
        prompt_id=None,
        prompt_version=None,
        model_tag=None,
        created_at=CREATED_AT,
    )


def _merge() -> EntityIdentity:
    outcome = propose_merge(
        ["anatase", "TiO2"],
        rule_id="alias_to_formula",
        rule_version="1.0.0",
        prompt_id="entity.disambiguate",
        prompt_version="1.0.0",
        model_tag="qwen3:4b",
        evidence_ids=[EVIDENCE],
        created_at=CREATED_AT,
    )
    assert not isinstance(outcome, MergeRefusal)
    return outcome


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_entity_merge_schema(db)
    try:
        yield db
    finally:
        db.close()


def test_the_component_creates_at_version_2(database: Database) -> None:
    assert database.query("SELECT component, version FROM schema_versions") == [
        (ENTITY_MERGES_COMPONENT, ENTITY_MERGES_SCHEMA_VERSION)
    ]
    assert ENTITY_MERGES_SCHEMA_VERSION == 2
    ensure_entity_merge_schema(database)  # idempotent
    with pytest.raises(SchemaMismatch):
        database.apply_schema(ENTITY_MERGES_COMPONENT, 1, ())


def test_the_columns_are_the_contract_fields(database: Database) -> None:
    assert tuple(row[1] for row in database.query("PRAGMA table_info(entity_merges)")) == (
        ENTITY_MERGE_COLUMNS
    )
    assert tuple(row[1] for row in database.query("PRAGMA table_info(entity_merge_sources)")) == (
        ENTITY_MERGE_SOURCE_COLUMNS
    )
    assert (
        tuple(row[1] for row in database.query("PRAGMA table_info(entity_merge_evidence)"))
        == ENTITY_MERGE_EVIDENCE_COLUMNS
    )


def test_a_merge_round_trips_with_its_sources_and_evidence(database: Database) -> None:
    row = _merge()
    write_entity_identity(database, row)
    assert read_entity_identity(database, row.entity_id) == row
    assert read_entity_identities(database) == [row]
    assert read_review_status(database, row.entity_id) == "pending"
    assert read_entity_identity(database, "mat_" + "f" * 32) is None
    assert read_review_status(database, "mat_" + "f" * 32) is None


def test_a_deterministic_identity_round_trips_without_junctions(database: Database) -> None:
    row = _deterministic()
    write_entity_identity(database, row)
    assert read_entity_identity(database, row.entity_id) == row
    assert database.query("SELECT count(*) FROM entity_merge_sources") == [(0,)]
    assert database.query("SELECT count(*) FROM entity_merge_evidence") == [(0,)]


def test_a_composite_material_key_round_trips(database: Database) -> None:
    row = _deterministic("Mo1/Mo3|P1")
    write_entity_identity(database, row)
    stored = read_entity_identity(database, row.entity_id)
    assert stored == row
    assert stored is not None and stored.material_key == "Mo1/Mo3|P1"
    assert read_review_status(database, row.entity_id) == "confirmed"


def test_a_write_is_idempotent_and_a_review_moves_only_the_status(database: Database) -> None:
    row = _merge()
    write_entity_identity(database, row)
    write_entity_identity(database, row)
    assert database.query("SELECT count(*) FROM entity_merges") == [(1,)]
    assert database.query("SELECT count(*) FROM entity_merge_sources") == [(1,)]
    assert database.query("SELECT count(*) FROM entity_merge_evidence") == [(1,)]

    write_entity_identity(database, with_review_status(row, "confirmed"))
    assert read_review_status(database, row.entity_id) == "confirmed"
    stored = read_entity_identity(database, row.entity_id)
    assert stored is not None
    assert stored.entity_id == row.entity_id
    assert stored.source_entity_ids == row.source_entity_ids


def _insert(database: Database, **over: Any) -> None:
    values: dict[str, Any] = {
        "entity_id": "mat_" + "2" * 32,
        "material_key": "O2|Ti1",
        "model_assisted": 1,
        "rule_id": "alias_to_formula",
        "rule_version": "1.0.0",
        "review_status": "pending",
        "prompt_id": "entity.disambiguate",
        "prompt_version": "1.0.0",
        "model_tag": "qwen3:4b",
        "created_at": CREATED_AT,
    }
    values.update(over)
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO entity_merges (entity_id, material_key, model_assisted, rule_id,"
            " rule_version, review_status, prompt_id, prompt_version, model_tag, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            tuple(values[column] for column in ENTITY_MERGE_COLUMNS),
        )


@pytest.mark.parametrize(
    "bad",
    [
        {"review_status": "unknown"},
        {"model_assisted": 2},
        {"model_assisted": 0},  # a deterministic row needs its key and no merge provenance
        {"model_assisted": 0, "review_status": "confirmed", "material_key": None},
        {"model_assisted": 1, "rule_id": None},
        {"created_at": "2026-12-07T10:00:00.000Z"},
        {"entity_id": "pub_" + "2" * 32},
        {"material_key": "o2|ti1"},
    ],
)
def test_the_table_keeps_the_contract_shapes(database: Database, bad: dict[str, Any]) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        _insert(database, **bad)
    assert database.query("SELECT count(*) FROM entity_merges") == [(0,)]


def test_junction_rows_are_shaped_and_never_self_sourced(database: Database) -> None:
    row = _merge()
    write_entity_identity(database, row)
    for statement, params in (
        (
            "INSERT INTO entity_merge_sources (entity_id, source_entity_id) VALUES (?, ?)",
            (row.entity_id, row.entity_id),
        ),
        (
            "INSERT INTO entity_merge_sources (entity_id, source_entity_id) VALUES (?, ?)",
            (row.entity_id, "mat_bad"),
        ),
        (
            "INSERT INTO entity_merge_evidence (entity_id, evidence_id) VALUES (?, ?)",
            (row.entity_id, "has space"),
        ),
    ):
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            conn.execute(statement, params)


def test_provenance_is_fixed_and_rows_are_kept(database: Database) -> None:
    row = _merge()
    write_entity_identity(database, row)
    for column, value in (
        ("material_key", "O4|Ti2"),
        ("rule_id", "other_rule"),
        ("created_at", "2026-12-07T11:00:00Z"),
    ):
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            conn.execute(
                f"UPDATE entity_merges SET {column} = ?",  # noqa: S608
                (value,),
            )
    for table in ("entity_merge_sources", "entity_merge_evidence", "entity_merges"):
        with pytest.raises(sqlite3.IntegrityError), database.transaction() as conn:
            conn.execute(f"DELETE FROM {table}")  # noqa: S608
    assert read_entity_identity(database, row.entity_id) == row


# The v1 ``entity_merges`` DDL, verbatim from the pre-S9h tree: the ``material_key`` CHECK admits
# ``[A-Za-z0-9|.]`` only, so a composite key (``Mo1/Mo3|P1``) is refused. The migration test builds
# this half state (a real data directory holds it) rather than asserting against the v2 DDL.
_V1_ENTITY_MERGES_DDL: Final = (
    """
    CREATE TABLE entity_merges (
        entity_id TEXT PRIMARY KEY
            CHECK (length(entity_id) = 36 AND substr(entity_id, 1, 4) = 'mat_'
                   AND substr(entity_id, 5) NOT GLOB '*[^0-9a-f]*'),
        material_key TEXT
            CHECK (material_key IS NULL OR (length(material_key) BETWEEN 2 AND 512
                   AND material_key GLOB '[A-Z]*'
                   AND material_key NOT GLOB '*[^A-Za-z0-9|.]*')),
        model_assisted INTEGER NOT NULL CHECK (model_assisted IN (0, 1)),
        rule_id TEXT
            CHECK (rule_id IS NULL OR (length(rule_id) BETWEEN 1 AND 64
                   AND rule_id GLOB '[a-z]*' AND rule_id NOT GLOB '*[^a-z0-9_]*')),
        rule_version TEXT
            CHECK (rule_version IS NULL OR (length(rule_version) BETWEEN 1 AND 64
                   AND rule_version NOT GLOB '*[^A-Za-z0-9._+\\-]*')),
        review_status TEXT NOT NULL CHECK (review_status IN ('confirmed', 'pending', 'refused')),
        prompt_id TEXT
            CHECK (prompt_id IS NULL OR (length(prompt_id) BETWEEN 1 AND 128
                   AND prompt_id GLOB '[A-Za-z0-9]*'
                   AND prompt_id NOT GLOB '*[^A-Za-z0-9_.:\\-]*')),
        prompt_version TEXT
            CHECK (prompt_version IS NULL OR (length(prompt_version) BETWEEN 5 AND 14
                   AND prompt_version GLOB '*.*.*'
                   AND prompt_version NOT GLOB '*[^0-9.]*')),
        model_tag TEXT
            CHECK (model_tag IS NULL OR (length(model_tag) BETWEEN 1 AND 128
                   AND model_tag GLOB '[A-Za-z0-9]*'
                   AND model_tag NOT GLOB '*[^A-Za-z0-9_.:\\-]*')),
        created_at TEXT NOT NULL
            CHECK (created_at GLOB '????-??-??T??:??:??Z'),
        CHECK (
            (model_assisted = 0 AND material_key IS NOT NULL AND review_status = 'confirmed'
             AND rule_id IS NULL AND rule_version IS NULL AND prompt_id IS NULL
             AND prompt_version IS NULL AND model_tag IS NULL)
            OR
            (model_assisted = 1 AND rule_id IS NOT NULL AND rule_version IS NOT NULL
             AND prompt_id IS NOT NULL AND prompt_version IS NOT NULL AND model_tag IS NOT NULL)
        )
    ) STRICT
    """,
    "CREATE INDEX entity_merges_review ON entity_merges (review_status, created_at)",
    """
    CREATE TABLE entity_merge_sources (
        entity_id TEXT NOT NULL REFERENCES entity_merges (entity_id),
        source_entity_id TEXT NOT NULL
            CHECK (length(source_entity_id) = 36 AND substr(source_entity_id, 1, 4) = 'mat_'
                   AND substr(source_entity_id, 5) NOT GLOB '*[^0-9a-f]*'
                   AND source_entity_id <> entity_id),
        PRIMARY KEY (entity_id, source_entity_id)
    ) STRICT
    """,
    """
    CREATE TABLE entity_merge_evidence (
        entity_id TEXT NOT NULL REFERENCES entity_merges (entity_id),
        evidence_id TEXT NOT NULL
            CHECK (length(evidence_id) BETWEEN 1 AND 128
                   AND evidence_id GLOB '[A-Za-z0-9]*'
                   AND evidence_id NOT GLOB '*[^A-Za-z0-9_.:\\-]*'),
        PRIMARY KEY (entity_id, evidence_id)
    ) STRICT
    """,
    """
    CREATE TRIGGER entity_merges_provenance_is_fixed
    BEFORE UPDATE OF entity_id, material_key, model_assisted, rule_id, rule_version,
        prompt_id, prompt_version, model_tag, created_at ON entity_merges
    BEGIN
        SELECT RAISE(ABORT, 'a merge row provenance column cannot change');
    END
    """,
    """
    CREATE TRIGGER entity_merges_are_kept
    BEFORE DELETE ON entity_merges
    BEGIN
        SELECT RAISE(ABORT, 'an entity identity row cannot be deleted');
    END
    """,
    """
    CREATE TRIGGER entity_merge_sources_are_kept
    BEFORE DELETE ON entity_merge_sources
    BEGIN
        SELECT RAISE(ABORT, 'an entity identity row cannot be deleted');
    END
    """,
    """
    CREATE TRIGGER entity_merge_evidence_are_kept
    BEFORE DELETE ON entity_merge_evidence
    BEGIN
        SELECT RAISE(ABORT, 'an entity identity row cannot be deleted');
    END
    """,
)

_ROW_COLUMNS: Final = (
    "entity_id, material_key, model_assisted, rule_id, rule_version,"
    " review_status, prompt_id, prompt_version, model_tag, created_at"
)


def test_a_v1_entity_merges_table_migrates_to_v2(tmp_path: Path) -> None:
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    merge_id = "mat_" + "4" * 32
    source_id = "mat_" + "5" * 32
    try:
        with database.transaction() as conn:
            for statement in _V1_ENTITY_MERGES_DDL:
                conn.execute(statement)
            conn.execute(
                "INSERT INTO schema_versions (component, version, applied_at) VALUES (?, 1, ?)",
                (ENTITY_MERGES_COMPONENT, CREATED_AT),
            )
            conn.execute(
                "INSERT INTO entity_merges (entity_id, material_key, model_assisted, rule_id,"
                " rule_version, review_status, prompt_id, prompt_version, model_tag, created_at)"
                " VALUES (?, 'O2|Ti1', 1, 'alias_to_formula', '1.0.0', 'pending',"
                " 'entity.disambiguate', '1.0.0', 'qwen3:4b', ?)",
                (merge_id, CREATED_AT),
            )
            conn.execute(
                "INSERT INTO entity_merge_sources (entity_id, source_entity_id) VALUES (?, ?)",
                (merge_id, source_id),
            )
            conn.execute(
                "INSERT INTO entity_merge_evidence (entity_id, evidence_id) VALUES (?, ?)",
                (merge_id, EVIDENCE),
            )
        rows_before = database.query(f"SELECT {_ROW_COLUMNS} FROM entity_merges")  # noqa: S608
        sources_before = database.query(
            "SELECT entity_id, source_entity_id FROM entity_merge_sources"
        )
        evidence_before = database.query("SELECT entity_id, evidence_id FROM entity_merge_evidence")

        migrate_state(database)

        assert database.query(
            "SELECT version FROM schema_versions WHERE component = ?",
            (ENTITY_MERGES_COMPONENT,),
        ) == [(ENTITY_MERGES_SCHEMA_VERSION,)]
        # Every row in the rebuilt table and both junction tables survived.
        assert database.query(f"SELECT {_ROW_COLUMNS} FROM entity_merges") == rows_before  # noqa: S608
        assert (
            database.query("SELECT entity_id, source_entity_id FROM entity_merge_sources")
            == sources_before
        )
        assert (
            database.query("SELECT entity_id, evidence_id FROM entity_merge_evidence")
            == evidence_before
        )
        # All four triggers and both indexes are present after the rebuild.
        controls = {
            row[0]
            for row in database.query(
                "SELECT name FROM sqlite_master WHERE type IN ('trigger', 'index')"
            )
        }
        assert {
            "entity_merges_provenance_is_fixed",
            "entity_merges_are_kept",
            "entity_merge_sources_are_kept",
            "entity_merge_evidence_are_kept",
            "entity_merges_review",
            "sqlite_autoindex_entity_merges_1",
        } <= controls
        # The pre-migration backup was written.
        backups = sorted((directory.root / "backup").glob("pre-migration-*.sqlite3"))
        assert len(backups) == 1
        assert backups[0].stat().st_size > 0

        # The reason the migration exists: a composite key now writes and reads back.
        composite = _deterministic("Mo1/Mo3|P1")
        write_entity_identity(database, composite)
        assert read_entity_identity(database, composite.entity_id) == composite

        # A second run is idempotent: no version move and no second backup.
        migrate_state(database)
        assert database.query(
            "SELECT version FROM schema_versions WHERE component = ?",
            (ENTITY_MERGES_COMPONENT,),
        ) == [(ENTITY_MERGES_SCHEMA_VERSION,)]
        assert len(sorted((directory.root / "backup").glob("pre-migration-*.sqlite3"))) == 1
    finally:
        database.close()
