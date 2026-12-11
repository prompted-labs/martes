"""The entity identity and merge provenance table (``entity_merges``; design §B.3; plan S12).

A deterministic identity needs no row: its key is recomputable and its id is the key's hash. This
component records **merges** — the ``martes.entity_identity/1`` rows a model-assisted alias
produces — with their provenance and their review status, so the publish gate can ask whether an
entity whose key is not recomputable has been confirmed (design round 1 §2.5; H-2). The table also
accepts a deterministic row (the contract permits one) so the component round-trips the whole
contract, but writing one is optional and the load-bearing rows are merges. It was a new component
at version 1; S9h widens the ``material_key`` CHECK to admit the composite separator ``/`` (a
resolved composite mention such as ``Mo1/Mo3|P1``) and moves the component to version 2, rebuilt by
``state.migrations`` before ``apply_schema`` can raise ``SchemaMismatch``.

**Column shapes, not state.** The contract owns the row's invariants (a deterministic row keeps
its key and needs no review; a merge names its rule, prompt and model). The table pins what a
column is — the id shapes, the closed review vocabulary, the model-assisted flag and the
deterministic-versus-merge pair — plus the one provenance rule the row cannot express alone: a
merge's provenance columns are immutable. ``review_status`` is the **only** mutable column, so a
review confirmation moves the row and a re-write of the same row is idempotent; the row cannot be
deleted (the knowledge-store permanence rule targets ``entity_merges``).

**Lists are their own tables.** ``source_entity_ids`` and ``evidence_ids`` are bounded lists in
the contract, so they are junction tables, not free-text columns — the design keeps this table a
closed DDL with no free-text column. A merge row's ``source_entity_id`` is never its own
``entity_id`` (the contract's rule, pinned here too).
"""

from __future__ import annotations

from typing import Any, Final

from pydantic import ValidationError

from martes.contracts.entity_identity import EntityIdentity, ReviewStatus
from martes.state.database import Database

__all__ = [
    "ENTITY_MERGE_COLUMNS",
    "ENTITY_MERGES_COMPONENT",
    "ENTITY_MERGES_SCHEMA_VERSION",
    "ENTITY_MERGE_EVIDENCE_COLUMNS",
    "ENTITY_MERGE_SOURCE_COLUMNS",
    "ensure_entity_merge_schema",
    "entity_merge_control_ddl",
    "entity_merge_table_ddl",
    "read_entity_identities",
    "read_entity_identity",
    "read_review_status",
    "write_entity_identity",
]

ENTITY_MERGES_COMPONENT: Final = "entity_merges"
# Version 2 (S9h): ``material_key`` admits the composite separator ``/`` so the resolve stage can
# write a resolved composite mention (``Mo1/Mo3|P1``). A recorded v1 is rebuilt by
# ``state.migrations``; any other recorded version still raises ``SchemaMismatch``.
ENTITY_MERGES_SCHEMA_VERSION: Final = 2

# Every column the identity row has, in the contract's field order. A schema test pins this set.
ENTITY_MERGE_COLUMNS: Final = (
    "entity_id",
    "material_key",
    "model_assisted",
    "rule_id",
    "rule_version",
    "review_status",
    "prompt_id",
    "prompt_version",
    "model_tag",
    "created_at",
)
ENTITY_MERGE_SOURCE_COLUMNS: Final = ("entity_id", "source_entity_id")
ENTITY_MERGE_EVIDENCE_COLUMNS: Final = ("entity_id", "evidence_id")

_RECORD_SHAPE: Final = (
    "length({name}) BETWEEN 1 AND 128 AND {name} GLOB '[A-Za-z0-9]*'"
    " AND {name} NOT GLOB '*[^A-Za-z0-9_.:\\-]*'"
)
_ENTITY_SHAPE: Final = (
    "length({name}) = 36 AND substr({name}, 1, 4) = 'mat_'"
    " AND substr({name}, 5) NOT GLOB '*[^0-9a-f]*'"
)


def entity_merge_table_ddl(name: str) -> str:
    """The ``entity_merges`` table ``CREATE`` for ``name`` (a temp name during a rebuild)."""
    return f"""
    CREATE TABLE {name} (
        entity_id TEXT PRIMARY KEY CHECK ({_ENTITY_SHAPE.format(name="entity_id")}),
        material_key TEXT
            CHECK (material_key IS NULL OR (length(material_key) BETWEEN 2 AND 512
                   AND material_key GLOB '[A-Z]*'
                   AND material_key NOT GLOB '*[^A-Za-z0-9|./]*')),
        model_assisted INTEGER NOT NULL CHECK (model_assisted IN (0, 1)),
        rule_id TEXT
            CHECK (rule_id IS NULL OR (length(rule_id) BETWEEN 1 AND 64
                   AND rule_id GLOB '[a-z]*' AND rule_id NOT GLOB '*[^a-z0-9_]*')),
        rule_version TEXT
            CHECK (rule_version IS NULL OR (length(rule_version) BETWEEN 1 AND 64
                   AND rule_version NOT GLOB '*[^A-Za-z0-9._+\\-]*')),
        review_status TEXT NOT NULL CHECK (review_status IN ('confirmed', 'pending', 'refused')),
        prompt_id TEXT CHECK (prompt_id IS NULL OR ({_RECORD_SHAPE.format(name="prompt_id")})),
        prompt_version TEXT
            CHECK (prompt_version IS NULL OR (length(prompt_version) BETWEEN 5 AND 14
                   AND prompt_version GLOB '*.*.*'
                   AND prompt_version NOT GLOB '*[^0-9.]*')),
        model_tag TEXT CHECK (model_tag IS NULL OR ({_RECORD_SHAPE.format(name="model_tag")})),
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
    """


def entity_merge_control_ddl(name: str) -> tuple[str, ...]:
    """The ``entity_merges`` review index and its two triggers, for ``name``.

    The junction tables are not rebuilt by a migration, so their tables and triggers stay in
    ``_JUNCTION_DDL`` and are created only on a fresh install.
    """
    return (
        f"CREATE INDEX entity_merges_review ON {name} (review_status, created_at)",
        f"""
    CREATE TRIGGER entity_merges_provenance_is_fixed
    BEFORE UPDATE OF entity_id, material_key, model_assisted, rule_id, rule_version,
        prompt_id, prompt_version, model_tag, created_at ON {name}
    BEGIN
        SELECT RAISE(ABORT, 'a merge row provenance column cannot change');
    END
    """,
        f"""
    CREATE TRIGGER entity_merges_are_kept
    BEFORE DELETE ON {name}
    BEGIN
        SELECT RAISE(ABORT, 'an entity identity row cannot be deleted');
    END
    """,
    )


_JUNCTION_DDL: Final = (
    f"""
    CREATE TABLE entity_merge_sources (
        entity_id TEXT NOT NULL REFERENCES entity_merges (entity_id),
        source_entity_id TEXT NOT NULL
            CHECK ({_ENTITY_SHAPE.format(name="source_entity_id")}
                   AND source_entity_id <> entity_id),
        PRIMARY KEY (entity_id, source_entity_id)
    ) STRICT
    """,
    f"""
    CREATE TABLE entity_merge_evidence (
        entity_id TEXT NOT NULL REFERENCES entity_merges (entity_id),
        evidence_id TEXT NOT NULL CHECK ({_RECORD_SHAPE.format(name="evidence_id")}),
        PRIMARY KEY (entity_id, evidence_id)
    ) STRICT
    """,
    *(
        f"""
        CREATE TRIGGER {table}_are_kept
        BEFORE DELETE ON {table}
        BEGIN
            SELECT RAISE(ABORT, 'an entity identity row cannot be deleted');
        END
        """
        for table in ("entity_merge_sources", "entity_merge_evidence")
    ),
)

_DDL: Final = (
    entity_merge_table_ddl("entity_merges"),
    *entity_merge_control_ddl("entity_merges"),
    *_JUNCTION_DDL,
)

_INSERT: Final = (
    "INSERT INTO entity_merges (entity_id, material_key, model_assisted, rule_id, rule_version,"
    " review_status, prompt_id, prompt_version, model_tag, created_at)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT (entity_id) DO UPDATE SET review_status = excluded.review_status"
)
_INSERT_SOURCE: Final = (
    "INSERT OR IGNORE INTO entity_merge_sources (entity_id, source_entity_id) VALUES (?, ?)"
)
_INSERT_EVIDENCE: Final = (
    "INSERT OR IGNORE INTO entity_merge_evidence (entity_id, evidence_id) VALUES (?, ?)"
)
_SELECT: Final = (
    "SELECT entity_id, material_key, model_assisted, rule_id, rule_version, review_status,"
    " prompt_id, prompt_version, model_tag, created_at FROM entity_merges"
)


def ensure_entity_merge_schema(database: Database) -> None:
    """Migrate a recorded v1 first, then create the identity tables if absent.

    The migration runs **before** ``apply_schema`` so the backup is taken before any
    ``SchemaMismatch`` could fire.
    """
    # Local import: ``state.migrations`` imports the DDL builders from this module.
    from martes.state.migrations import migrate_state

    migrate_state(database)
    database.apply_schema(ENTITY_MERGES_COMPONENT, ENTITY_MERGES_SCHEMA_VERSION, _DDL)


def write_entity_identity(database: Database, identity: EntityIdentity) -> EntityIdentity:
    """Insert or re-write one validated ``martes.entity_identity/1`` row; return the row.

    The caller holds the validated contract, so the row's invariants (deterministic or merge,
    provenance present, source and evidence lists bounded) are already enforced. The provenance
    columns are fixed: a re-write of the same row updates only ``review_status``, and the junction
    rows are inserted once. A review confirmation therefore moves the status and never the id.
    """
    if not isinstance(identity, EntityIdentity):
        raise TypeError("the entity_merges table keeps an EntityIdentity contract only")
    with database.transaction() as conn:
        conn.execute(
            _INSERT,
            (
                identity.entity_id,
                identity.material_key,
                int(identity.model_assisted),
                identity.rule_id,
                identity.rule_version,
                identity.review_status,
                identity.prompt_id,
                identity.prompt_version,
                identity.model_tag,
                identity.created_at,
            ),
        )
        conn.executemany(
            _INSERT_SOURCE,
            [(identity.entity_id, source) for source in identity.source_entity_ids],
        )
        conn.executemany(
            _INSERT_EVIDENCE,
            [(identity.entity_id, evidence) for evidence in identity.evidence_ids],
        )
    return identity


def _row_for(database: Database, values: tuple[Any, ...]) -> EntityIdentity:
    """Re-validate a stored row and its junctions back into the contract."""
    (
        entity_id,
        material_key,
        model_assisted,
        rule_id,
        rule_version,
        review_status,
        prompt_id,
        prompt_version,
        model_tag,
        created_at,
    ) = values
    sources = database.query(
        "SELECT source_entity_id FROM entity_merge_sources WHERE entity_id = ?"
        " ORDER BY source_entity_id",
        (entity_id,),
    )
    evidence = database.query(
        "SELECT evidence_id FROM entity_merge_evidence WHERE entity_id = ? ORDER BY evidence_id",
        (entity_id,),
    )
    try:
        return EntityIdentity(
            entity_id=entity_id,
            material_key=material_key,
            model_assisted=bool(model_assisted),
            source_entity_ids=[row[0] for row in sources],
            rule_id=rule_id,
            rule_version=rule_version,
            evidence_ids=[row[0] for row in evidence],
            review_status=review_status,  # the table CHECK pins the closed set
            prompt_id=prompt_id,
            prompt_version=prompt_version,
            model_tag=model_tag,
            created_at=created_at,
        )
    except ValidationError:
        raise ValueError("the stored row no longer satisfies martes.entity_identity/1") from None


def read_entity_identity(database: Database, entity_id: str) -> EntityIdentity | None:
    """One identity row, validated on the way out, or ``None`` for a deterministic entity."""
    rows = database.query(_SELECT + " WHERE entity_id = ?", (entity_id,))
    if not rows:
        return None
    return _row_for(database, rows[0])


def read_entity_identities(database: Database) -> list[EntityIdentity]:
    """Every recorded identity row, oldest first, for the review listing."""
    rows = database.query(_SELECT + " ORDER BY created_at, entity_id")
    return [_row_for(database, values) for values in rows]


def read_review_status(database: Database, entity_id: str) -> ReviewStatus | None:
    """The recorded review status of an identity, or ``None`` when it has no row.

    ``None`` means the identity is deterministic (its key is recomputable, so it needs no review)
    or unknown to this store; the publish gate decides which by also reading the entity's key.
    """
    identity = read_entity_identity(database, entity_id)
    return None if identity is None else identity.review_status
