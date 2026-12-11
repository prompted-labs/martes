"""The append-only ``term_mappings`` log (design round 1 §2; Ruling 5 §2; plan V2).

One row per appended ``martes.term_mapping/1`` entry. The log is global and **append-only**: a
mapping is never edited or deleted, only superseded by a later append for the same source term, so
two triggers refuse ``UPDATE`` and ``DELETE``. ``entry_seq`` is the append order, and V10 computes
``mapping_digest`` over the rows in that order.

This is a **new** component at version 1. V2 owns the DDL; V10 appends entries and writes the
matching HMAC audit row. The row mirrors the design record's entry fields:
``source_term_id``, ``target_kind``/``target_ref``, ``relation``, ``status``, the ``evidence_kind``,
``origin_publication`` and the per-term ``scope``/``confirmed_for`` grant. ``confirmed_for`` is a
JSON array of publication ids (``"[]"`` when none); a wildcard is refused here as well as at the
contract, so no grant can reach ``"*"`` by the state path.

``status = mapped_core`` is model-proposed and inert until a review-confirmed append; the state
table records the append, the activation rule belongs to the mapping module (V10).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from typing import Any, Final, get_args

from martes.contracts.term_mapping import (
    EvidenceKind,
    MappingRelation,
    MappingStatus,
    TargetKind,
)
from martes.state.database import Database

__all__ = [
    "TERM_MAPPINGS_COMPONENT",
    "TERM_MAPPINGS_SCHEMA_VERSION",
    "TERM_MAPPING_COLUMNS",
    "TermMappingRow",
    "append_term_mapping",
    "ensure_term_mapping_schema",
    "read_term_mappings",
]

TERM_MAPPINGS_COMPONENT: Final = "term_mappings"
# New component, version 1 (V2). It has no predecessor, so ``state.migrations`` never rebuilds it.
TERM_MAPPINGS_SCHEMA_VERSION: Final = 1


def _in(values: tuple[str, ...]) -> str:
    """A SQL ``IN`` list from a contract's closed union, so the DDL cannot drift from it."""
    return "(" + ", ".join(f"'{value}'" for value in values) + ")"


TERM_MAPPING_COLUMNS: Final = (
    "entry_seq",
    "source_term_id",
    "target_kind",
    "target_ref",
    "relation",
    "status",
    "evidence_kind",
    "origin_publication",
    "scope",
    "confirmed_for",
    "created_at",
)

_PUBLICATION_CHECK: Final = (
    "length(origin_publication) = 36 AND substr(origin_publication, 1, 4) = 'pub_'"
    " AND substr(origin_publication, 5) NOT GLOB '*[^0-9a-f]*'"
)
_TERM_ID_CHECK: Final = (
    "length(source_term_id) = 36 AND substr(source_term_id, 1, 4) = 'trm_'"
    " AND substr(source_term_id, 5) NOT GLOB '*[^0-9a-f]*'"
)

_DDL: Final = (
    f"""
    CREATE TABLE term_mappings (
        entry_seq INTEGER PRIMARY KEY,
        source_term_id TEXT NOT NULL CHECK ({_TERM_ID_CHECK}),
        target_kind TEXT NOT NULL
            CHECK (target_kind IN {_in(get_args(TargetKind))}),
        target_ref TEXT NOT NULL
            CHECK (length(target_ref) BETWEEN 1 AND 2048
                   AND target_ref NOT GLOB '*[^!-~]*'),
        relation TEXT NOT NULL CHECK (relation IN {_in(get_args(MappingRelation))}),
        status TEXT NOT NULL
            CHECK (status IN {_in(get_args(MappingStatus))}),
        evidence_kind TEXT NOT NULL
            CHECK (evidence_kind IN {_in(get_args(EvidenceKind))}),
        origin_publication TEXT
            CHECK (origin_publication IS NULL OR ({_PUBLICATION_CHECK})),
        scope TEXT NOT NULL DEFAULT 'global' CHECK (scope = 'global'),
        confirmed_for TEXT NOT NULL DEFAULT '[]'
            CHECK (substr(confirmed_for, 1, 1) = '[' AND substr(confirmed_for, -1, 1) = ']'
                   AND confirmed_for NOT LIKE '%"*"%'),
        created_at TEXT NOT NULL CHECK (length(created_at) = 20)
    ) STRICT
    """,
    "CREATE INDEX term_mappings_source ON term_mappings (source_term_id, entry_seq)",
    """
    CREATE TRIGGER term_mappings_are_append_only
    BEFORE UPDATE ON term_mappings
    BEGIN
        SELECT RAISE(ABORT, 'term mapping rows are append-only');
    END
    """,
    """
    CREATE TRIGGER term_mappings_cannot_be_deleted
    BEFORE DELETE ON term_mappings
    BEGIN
        SELECT RAISE(ABORT, 'term mapping rows are append-only');
    END
    """,
)

_INSERT: Final = (
    "INSERT INTO term_mappings (source_term_id, target_kind, target_ref, relation, status,"
    " evidence_kind, origin_publication, scope, confirmed_for, created_at)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_SELECT: Final = (
    "SELECT entry_seq, source_term_id, target_kind, target_ref, relation, status, evidence_kind,"
    " origin_publication, scope, confirmed_for, created_at FROM term_mappings"
)


@dataclass(frozen=True)
class TermMappingRow:
    """One appended mapping entry. ``entry_seq`` is assigned by the table, never chosen."""

    source_term_id: str
    target_kind: TargetKind
    target_ref: str
    relation: MappingRelation
    status: MappingStatus
    evidence_kind: EvidenceKind
    created_at: str
    origin_publication: str | None = None
    scope: str = "global"
    confirmed_for: tuple[str, ...] = ()
    entry_seq: int | None = None


def ensure_term_mapping_schema(database: Database) -> None:
    """Create the mapping log if this database has none (idempotent)."""
    database.apply_schema(TERM_MAPPINGS_COMPONENT, TERM_MAPPINGS_SCHEMA_VERSION, _DDL)


def append_term_mapping(database: Database, row: TermMappingRow) -> TermMappingRow:
    """Append one mapping entry and return it with its assigned ``entry_seq``.

    An append is never an update: the triggers refuse ``UPDATE``/``DELETE``, and a caller cannot
    choose the sequence. ``confirmed_for`` is serialised as a JSON array; a wildcard grant is
    refused here before the table's own CHECK sees it.
    """
    if not isinstance(row, TermMappingRow):
        raise TypeError("the mapping log keeps TermMappingRow rows only")
    if row.entry_seq is not None:
        raise ValueError("an append cannot choose its entry_seq")
    if "*" in row.confirmed_for:
        raise ValueError("a mapping confirmation cannot be a wildcard")
    confirmed = json.dumps(list(row.confirmed_for), separators=(",", ":"))
    with database.transaction() as conn:
        cursor = conn.execute(
            _INSERT,
            (
                row.source_term_id,
                row.target_kind,
                row.target_ref,
                row.relation,
                row.status,
                row.evidence_kind,
                row.origin_publication,
                row.scope,
                confirmed,
                row.created_at,
            ),
        )
        entry_seq = int(cursor.lastrowid or 0)
    return replace(row, confirmed_for=tuple(row.confirmed_for), entry_seq=entry_seq)


def _row_for(values: tuple[Any, ...]) -> TermMappingRow:
    """A stored row as the writer's own shape (the table's CHECKs pin every field)."""
    (
        entry_seq,
        source_term_id,
        target_kind,
        target_ref,
        relation,
        status,
        evidence_kind,
        origin_publication,
        scope,
        confirmed_for,
        created_at,
    ) = values
    parsed = json.loads(str(confirmed_for))
    if not isinstance(parsed, list):
        raise ValueError("the stored confirmation is not a list")
    return TermMappingRow(
        source_term_id=str(source_term_id),
        target_kind=target_kind,  # the table CHECK pins the closed set
        target_ref=str(target_ref),
        relation=relation,  # the table CHECK pins the closed set
        status=status,  # the table CHECK pins the closed set
        evidence_kind=evidence_kind,  # the table CHECK pins the closed set
        created_at=str(created_at),
        origin_publication=None if origin_publication is None else str(origin_publication),
        scope=str(scope),
        confirmed_for=tuple(str(item) for item in parsed),
        entry_seq=int(entry_seq),
    )


def read_term_mappings(database: Database) -> list[TermMappingRow]:
    """Every mapping entry, in append order (the order ``mapping_digest`` is computed over)."""
    return [_row_for(values) for values in database.query(_SELECT + " ORDER BY entry_seq")]
