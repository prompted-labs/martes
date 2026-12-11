"""The evidence and snapshot tables (design C-07, T-4, T-5; DoD 5 (d); plan S-43).

Three tables, all append-only (a trigger refuses ``UPDATE`` and ``DELETE``):

* ``evidence_record`` -- one stored public database observation: the ``EvidenceRecord`` contract
  fields plus the ``fetch_run_id`` of the run that fetched it, the ``anchor`` inside the source
  record, and the ``body_sha256`` of the source record as received. **No raw response body is
  kept**: the body is hashed and dropped. Every ``db:`` evidence id has exactly one
  ``fetch_run_id``, and it names a real run row (foreign key), so the P-2 predicate ("a cited
  ``db:`` id has ``fetch_run_id`` equal to the result's ``run_id``") is a column comparison.
* ``evidence_snapshot`` and ``evidence_snapshot_member`` -- one frozen snapshot and its member
  ids. The id is computed by ``martes.evidence.snapshot`` (a hash of the sorted
  ``(evidence_id, content_hash)`` pairs and the registry version); this module only stores it.

**Only the C-07 ``martes.evidence`` package writes these tables** (design C-07: "only writer of
evidence rows"); nothing else calls ``insert_evidence`` or ``insert_snapshot``. The run row
(``martes.state.runs``) must exist before evidence is inserted for it.

No column holds request text: every field is a closed pattern, a registry id, a number or a hash.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from martes.contracts.evidence import EvidenceRecord
from martes.state.database import Database
from martes.state.runs import ensure_runs

__all__ = [
    "EVIDENCE_COLUMNS",
    "EVIDENCE_COMPONENT",
    "EVIDENCE_SCHEMA_VERSION",
    "SnapshotRow",
    "StoredEvidence",
    "ensure_evidence_schema",
    "insert_evidence",
    "insert_snapshot",
    "read_evidence_by_ids",
    "read_evidence_for_run",
    "read_snapshot_row",
    "read_snapshot_members",
]

EVIDENCE_COMPONENT: Final = "evidence"
# Version 2 (S-43p) adds ``space_group``. state/ has no in-place migration (``apply_schema`` raises
# ``SchemaMismatch`` on a different recorded version, and the tables are append-only), so a data
# directory created at version 1 is refused rather than half-read; M1 has not shipped.
EVIDENCE_SCHEMA_VERSION: Final = 2

_RUN_ID: Final = r"^[0-9a-z]{1,64}$"
_SHA256: Final = r"^[0-9a-f]{64}$"
_TS_MS: Final = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$"
_ANCHOR: Final = r"^[A-Za-z0-9_.\-]{1,96}$"
_VERSION: Final = r"^[0-9]+\.[0-9]+\.[0-9]+$"

# Every column of ``evidence_record``, in table order. A schema test pins this set.
EVIDENCE_COLUMNS: Final = (
    "evidence_id",
    "fetch_run_id",
    "kind",
    "provider",
    "source_record_id",
    "anchor",
    "formula",
    "space_group",
    "property",
    "value",
    "unit",
    "database_version",
    "source_url",
    "retrieved_at",
    "body_sha256",
    "content_hash",
)

_DDL: Final = (
    """
    CREATE TABLE evidence_record (
        evidence_id TEXT PRIMARY KEY CHECK (evidence_id GLOB 'db:*'),
        fetch_run_id TEXT NOT NULL REFERENCES runs (run_id),
        kind TEXT NOT NULL CHECK (kind IN ('property', 'composition')),
        provider TEXT NOT NULL,
        source_record_id TEXT NOT NULL,
        anchor TEXT NOT NULL,
        formula TEXT NOT NULL,
        space_group INTEGER CHECK (space_group IS NULL OR space_group BETWEEN 1 AND 230),
        property TEXT,
        value REAL,
        unit TEXT,
        database_version TEXT,
        source_url TEXT NOT NULL,
        retrieved_at TEXT NOT NULL,
        body_sha256 TEXT NOT NULL
            CHECK (length(body_sha256) = 64 AND body_sha256 NOT GLOB '*[^0-9a-f]*'),
        content_hash TEXT NOT NULL
            CHECK (length(content_hash) = 64 AND content_hash NOT GLOB '*[^0-9a-f]*'),
        CHECK ((kind = 'property') = (property IS NOT NULL)),
        CHECK ((kind = 'property') = (value IS NOT NULL)),
        CHECK ((kind = 'property') = (unit IS NOT NULL))
    ) STRICT
    """,
    "CREATE INDEX evidence_record_run ON evidence_record (fetch_run_id, evidence_id)",
    """
    CREATE TABLE evidence_snapshot (
        snapshot_id TEXT PRIMARY KEY
            CHECK (length(snapshot_id) = 64 AND snapshot_id NOT GLOB '*[^0-9a-f]*'),
        registry_version TEXT NOT NULL,
        frozen_at TEXT NOT NULL,
        member_count INTEGER NOT NULL CHECK (member_count >= 0)
    ) STRICT
    """,
    """
    CREATE TABLE evidence_snapshot_member (
        snapshot_id TEXT NOT NULL REFERENCES evidence_snapshot (snapshot_id),
        evidence_id TEXT NOT NULL REFERENCES evidence_record (evidence_id),
        PRIMARY KEY (snapshot_id, evidence_id)
    ) STRICT
    """,
    *(
        f"""
        CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table}
        BEGIN
            SELECT RAISE(ABORT, 'evidence tables are append-only');
        END
        """
        for table in ("evidence_record", "evidence_snapshot", "evidence_snapshot_member")
    ),
    *(
        f"""
        CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table}
        BEGIN
            SELECT RAISE(ABORT, 'evidence tables are append-only');
        END
        """
        for table in ("evidence_record", "evidence_snapshot", "evidence_snapshot_member")
    ),
)


class StoredEvidence(BaseModel):
    """One ``evidence_record`` row: the contract record and the fields the table adds."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    record: EvidenceRecord
    fetch_run_id: str = Field(pattern=_RUN_ID)
    anchor: str = Field(pattern=_ANCHOR)
    body_sha256: str = Field(pattern=_SHA256)

    @model_validator(mode="after")
    def _id_shape(self) -> Self:
        if not self.record.evidence_id.startswith("db:"):
            raise ValueError("a database evidence id starts with 'db:'")
        return self


class SnapshotRow(BaseModel):
    """One ``evidence_snapshot`` row."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    snapshot_id: str = Field(pattern=_SHA256)
    registry_version: str = Field(pattern=_VERSION)
    frozen_at: str = Field(pattern=_TS_MS)
    member_count: int = Field(ge=0)


_INSERT_EVIDENCE: Final = (
    "INSERT INTO evidence_record (evidence_id, fetch_run_id, kind, provider, source_record_id,"
    " anchor, formula, space_group, property, value, unit, database_version, source_url,"
    " retrieved_at, body_sha256, content_hash)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_SELECT_EVIDENCE: Final = (
    "SELECT evidence_id, fetch_run_id, kind, provider, source_record_id, anchor, formula,"
    " space_group, property, value, unit, database_version, source_url, retrieved_at,"
    " body_sha256, content_hash FROM evidence_record"
)


def ensure_evidence_schema(database: Database) -> None:
    """Create the evidence and snapshot tables if absent (idempotent).

    The run-row table is created first: evidence rows reference it.
    """
    ensure_runs(database)
    database.apply_schema(EVIDENCE_COMPONENT, EVIDENCE_SCHEMA_VERSION, _DDL)


def _stored(row: tuple[object, ...]) -> StoredEvidence:
    (
        evidence_id,
        fetch_run_id,
        kind,
        provider,
        source_record_id,
        anchor,
        formula,
        space_group,
        prop,
        value,
        unit,
        database_version,
        source_url,
        retrieved_at,
        body_sha256,
        content_hash,
    ) = row
    record = EvidenceRecord.model_validate(
        {
            "evidence_id": evidence_id,
            "kind": kind,
            "provider": provider,
            "source_record_id": source_record_id,
            "formula": formula,
            "space_group": space_group,
            "property": prop,
            "value": value,
            "unit": unit,
            "database_version": database_version,
            "source_url": source_url,
            "retrieved_at": retrieved_at,
            "content_hash": content_hash,
        },
    )
    return StoredEvidence(
        record=record,
        fetch_run_id=str(fetch_run_id),
        anchor=str(anchor),
        body_sha256=str(body_sha256),
    )


def insert_evidence(database: Database, rows: Sequence[StoredEvidence]) -> int:
    """Append evidence rows in one transaction; return how many were written.

    An id that already exists is an ``sqlite3.IntegrityError`` and the whole batch rolls back:
    evidence ids are run-scoped and content-derived, so a duplicate is a caller defect.
    """
    with database.transaction() as conn:
        for row in rows:
            r = row.record
            conn.execute(
                _INSERT_EVIDENCE,
                (
                    r.evidence_id,
                    row.fetch_run_id,
                    r.kind,
                    r.provider,
                    r.source_record_id,
                    row.anchor,
                    r.formula,
                    r.space_group,
                    r.property,
                    r.value,
                    r.unit,
                    r.database_version,
                    r.source_url,
                    r.retrieved_at,
                    row.body_sha256,
                    r.content_hash,
                ),
            )
    return len(rows)


def read_evidence_for_run(database: Database, run_id: str) -> list[StoredEvidence]:
    """Every evidence row the run fetched, ordered by evidence id."""
    rows = database.query(
        _SELECT_EVIDENCE + " WHERE fetch_run_id = ? ORDER BY evidence_id", (run_id,)
    )
    return [_stored(row) for row in rows]


def read_evidence_by_ids(database: Database, ids: Sequence[str]) -> list[StoredEvidence]:
    """The rows for ``ids`` that exist, ordered by evidence id (unknown ids are absent)."""
    found: list[StoredEvidence] = []
    for start in range(0, len(ids), 200):
        chunk = list(ids[start : start + 200])
        marks = ",".join("?" for _ in chunk)
        rows = database.query(
            _SELECT_EVIDENCE + f" WHERE evidence_id IN ({marks})",  # noqa: S608 -- marks only
            chunk,
        )
        found.extend(_stored(row) for row in rows)
    return sorted(found, key=lambda s: s.record.evidence_id)


def insert_snapshot(database: Database, row: SnapshotRow, member_ids: Sequence[str]) -> bool:
    """Store a frozen snapshot and its members once; return ``False`` if the id already exists.

    The id is content-derived, so an existing id holds the same members and nothing is written.
    """
    if row.member_count != len(member_ids):
        raise ValueError("the member count is the number of member ids")
    with database.transaction() as conn:
        if conn.execute(
            "SELECT 1 FROM evidence_snapshot WHERE snapshot_id = ?", (row.snapshot_id,)
        ).fetchone():
            return False
        conn.execute(
            "INSERT INTO evidence_snapshot (snapshot_id, registry_version, frozen_at,"
            " member_count) VALUES (?, ?, ?, ?)",
            (row.snapshot_id, row.registry_version, row.frozen_at, row.member_count),
        )
        for evidence_id in member_ids:
            conn.execute(
                "INSERT INTO evidence_snapshot_member (snapshot_id, evidence_id) VALUES (?, ?)",
                (row.snapshot_id, evidence_id),
            )
    return True


def read_snapshot_row(database: Database, snapshot_id: str) -> SnapshotRow | None:
    rows = database.query(
        "SELECT snapshot_id, registry_version, frozen_at, member_count FROM evidence_snapshot"
        " WHERE snapshot_id = ?",
        (snapshot_id,),
    )
    if not rows:
        return None
    sid, version, frozen_at, count = rows[0]
    return SnapshotRow(
        snapshot_id=sid, registry_version=version, frozen_at=frozen_at, member_count=count
    )


def read_snapshot_members(database: Database, snapshot_id: str) -> list[str]:
    """The member evidence ids of a snapshot, sorted."""
    rows = database.query(
        "SELECT evidence_id FROM evidence_snapshot_member WHERE snapshot_id = ?"
        " ORDER BY evidence_id",
        (snapshot_id,),
    )
    return [str(row[0]) for row in rows]
