"""The stage row (``martes.stage/2``; the design record).

One row per (publication, stage), carrying the stage's terminal state — the D8 "stage rows"
evidence and O-OPS-1's falsification target (the design record). It was a **new
component** at version 1; the ontology stage moves it to version 2 with a persisted
``stage_order_version`` column, so a recorded v1 data directory is rebuilt by ``state.migrations``
before ``apply_schema`` can raise ``SchemaMismatch``. The columns are the documented seven plus that
one, in the documented order.

The row belongs to a publication, so ``publication_id`` references ``publications`` and
``ensure_stage_schema`` creates that table first. ``seq`` is the stage's place in the contract's
fixed ``STAGE_ORDER`` for the row's own ``stage_order_version``; the write path takes a validated
:class:`martes.contracts.stage.Stage`, so ``seq`` is derived from ``stage`` by the contract and the
row is re-validated into one on read — the contract stays the one home of the derivation, and the
table just bounds ``seq`` to the places of the current order. A historical row keeps its seq and
its version 1, so it validates under the eleven-stage order.

``write_stage`` is an upsert on ``(publication_id, stage)``: one row per stage, so re-running a
stage leaves one row with the same content rather than a duplicate. The table pins the closed
state vocabulary (``ok`` / ``failed`` / ``skipped``), that a failure carries its reason code and
only ``transcribe`` may be skipped — the shapes the contract also enforces.
"""

from __future__ import annotations

from typing import Any, Final

from pydantic import ValidationError

from martes.contracts.stage import STAGE_ORDER, Stage
from martes.state.database import Database
from martes.state.publication_schema import ensure_publication_schema

__all__ = [
    "STAGES_COMPONENT",
    "STAGES_SCHEMA_VERSION",
    "STAGE_COLUMNS",
    "clear_stages_for_publication",
    "ensure_stage_schema",
    "read_stage",
    "read_stages_for_publication",
    "stage_control_ddl",
    "stage_table_ddl",
    "write_stage",
]

STAGES_COMPONENT: Final = "stages"
# Version 2 (V2): a persisted `stage_order_version` column. A recorded version that is not 1 or
# this version is refused; ``state.migrations`` owns the v1 rebuild (historical rows keep seq 11
# and version 1).
STAGES_SCHEMA_VERSION: Final = 2

_STAGE_NAMES_SQL: Final = ", ".join(f"'{name}'" for name in STAGE_ORDER)

# Every column the stage row has, in the documented order (the design record) with the
# version column appended. A schema test pins this set; no existing column is renamed or reordered.
STAGE_COLUMNS: Final = (
    "publication_id",
    "stage",
    "seq",
    "state",
    "reason_code",
    "duration_ms",
    "started_at",
    "stage_order_version",
)


def stage_table_ddl(name: str) -> str:
    """The stage ``CREATE TABLE`` for ``name`` (a temp name during the migration rebuild)."""
    return f"""
    CREATE TABLE {name} (
        publication_id TEXT NOT NULL REFERENCES publications (publication_id)
            CHECK (length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'
                   AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'),
        stage TEXT NOT NULL CHECK (stage IN ({_STAGE_NAMES_SQL})),
        seq INTEGER NOT NULL CHECK (seq BETWEEN 1 AND {len(STAGE_ORDER)}),
        state TEXT NOT NULL CHECK (state IN ('ok', 'failed', 'skipped')),
        reason_code TEXT CHECK (reason_code IS NULL OR (length(reason_code) BETWEEN 1 AND 64
            AND reason_code GLOB '[a-z]*' AND reason_code NOT GLOB '*[^a-z0-9_]*')),
        duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
        started_at TEXT NOT NULL CHECK (length(started_at) = 20),
        stage_order_version INTEGER NOT NULL DEFAULT 1
            CHECK (stage_order_version IN (1, 2)),
        PRIMARY KEY (publication_id, stage),
        CHECK ((state = 'failed') = (reason_code IS NOT NULL)),
        CHECK (NOT (state = 'skipped' AND stage <> 'transcribe'))
    ) STRICT
    """


def stage_control_ddl(name: str) -> tuple[str, ...]:
    """The stage index, for ``name``; the primary-key autoindex is re-created by the table."""
    return (f"CREATE INDEX stages_publication ON {name} (publication_id, seq)",)


_DDL: Final = (stage_table_ddl("stages"), *stage_control_ddl("stages"))

_INSERT: Final = (
    "INSERT INTO stages (publication_id, stage, seq, state, reason_code, duration_ms, started_at,"
    " stage_order_version)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT (publication_id, stage) DO UPDATE SET"
    " seq = excluded.seq, state = excluded.state, reason_code = excluded.reason_code,"
    " duration_ms = excluded.duration_ms, started_at = excluded.started_at,"
    " stage_order_version = excluded.stage_order_version"
)
_SELECT: Final = (
    "SELECT publication_id, stage, seq, state, reason_code, duration_ms, started_at,"
    " stage_order_version FROM stages"
)
_DELETE: Final = "DELETE FROM stages WHERE publication_id = ?"


def ensure_stage_schema(database: Database) -> None:
    """Create the stage table if this database has none (idempotent).

    The publication table is created first: every stage row references the publication it
    belongs to.
    """
    ensure_publication_schema(database)
    database.apply_schema(STAGES_COMPONENT, STAGES_SCHEMA_VERSION, _DDL)


def write_stage(database: Database, row: Stage) -> Stage:
    """Insert or replace one validated ``martes.stage/2`` row on ``(publication_id, stage)``.

    The caller holds the validated contract, so ``seq`` already follows the fixed order and the
    terminal state already carries its reason code; this keeps the table's own shape load-bearing
    by accepting a ``Stage`` and nothing else. Re-writing the same stage leaves one row
    (idempotent). An unknown ``publication_id`` is refused by the foreign key.
    """
    if not isinstance(row, Stage):
        raise TypeError("the stages table keeps a Stage contract only")
    with database.transaction() as conn:
        conn.execute(
            _INSERT,
            (
                row.publication_id,
                row.stage,
                row.seq,
                row.state,
                row.reason_code,
                row.duration_ms,
                row.started_at,
                row.stage_order_version,
            ),
        )
    return row


def _row_for(values: tuple[Any, ...]) -> Stage:
    """Re-validate a stored row back into its contract (the row is the contract's fields)."""
    publication_id, stage, seq, state, reason_code, duration_ms, started_at, version = values
    try:
        return Stage(
            publication_id=publication_id,
            stage=stage,  # the table CHECK pins the closed set
            seq=seq,
            state=state,  # the table CHECK pins the closed set
            reason_code=reason_code,
            duration_ms=duration_ms,
            started_at=started_at,
            stage_order_version=version,  # the table CHECK pins {1, 2}
        )
    except ValidationError:
        raise ValueError("the stored row no longer satisfies martes.stage/2") from None


def read_stage(database: Database, publication_id: str, stage: str) -> Stage | None:
    """One stage row, validated on the way out, or ``None``."""
    rows = database.query(
        _SELECT + " WHERE publication_id = ? AND stage = ?", (publication_id, stage)
    )
    if not rows:
        return None
    return _row_for(rows[0])


def read_stages_for_publication(database: Database, publication_id: str) -> list[Stage]:
    """Every stage row the publication has, in the fixed stage order."""
    rows = database.query(_SELECT + " WHERE publication_id = ? ORDER BY seq", (publication_id,))
    return [_row_for(values) for values in rows]


def clear_stages_for_publication(database: Database, publication_id: str) -> int:
    """Delete a publication's stage rows so a new run inherits none from a previous one.

    The table is keyed ``(publication_id, stage)`` with no run column, so a second run of the same
    publication would otherwise keep the later stages the first run wrote (FU-M3-121). A run's
    stage set must be the stages that run reached; the write is one delete on that publication.
    """
    with database.transaction() as conn:
        cursor = conn.execute(_DELETE, (publication_id,))
    return cursor.rowcount
