"""The brief row (manifest C2, ``martes.brief/1``; design:629; plan S-96).

One row per helper child's brief — a **new component** at version 1; no other component's
schema is versioned or re-shaped here. The row carries exactly the C2 whitelist: the run that
produced it, the angle the child ran under (resolved to ``{id, version, sha256}`` from
martes's own prompt registry by the caller — never from model output, so no model can mint a
template hash), the ``summary_text`` synthesised from martes-fetched page content or evidence
ids, the nominated DOIs (the brief's only actionable field), ``created_at``, and the pinned
contract version.

**No provider text field exists, by the table's shape.** The columns are a closed set and no
column is or holds a provider ``url``, ``title`` or ``snippet`` (G1 amendment 2 §2; F-49):
``nominated_dois`` is stored as the canonical JSON **array** of DOI-shape-validated strings —
no object key exists for provider text to ride in — and ``summary_text``'s provenance rule is
pinned on the ``martes.brief/1`` contract it stores (a search result is a pointer, never a
quotation).

Rows are append-only: a trigger refuses ``UPDATE`` and ``DELETE``. The brief's ``run_id``
references the run row, so a run exists before any brief is written for it.

**The child-outcome rows** are a sibling surface in their own ``brief_outcomes`` component (a
fresh component at version 1, so an existing database gains it without a migration). One row
per helper-child attempt records the attempt's ``outcome`` (``ok``, ``dropped`` or ``failed``)
and the ``reason_code``/``error_type`` pair the ``brief`` stage line names — the durable sink a
stage counter (in-process only) or a truncated console stream cannot be. Like the brief row,
it has no provider-text column.
"""

from __future__ import annotations

import json
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from martes.contracts._types import (
    Identifier,
    Prose,
    Sha256Hex,
    UtcTimestamp,
    VersionLabel,
)
from martes.contracts.brief import CONTRACT_ID, Brief
from martes.contracts.provider import Doi
from martes.state.database import Database
from martes.state.runs import ensure_runs

__all__ = [
    "BRIEF_COLUMNS",
    "BRIEF_OUTCOME_COLUMNS",
    "BRIEF_OUTCOMES_COMPONENT",
    "BRIEF_OUTCOMES_SCHEMA_VERSION",
    "BRIEFS_COMPONENT",
    "BRIEFS_SCHEMA_VERSION",
    "BriefAngleRef",
    "BriefOutcomeRow",
    "BriefRow",
    "ensure_brief_outcome_schema",
    "ensure_brief_schema",
    "read_brief_outcomes_for_run",
    "read_briefs_for_run",
    "write_brief",
    "write_brief_outcome",
]

BRIEFS_COMPONENT: Final = "briefs"
# New component, version 1 (S-96). A different recorded version raises SchemaMismatch; the
# state layer has no migration path.
BRIEFS_SCHEMA_VERSION: Final = 1

# The child-outcome surface is its own component at version 1, beside the brief rows it
# complements. It is a **new** component rather than a new table in ``briefs``: a component's
# DDL is applied once, so adding a table to ``briefs`` would leave every database already
# recorded at ``briefs`` v1 without it, and bumping ``briefs`` to v2 would refuse those
# databases outright (no migration path exists). A fresh component creates on an existing
# database without re-shaping the brief surface it sits beside.
BRIEF_OUTCOMES_COMPONENT: Final = "brief_outcomes"
BRIEF_OUTCOMES_SCHEMA_VERSION: Final = 1

_RUN_ID: Final = r"^[0-9a-z]{1,64}$"

# Every column the brief row has, in table order. A schema test pins this set (manifest C2).
BRIEF_COLUMNS: Final = (
    "run_id",
    "angle_id",
    "angle_version",
    "angle_sha256",
    "summary_text",
    "nominated_dois",
    "created_at",
    "contract_version",
)

# Every column a child-outcome row has, in table order. A schema test pins this set: the row
# records a child attempt's terminal reason, never any provider text.
BRIEF_OUTCOME_COLUMNS: Final = (
    "run_id",
    "angle_id",
    "outcome",
    "reason_code",
    "error_type",
    "created_at",
)

_DDL: Final = (
    f"""
    CREATE TABLE brief (
        run_id TEXT NOT NULL REFERENCES runs (run_id),
        angle_id TEXT NOT NULL
            CHECK (length(angle_id) BETWEEN 1 AND 64 AND angle_id NOT GLOB '*[^0-9a-z_]*'),
        angle_version TEXT NOT NULL CHECK (length(angle_version) BETWEEN 1 AND 64),
        angle_sha256 TEXT NOT NULL
            CHECK (length(angle_sha256) = 64 AND angle_sha256 NOT GLOB '*[^0-9a-f]*'),
        summary_text TEXT NOT NULL CHECK (length(summary_text) BETWEEN 1 AND 4000),
        nominated_dois TEXT NOT NULL,
        created_at TEXT NOT NULL,
        contract_version TEXT NOT NULL CHECK (contract_version = '{CONTRACT_ID}')
    ) STRICT
    """,
    "CREATE INDEX brief_run ON brief (run_id, created_at)",
    """
    CREATE TRIGGER brief_is_kept
    BEFORE UPDATE ON brief
    BEGIN
        SELECT RAISE(ABORT, 'brief rows are append-only');
    END
    """,
    """
    CREATE TRIGGER brief_cannot_be_deleted
    BEFORE DELETE ON brief
    BEGIN
        SELECT RAISE(ABORT, 'brief rows are append-only');
    END
    """,
)


_OUTCOME_DDL: Final = (
    """
    CREATE TABLE brief_outcome (
        run_id TEXT NOT NULL REFERENCES runs (run_id),
        angle_id TEXT NOT NULL
            CHECK (length(angle_id) BETWEEN 1 AND 64 AND angle_id NOT GLOB '*[^0-9a-z_]*'),
        outcome TEXT NOT NULL CHECK (outcome IN ('ok', 'dropped', 'failed')),
        reason_code TEXT NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 64),
        error_type TEXT
            CHECK (error_type IS NULL OR length(error_type) BETWEEN 1 AND 64),
        created_at TEXT NOT NULL
    ) STRICT
    """,
    "CREATE INDEX brief_outcome_run ON brief_outcome (run_id, created_at)",
    """
    CREATE TRIGGER brief_outcome_is_kept
    BEFORE UPDATE ON brief_outcome
    BEGIN
        SELECT RAISE(ABORT, 'brief outcome rows are append-only');
    END
    """,
    """
    CREATE TRIGGER brief_outcome_cannot_be_deleted
    BEFORE DELETE ON brief_outcome
    BEGIN
        SELECT RAISE(ABORT, 'brief outcome rows are append-only');
    END
    """,
)


class BriefAngleRef(BaseModel):
    """The angle as martes's own registry resolves it: identity, version, hash. The caller
    resolves it; no model output can mint these values."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    id: Identifier
    version: VersionLabel
    sha256: Sha256Hex


class BriefRow(BaseModel):
    """One ``brief`` row as written and read back: the brief contract's fields under martes's
    own provenance (running run, resolved angle, created time, pinned contract version)."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    run_id: str = Field(pattern=_RUN_ID)
    angle: BriefAngleRef
    summary_text: Prose
    nominated_dois: list[Doi] = Field(max_length=64)
    created_at: UtcTimestamp
    contract_version: Literal["martes.brief/1"]


class BriefOutcomeRow(BaseModel):
    """One child attempt's terminal outcome, as written and read back.

    ``outcome`` is ``ok`` (a brief was accepted), ``dropped`` (the child ended and the run
    continued) or ``failed`` (the child's failure ends the run). ``reason_code`` and
    ``error_type`` are the pair the ``brief`` stage line names — the closed codes
    (``martes.agents.helpers.audit.failure_reason_of``); ``ok`` carries no error type. No
    provider text has a column to ride in.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    run_id: str = Field(pattern=_RUN_ID)
    angle_id: Identifier
    outcome: Literal["ok", "dropped", "failed"]
    reason_code: str = Field(min_length=1, max_length=64)
    error_type: str | None = Field(default=None, min_length=1, max_length=64)
    created_at: UtcTimestamp


_INSERT: Final = (
    "INSERT INTO brief (run_id, angle_id, angle_version, angle_sha256, summary_text,"
    " nominated_dois, created_at, contract_version)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
)
_SELECT: Final = (
    "SELECT run_id, angle_id, angle_version, angle_sha256, summary_text, nominated_dois,"
    " created_at, contract_version FROM brief WHERE run_id = ? ORDER BY created_at"
)
_OUTCOME_INSERT: Final = (
    "INSERT INTO brief_outcome (run_id, angle_id, outcome, reason_code, error_type, created_at)"
    " VALUES (?, ?, ?, ?, ?, ?)"
)
_OUTCOME_SELECT: Final = (
    "SELECT run_id, angle_id, outcome, reason_code, error_type, created_at"
    " FROM brief_outcome WHERE run_id = ? ORDER BY created_at"
)


def _canonical_dois(value: list[Doi]) -> str:
    """The canonical JSON array of the validated DOI strings (no object key exists)."""
    return json.dumps(list(value), separators=(",", ":"), sort_keys=True)


def _row_for(values: tuple[Any, ...]) -> BriefRow:
    (
        run_id,
        angle_id,
        angle_version,
        angle_sha256,
        summary_text,
        nominated_dois_json,
        created_at,
        contract_version,
    ) = values
    return BriefRow(
        run_id=str(run_id),
        angle=BriefAngleRef(id=str(angle_id), version=str(angle_version), sha256=str(angle_sha256)),
        summary_text=str(summary_text),
        nominated_dois=[str(doi) for doi in json.loads(str(nominated_dois_json))],
        created_at=str(created_at),
        contract_version=contract_version,  # the table CHECK pins the value verbatim
    )


def ensure_brief_schema(database: Database) -> None:
    """Create the brief table if this database has none (idempotent).

    The run-row table is created first: brief rows reference the run that produced them.
    """
    ensure_runs(database)
    database.apply_schema(BRIEFS_COMPONENT, BRIEFS_SCHEMA_VERSION, _DDL)


def write_brief(
    database: Database,
    brief: Brief,
    *,
    run_id: str,
    angle: BriefAngleRef,
    created_at: str,
) -> BriefRow:
    """Append one brief row for a validated ``martes.brief/1`` contract; return the row.

    ``angle`` must be martes's resolution of ``brief.angle`` itself — the id is cross-checked,
    the version and hash are the caller's registry facts, never model output. An unknown
    ``run_id`` is refused by the foreign key.
    """
    if brief.angle != angle.id:
        raise ValueError("the brief's angle is the angle stored with it")
    row = BriefRow(
        run_id=run_id,
        angle=angle,
        summary_text=brief.summary_text,
        nominated_dois=list(brief.nominated_dois),
        created_at=created_at,  # validated by the row model
        contract_version=brief.contract_id,  # type: ignore[arg-type] # pinned: martes.brief/1
    )
    with database.transaction() as conn:
        conn.execute(
            _INSERT,
            (
                row.run_id,
                row.angle.id,
                row.angle.version,
                row.angle.sha256,
                row.summary_text,
                _canonical_dois(row.nominated_dois),
                row.created_at,
                row.contract_version,
            ),
        )
    return row


def read_briefs_for_run(database: Database, run_id: str) -> list[BriefRow]:
    """Every brief row the run wrote, in creation order."""
    return [_row_for(values) for values in database.query(_SELECT, (run_id,))]


def ensure_brief_outcome_schema(database: Database) -> None:
    """Create the child-outcome table if this database has none (idempotent).

    The run-row table is created first: outcome rows reference the run that produced them.
    """
    ensure_runs(database)
    database.apply_schema(BRIEF_OUTCOMES_COMPONENT, BRIEF_OUTCOMES_SCHEMA_VERSION, _OUTCOME_DDL)


def write_brief_outcome(
    database: Database,
    *,
    run_id: str,
    angle_id: str,
    outcome: Literal["ok", "dropped", "failed"],
    reason_code: str,
    error_type: str | None,
    created_at: str,
) -> BriefOutcomeRow:
    """Append one child-outcome row; return the row.

    Exactly one row is written per child attempt, whatever its exit. An unknown ``run_id`` is
    refused by the foreign key; an ``outcome`` outside the closed set is refused by the table.
    """
    row = BriefOutcomeRow(
        run_id=run_id,
        angle_id=angle_id,
        outcome=outcome,
        reason_code=reason_code,
        error_type=error_type,
        created_at=created_at,  # validated by the row model
    )
    with database.transaction() as conn:
        conn.execute(
            _OUTCOME_INSERT,
            (
                row.run_id,
                row.angle_id,
                row.outcome,
                row.reason_code,
                row.error_type,
                row.created_at,
            ),
        )
    return row


def read_brief_outcomes_for_run(database: Database, run_id: str) -> list[BriefOutcomeRow]:
    """Every child-outcome row the run wrote, in creation order."""
    return [
        BriefOutcomeRow(
            run_id=str(values[0]),
            angle_id=str(values[1]),
            outcome=values[2],  # the table CHECK pins the closed set
            reason_code=str(values[3]),
            error_type=None if values[4] is None else str(values[4]),
            created_at=str(values[5]),
        )
        for values in database.query(_OUTCOME_SELECT, (run_id,))
    ]
