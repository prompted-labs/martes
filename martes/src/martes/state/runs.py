"""The run row (design T-5 "Metadata").

One row per ``triage``, ``ask`` or ``ingest`` run. It holds **at most** these fields and nothing
else: ``run_id``, ``started_at`` and ``finished_at``, ``mode``, the request's **byte length**, the
request's **keyed hash with its key id**, the validated ``QuerySpec``, the ``status`` and the
``exit_code``, plus the ``daemon_bind_check`` result (a closed enum that
never holds an address). It has **no column that can hold request text**: the only text column,
``query_spec``, is the canonical JSON of a ``QuerySpec`` (``/1``) or of its ``/2`` superset,
neither of which has a free-text field, and the write path validates it as one before it is
stored. The reader parses ``QuerySpecV2`` because a ``/2`` document is what ``set_query_spec``
now receives and ``/1`` documents must keep reading: the base class forbids the two extra
fields, so parsing with it would refuse a document this module itself wrote (FU-M4-14).

**Version 2 (manifest C6).** ``mode`` gains ``ingest``; every column, trigger and check is
otherwise unchanged. There is **no migration path**: ``apply_schema`` refuses a data directory
recorded at version 1 with ``SchemaMismatch`` (exit 70) — the refusal is the disclosure,
not an inconvenience, and M2's live units use fresh M2 data dirs. No other component's version
moves.

**The keyed hash is an equality oracle, not a confidentiality control.** Anyone who holds the
audit key can test a guess against ``request_keyed_hash`` (the same key and the same bytes give
the same value); anyone who does not hold the key cannot. It is kept because the design allows it
and because it lets the key holder tie a run to a known request. It is not kept to hide the
request: a short or guessable request is recoverable by a key holder who tries candidates.
Under a recorded decision holders of the key are outside the threat this row defends against.

A run row is written in three moves, each of which may happen once: ``start_run`` (identity,
mode, request length, keyed hash; status ``running``), the optional ``set_query_spec`` and
``set_daemon_bind_check``, then ``finish_run`` (status and exit code). The identity columns
cannot be updated (a trigger refuses it) and a run row cannot be deleted. The caller computes the
keyed hash with the audit key (``AuditKey.keyed_hash``); this module never sees request text.

Evidence rows reference this table (``fetch_run_id``), so a run row exists before any evidence is
fetched for it.
"""

from __future__ import annotations

import re
import time
from typing import Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from martes.contracts.query_spec import QuerySpec, QuerySpecV2
from martes.obs.records import format_ts
from martes.state.database import Database
from martes.state.errors import RunTransitionRefused

__all__ = [
    "BIND_CHECK_VALUES",
    "EXIT_CODES",
    "KEY_ID_LENGTH",
    "RUNS_COMPONENT",
    "RUNS_SCHEMA_VERSION",
    "RUN_COLUMNS",
    "RUN_STATUSES",
    "RunRow",
    "RunStart",
    "ensure_runs",
    "finish_run",
    "read_run",
    "set_daemon_bind_check",
    "set_query_spec",
    "start_run",
]

# The length of an audit key id (``martes.audit.key.KEY_ID_LENGTH``; a unit test pins the two
# equal). Not imported: ``martes.audit`` imports this package.
KEY_ID_LENGTH: Final = 16

RUNS_COMPONENT: Final = "runs"
# v2 admits the ``ingest`` mode; no migration exists, so a data dir recorded at v1 is
# refused with SchemaMismatch (see the module docstring), and M2's units use fresh data dirs.
RUNS_SCHEMA_VERSION: Final = 2

_TS: Final = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$"
_RUN_ID: Final = r"^[0-9a-z]{1,64}$"
_SHA256: Final = r"^[0-9a-f]{64}$"
_KEY_ID: Final = rf"^[0-9a-f]{{{KEY_ID_LENGTH}}}$"
_RUN_ID_RE: Final = re.compile(_RUN_ID)

RunStatus = Literal["running", "complete", "partial", "refused", "failed"]
RunMode = Literal["triage", "ask", "ingest"]
BindCheck = Literal[
    "loopback_only", "non_loopback_refused", "no_listener", "not_observed_by_engine"
]

RUN_STATUSES: Final = ("running", "complete", "partial", "refused", "failed")
# The T-4 exit-code table: 0 complete, 1 partial, 2 refusal, 3 dependency, 4 typed output,
# 5 engine busy, 6 configuration, 7 spend cap, 8 quota.
EXIT_CODES: Final = tuple(range(9))
# A finished run's status follows its exit code: complete 0, partial 1, refused 2, failed 3 to 8.
_FINAL_EXIT_CODES: Final = {
    "complete": (0,),
    "partial": (1,),
    "refused": (2,),
    "failed": (3, 4, 5, 6, 7, 8),
}
# The container profile cannot see host listeners, so the engine records that it
# did not observe the bind; the label is attestation-grade, operator-run and point-in-time.
BIND_CHECK_VALUES: Final = (
    "loopback_only",
    "non_loopback_refused",
    "no_listener",
    "not_observed_by_engine",
)

# Every column the run row has, in table order. A schema test pins this set.
RUN_COLUMNS: Final = (
    "run_id",
    "mode",
    "started_at",
    "finished_at",
    "request_byte_length",
    "request_keyed_hash",
    "key_id",
    "query_spec",
    "daemon_bind_check",
    "status",
    "exit_code",
)

_DDL: Final = (
    f"""
    CREATE TABLE runs (
        run_id TEXT PRIMARY KEY
            CHECK (length(run_id) BETWEEN 1 AND 64 AND run_id NOT GLOB '*[^0-9a-z]*'),
        mode TEXT NOT NULL CHECK (mode IN ('triage', 'ask', 'ingest')),
        started_at TEXT NOT NULL,
        finished_at TEXT,
        request_byte_length INTEGER NOT NULL CHECK (request_byte_length >= 0),
        request_keyed_hash TEXT NOT NULL
            CHECK (length(request_keyed_hash) = 64 AND request_keyed_hash NOT GLOB '*[^0-9a-f]*'),
        key_id TEXT NOT NULL
            CHECK (length(key_id) = {KEY_ID_LENGTH} AND key_id NOT GLOB '*[^0-9a-f]*'),
        query_spec TEXT,
        daemon_bind_check TEXT CHECK (daemon_bind_check IS NULL OR daemon_bind_check IN (
            'loopback_only', 'non_loopback_refused', 'no_listener', 'not_observed_by_engine')),
        status TEXT NOT NULL
            CHECK (status IN ('running', 'complete', 'partial', 'refused', 'failed')),
        exit_code INTEGER CHECK (exit_code IS NULL OR exit_code BETWEEN 0 AND 8),
        CHECK ((status = 'running') = (exit_code IS NULL)),
        CHECK ((status = 'running') = (finished_at IS NULL))
    ) STRICT
    """,
    """
    CREATE TRIGGER runs_identity_is_fixed
    BEFORE UPDATE OF run_id, mode, started_at, request_byte_length, request_keyed_hash, key_id
    ON runs
    BEGIN
        SELECT RAISE(ABORT, 'a run row identity column cannot change');
    END
    """,
    """
    CREATE TRIGGER runs_are_kept
    BEFORE DELETE ON runs
    BEGIN
        SELECT RAISE(ABORT, 'a run row cannot be deleted');
    END
    """,
)


class RunStart(BaseModel):
    """What a run row starts with. Strict and closed; no field can hold request text."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    run_id: str = Field(pattern=_RUN_ID)
    mode: RunMode
    started_at: str = Field(pattern=_TS)
    request_byte_length: int = Field(ge=0)
    request_keyed_hash: str = Field(pattern=_SHA256)
    key_id: str = Field(pattern=_KEY_ID)


class RunRow(BaseModel):
    """A run row as read back."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    run_id: str = Field(pattern=_RUN_ID)
    mode: RunMode
    started_at: str = Field(pattern=_TS)
    finished_at: str | None = Field(default=None, pattern=_TS)
    request_byte_length: int = Field(ge=0)
    request_keyed_hash: str = Field(pattern=_SHA256)
    key_id: str = Field(pattern=_KEY_ID)
    query_spec: QuerySpecV2 | None = None
    daemon_bind_check: BindCheck | None = None
    status: RunStatus
    exit_code: int | None = Field(default=None, ge=0, le=8)

    @model_validator(mode="after")
    def _shape(self) -> Self:
        running = self.status == "running"
        if running != (self.exit_code is None) or running != (self.finished_at is None):
            raise ValueError("a running run has no exit code or end time; a finished one has both")
        if self.exit_code is not None and self.exit_code not in _FINAL_EXIT_CODES[self.status]:
            raise ValueError("the exit code does not belong to the status")
        return self


_SELECT: Final = (
    "SELECT run_id, mode, started_at, finished_at, request_byte_length, request_keyed_hash,"
    " key_id, query_spec, daemon_bind_check, status, exit_code FROM runs WHERE run_id = ?"
)


def ensure_runs(database: Database) -> None:
    """Create the run-row table if this database has none (idempotent)."""
    database.apply_schema(RUNS_COMPONENT, RUNS_SCHEMA_VERSION, _DDL)


def _check_run_id(run_id: str) -> None:
    if _RUN_ID_RE.fullmatch(run_id) is None:
        raise ValueError("run_id must be tag-safe lowercase [0-9a-z]")


def _now() -> str:
    return format_ts(time.time())


def start_run(database: Database, start: RunStart) -> None:
    """Insert the run row with status ``running``. A second row for the same run id is refused."""
    with database.transaction() as conn:
        if conn.execute("SELECT 1 FROM runs WHERE run_id = ?", (start.run_id,)).fetchone():
            raise RunTransitionRefused("run_exists")
        conn.execute(
            "INSERT INTO runs (run_id, mode, started_at, request_byte_length,"
            " request_keyed_hash, key_id, status) VALUES (?, ?, ?, ?, ?, ?, 'running')",
            (
                start.run_id,
                start.mode,
                start.started_at,
                start.request_byte_length,
                start.request_keyed_hash,
                start.key_id,
            ),
        )


def _set_once(database: Database, run_id: str, column: str, value: str) -> None:
    """Set one nullable column of a running run, once. ``column`` is a fixed internal name."""
    _check_run_id(run_id)
    with database.transaction() as conn:
        row = conn.execute("SELECT status FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            raise RunTransitionRefused("run_unknown")
        if row[0] != "running":
            raise RunTransitionRefused("run_finished")
        cursor = conn.execute(
            f"UPDATE runs SET {column} = ? WHERE run_id = ? AND {column} IS NULL",  # noqa: S608
            (value, run_id),
        )
        if cursor.rowcount != 1:
            raise RunTransitionRefused("field_already_set")


def set_query_spec(database: Database, run_id: str, spec: QuerySpec) -> None:
    """Record the interpreted spec (once) as canonical JSON of the validated model.

    The annotation stays ``QuerySpec`` so a ``/1`` writer still passes; ``QuerySpecV2`` is a
    subclass and is stored as itself, which is why the reader must parse the superset."""
    if not isinstance(spec, QuerySpec):
        raise TypeError("the run row keeps a QuerySpec only")
    _set_once(database, run_id, "query_spec", spec.model_dump_json())


def set_daemon_bind_check(database: Database, run_id: str, result: BindCheck) -> None:
    """Record the daemon bind-check result (once): a closed value, never an address."""
    if result not in BIND_CHECK_VALUES:
        raise ValueError("not a bind-check result")
    _set_once(database, run_id, "daemon_bind_check", result)


def finish_run(
    database: Database,
    run_id: str,
    *,
    status: RunStatus,
    exit_code: int,
    finished_at: str | None = None,
) -> None:
    """Close a running run with its final status and exit code. Once only."""
    _check_run_id(run_id)
    if (
        status not in _FINAL_EXIT_CODES
        or isinstance(exit_code, bool)
        or exit_code not in _FINAL_EXIT_CODES[status]
    ):
        raise ValueError("a finished run has a final status and the exit code that belongs to it")
    ended = finished_at if finished_at is not None else _now()
    if re.fullmatch(_TS, ended) is None:
        raise ValueError("finished_at is a millisecond UTC timestamp")
    with database.transaction() as conn:
        cursor = conn.execute(
            "UPDATE runs SET status = ?, exit_code = ?, finished_at = ?"
            " WHERE run_id = ? AND status = 'running'",
            (status, exit_code, ended, run_id),
        )
        if cursor.rowcount != 1:
            known = conn.execute("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            raise RunTransitionRefused("run_finished" if known else "run_unknown")


def read_run(database: Database, run_id: str) -> RunRow | None:
    """The run row, validated on the way out (including its ``QuerySpecV2``), or ``None``."""
    _check_run_id(run_id)
    rows = database.query(_SELECT, (run_id,))
    if not rows:
        return None
    (
        rid,
        mode,
        started_at,
        finished_at,
        length,
        keyed_hash,
        key_id,
        spec_json,
        bind,
        status,
        exit_code,
    ) = rows[0]
    return RunRow(
        run_id=rid,
        mode=mode,
        started_at=started_at,
        finished_at=finished_at,
        request_byte_length=length,
        request_keyed_hash=keyed_hash,
        key_id=key_id,
        query_spec=None if spec_json is None else QuerySpecV2.from_untrusted_json(spec_json),
        daemon_bind_check=bind,
        status=status,
        exit_code=exit_code,
    )
