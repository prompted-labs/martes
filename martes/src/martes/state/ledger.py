"""The LLM-call ledger table (design C-06; v2: the design record).

One row per model call, remote or local, chat, embedding or decision. A row carries exactly the
documented fields: for chat and decision calls the prompt id, version and sha256; for every call the
model id (tag, and digest for a local role), the output mode, token counts and the duration. It
has **no column that can hold prompt or response text** (a recorded decision: no ledger text for a call
carrying request-derived text; M0 stores no text for any call), and it carries no keyed hash: the
ledger is not a designed keyed-hash carrier (the design record).

``status`` and ``reason_code`` record whether the call returned; a failed call still reached the
transport, and the design equates transport counts with ledger rows, so it still gets its row.
"""

from __future__ import annotations

import re
import time
from typing import Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from martes.obs import get_logger
from martes.obs.records import format_ts
from martes.state.database import Database
from martes.state.errors import SchemaMismatch

_log = get_logger("martes.state")

__all__ = [
    "LEDGER_COMPONENT",
    "LEDGER_SCHEMA_VERSION",
    "LlmCallRecord",
    "LlmCallRow",
    "ensure_ledger",
    "migrate_ledger",
    "read_llm_calls",
    "record_llm_call",
]

LEDGER_COMPONENT: Final = "llm_call_ledger"
LEDGER_SCHEMA_VERSION: Final = 2

_TS: Final = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$"
_RUN_ID: Final = r"^[0-9a-z]{1,64}$"
_SNAKE: Final = r"^[a-z][a-z0-9]*(_[a-z0-9]+)*$"
_MODEL_TAG: Final = r"^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*){0,2}(:[A-Za-z0-9._-]+)?$"
_DIGEST: Final = r"^(sha256:)?[0-9a-f]{64}$"
_SHA256: Final = r"^[0-9a-f]{64}$"
_PROMPT_ID: Final = r"^[a-z][a-z0-9_.]{0,127}$"
_PROMPT_VERSION: Final = r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$"

_CHAT_MODES: Final = ("tool", "prompted", "native")

# The complete v2 DDL (the design record, the ledger's one migration). The five v1 table CHECKs
# are carried or widened, none dropped: (2), (3) and (5) verbatim; v1 CHECK 1 (kind/mode) is
# replaced by the three-kind partition; v1 CHECK 4 (chat⇒prompt) is widened to chat OR decision.
_TABLE: Final = """
    CREATE TABLE {name} (
        call_id INTEGER PRIMARY KEY AUTOINCREMENT,
        started_at TEXT NOT NULL,
        run_id TEXT NOT NULL,
        role TEXT NOT NULL,
        call_kind TEXT NOT NULL CHECK (call_kind IN ('chat', 'embed', 'decision')),
        model_tag TEXT NOT NULL,
        model_digest TEXT,
        output_mode TEXT NOT NULL
            CHECK (output_mode IN ('tool', 'prompted', 'native', 'embedding', 'decision')),
        prompt_id TEXT,
        prompt_version TEXT,
        prompt_sha256 TEXT,
        input_tokens INTEGER CHECK (input_tokens IS NULL OR input_tokens >= 0),
        output_tokens INTEGER CHECK (output_tokens IS NULL OR output_tokens >= 0),
        duration_ms REAL NOT NULL CHECK (duration_ms >= 0),
        status TEXT NOT NULL CHECK (status IN ('ok', 'failed')),
        reason_code TEXT,
        -- v1 CHECK 2, carried verbatim:
        CHECK ((prompt_id IS NULL) = (prompt_version IS NULL)),
        -- v1 CHECK 3, carried verbatim:
        CHECK ((prompt_id IS NULL) = (prompt_sha256 IS NULL)),
        -- v1 CHECK 5, carried verbatim:
        CHECK ((status = 'failed') = (reason_code IS NOT NULL)),
        -- v1 CHECK 1, widened to three kinds:
        CHECK ((call_kind = 'embed') = (output_mode = 'embedding')),
        CHECK ((call_kind = 'decision') = (output_mode = 'decision')),
        -- v1 CHECK 4, widened: a chat OR decision row carries the prompt triple.
        CHECK ((call_kind IN ('chat', 'decision')) = (prompt_id IS NOT NULL))
    ) STRICT
    """
_DDL: Final = (
    _TABLE.format(name="llm_call_ledger"),
    "CREATE INDEX llm_call_ledger_run ON llm_call_ledger (run_id, call_id)",
)


class LlmCallRecord(BaseModel):
    """One ledger row to write. Strict, closed and immutable; no field can hold text."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    started_at: str = Field(pattern=_TS)
    run_id: str = Field(pattern=_RUN_ID)
    role: str = Field(pattern=_SNAKE, max_length=64)
    call_kind: Literal["chat", "embed", "decision"]
    model_tag: str = Field(pattern=_MODEL_TAG, max_length=200)
    model_digest: str | None = Field(default=None, pattern=_DIGEST)
    output_mode: Literal["tool", "prompted", "native", "embedding", "decision"]
    prompt_id: str | None = Field(default=None, pattern=_PROMPT_ID)
    prompt_version: str | None = Field(default=None, pattern=_PROMPT_VERSION)
    prompt_sha256: str | None = Field(default=None, pattern=_SHA256)
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    duration_ms: float = Field(ge=0)
    status: Literal["ok", "failed"]
    reason_code: str | None = Field(default=None, pattern=_SNAKE, max_length=96)

    @model_validator(mode="after")
    def _check_shape(self) -> Self:
        chat = self.call_kind == "chat"
        decision = self.call_kind == "decision"
        embed = self.call_kind == "embed"
        if chat != (self.output_mode in _CHAT_MODES):
            raise ValueError("a chat call has a chat output mode")
        if embed != (self.output_mode == "embedding"):
            raise ValueError("an embedding call has the embedding output mode; no other call does")
        if decision != (self.output_mode == "decision"):
            raise ValueError("a decision call has the decision output mode; no other call does")
        triple = (self.prompt_id, self.prompt_version, self.prompt_sha256)
        if (chat or decision) and any(v is None for v in triple):
            raise ValueError("a chat or decision call records its prompt id, version and sha256")
        if embed and any(v is not None for v in triple):
            raise ValueError("an embedding call has no prompt template")
        if (self.status == "failed") != (self.reason_code is not None):
            raise ValueError("a failed call, and only a failed call, carries a reason code")
        if self.status == "ok":
            if self.input_tokens is None:
                raise ValueError("a call that returned records its input token count")
            if not decision and self.output_tokens is None:
                raise ValueError(
                    "a chat or embedding call that returned records its output token count"
                )
        return self


class LlmCallRow(LlmCallRecord):
    """A ledger row as read back: the record and its ledger id."""

    call_id: int = Field(ge=1)


_COLUMNS: Final = (
    "started_at",
    "run_id",
    "role",
    "call_kind",
    "model_tag",
    "model_digest",
    "output_mode",
    "prompt_id",
    "prompt_version",
    "prompt_sha256",
    "input_tokens",
    "output_tokens",
    "duration_ms",
    "status",
    "reason_code",
)
_INSERT: Final = """
    INSERT INTO llm_call_ledger (
        started_at, run_id, role, call_kind, model_tag, model_digest, output_mode, prompt_id,
        prompt_version, prompt_sha256, input_tokens, output_tokens, duration_ms, status,
        reason_code
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""
_SELECT: Final = """
    SELECT call_id, started_at, run_id, role, call_kind, model_tag, model_digest, output_mode,
        prompt_id, prompt_version, prompt_sha256, input_tokens, output_tokens, duration_ms,
        status, reason_code
    FROM llm_call_ledger
    WHERE (? IS NULL OR run_id = ?) AND (? IS NULL OR role = ?)
    ORDER BY call_id
"""
_RUN_ID_RE: Final = re.compile(_RUN_ID)


def migrate_ledger(database: Database) -> None:
    """Migrate the ledger's recorded schema to v2: the ledger's one migration (the design record).

    One transaction, every limb stated:

    * no version row and no table -- no-op; ``ensure_ledger`` then creates v2 and records 2;
    * no version row but a table -- ``SchemaMismatch`` (a half state is refused, never guessed);
    * version 1 and the table -- rebuild: create the v2 table, copy **all rows with explicit
      ``call_id``**, set ``sqlite_sequence`` to ``MAX(call_id)``, drop v1, rename, recreate the
      index, bump the version row;
    * version 1 and no table -- ``SchemaMismatch`` (a recorded schema whose table is gone);
    * version 2 -- no-op;
    * anything else -- ``SchemaMismatch``.

    ``call_id`` continuity is carried in the copy, so the id set survives and a post-migration
    insert takes ``MAX(call_id) + 1``.
    """
    with database.transaction() as conn:
        version = conn.execute(
            "SELECT version FROM schema_versions WHERE component = ?", (LEDGER_COMPONENT,)
        ).fetchone()
        table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'llm_call_ledger'"
        ).fetchone()
        if version is None:
            if table is not None:
                raise SchemaMismatch(LEDGER_COMPONENT)
            return
        if version[0] == LEDGER_SCHEMA_VERSION:
            return
        if version[0] != 1 or table is None:
            raise SchemaMismatch(LEDGER_COMPONENT)
        conn.execute(_TABLE.format(name="llm_call_ledger_v2"))
        conn.execute(
            """
            INSERT INTO llm_call_ledger_v2 (
                call_id, started_at, run_id, role, call_kind, model_tag, model_digest,
                output_mode, prompt_id, prompt_version, prompt_sha256, input_tokens,
                output_tokens, duration_ms, status, reason_code
            ) SELECT
                call_id, started_at, run_id, role, call_kind, model_tag, model_digest,
                output_mode, prompt_id, prompt_version, prompt_sha256, input_tokens,
                output_tokens, duration_ms, status, reason_code
            FROM llm_call_ledger
            """
        )
        conn.execute(
            "UPDATE sqlite_sequence SET seq = (SELECT MAX(call_id) FROM llm_call_ledger_v2)"
            " WHERE name = 'llm_call_ledger_v2'"
        )
        conn.execute("DROP TABLE llm_call_ledger")
        conn.execute("ALTER TABLE llm_call_ledger_v2 RENAME TO llm_call_ledger")
        conn.execute("CREATE INDEX llm_call_ledger_run ON llm_call_ledger (run_id, call_id)")
        conn.execute(
            "UPDATE schema_versions SET version = ?, applied_at = ? WHERE component = ?",
            (LEDGER_SCHEMA_VERSION, format_ts(time.time()), LEDGER_COMPONENT),
        )
        _log.debug("state_ledger_migrated")


def ensure_ledger(database: Database) -> None:
    """Migrate the ledger to v2 first, then create the table if this database has none.

    Idempotent for an equal recorded version; ``migrate_ledger`` owns every other recorded
    state (the v1 rebuild, the ``SchemaMismatch`` refusals), so no other migration is added.
    """
    migrate_ledger(database)
    database.apply_schema(LEDGER_COMPONENT, LEDGER_SCHEMA_VERSION, _DDL)


def record_llm_call(database: Database, record: LlmCallRecord) -> int:
    """Append one row and return its ``call_id``. The table must exist (``ensure_ledger``)."""
    values = (
        record.started_at,
        record.run_id,
        record.role,
        record.call_kind,
        record.model_tag,
        record.model_digest,
        record.output_mode,
        record.prompt_id,
        record.prompt_version,
        record.prompt_sha256,
        record.input_tokens,
        record.output_tokens,
        record.duration_ms,
        record.status,
        record.reason_code,
    )
    with database.transaction() as conn:
        cursor = conn.execute(_INSERT, values)
        call_id = cursor.lastrowid
    if call_id is None:
        raise RuntimeError("the ledger insert returned no row id")
    return call_id


def read_llm_calls(
    database: Database, *, run_id: str | None = None, role: str | None = None
) -> list[LlmCallRow]:
    """Ledger rows in call order, optionally for one run and/or one role."""
    if run_id is not None and _RUN_ID_RE.fullmatch(run_id) is None:
        raise ValueError("run_id must be tag-safe lowercase [0-9a-z]")
    rows = database.query(_SELECT, (run_id, run_id, role, role))
    names = ("call_id", *_COLUMNS)
    return [LlmCallRow(**dict(zip(names, row, strict=True))) for row in rows]
