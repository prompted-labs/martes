"""The per-stage spend split (the design record; version 2).

One row per **metered call**, carrying the stage that billed it, the call's kind and tag, its
token counts and its dollar cost. It was a **new component** at version 1; the ontology stage
moves it to version 2 so its closed ``stage`` CHECK grows with ``STAGE_ORDER`` (the eleven
historical names plus ``ontology``). No column is added, renamed or reordered; a recorded v1 data
directory is rebuilt by ``state.migrations``. The columns are exactly the documented nine, in the
documented order (the design record).

The row is written from the spend meter's own :class:`martes.orchestrate.spend.SpendEntry` at the
same site as the meter's ``record`` call, so the table cannot drift from the meter by
construction: one call, two records. This module owns the table and its writer/reader; the call
sites that produce rows belong to the wire pass.

**A local embedding row bills nothing.** ``call_kind = 'embed'`` is a local role, and the table's
own CHECK refuses an embedding row whose ``usd`` is non-zero (``DO 2``: "any non-zero embedding
row fails"). The rule is in the DDL rather than a caller's habit: a wrong row cannot be stored.

``run_id`` is pinned to the run-row shape (``state/runs.py``) but is **not** a foreign key: a
spend row is retained on the same horizon as the ledger row it bills (``retention.json``,
``m3_stage_spend_follows_billing``), so an FK on ``runs`` would only block a prune that is
already governed by that horizon. ``publication_id`` references ``publications``: the split is a
publication's evidence, and that table is created first.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from martes.contracts.stage import STAGE_ORDER, StageName
from martes.state.database import Database
from martes.state.publication_schema import ensure_publication_schema

__all__ = [
    "STAGE_SPEND_COLUMNS",
    "STAGE_SPEND_COMPONENT",
    "STAGE_SPEND_SCHEMA_VERSION",
    "StageSpendRow",
    "ensure_stage_spend_schema",
    "read_stage_spend",
    "stage_spend_control_ddl",
    "stage_spend_table_ddl",
    "write_stage_spend",
]

STAGE_SPEND_COMPONENT: Final = "stage_spend"
# Version 2 (V2): the closed `stage` CHECK grows with `STAGE_ORDER` (the ontology stage). No column
# changes; ``state.migrations`` owns the v1 rebuild.
STAGE_SPEND_SCHEMA_VERSION: Final = 2

# The ledger's closed call-kind vocabulary (``state/ledger.py:104``, ``llm/roles.py:69``). It is
# restated here, as it is there, because the state layer does not import the model layer.
CallKind = Literal["chat", "embed", "decision"]

_STAGE_NAMES_SQL: Final = ", ".join(f"'{name}'" for name in STAGE_ORDER)
_KIND_NAMES_SQL: Final = ", ".join(f"'{name}'" for name in ("chat", "embed", "decision"))
_PUBLICATION_CHECK: Final = (
    "length(publication_id) = 36 AND substr(publication_id, 1, 4) = 'pub_'"
    " AND substr(publication_id, 5) NOT GLOB '*[^0-9a-f]*'"
)
_RUN_CHECK: Final = "length(run_id) BETWEEN 1 AND 64 AND run_id NOT GLOB '*[^0-9a-z]*'"

# Every column the spend row has, in the documented order (the design record). A
# schema test pins this set; no column is added, renamed or reordered.
STAGE_SPEND_COLUMNS: Final = (
    "run_id",
    "publication_id",
    "stage",
    "call_kind",
    "model_tag",
    "input_tokens",
    "output_tokens",
    "usd",
    "created_at",
)


def stage_spend_table_ddl(name: str) -> str:
    """The ``stage_spend`` ``CREATE TABLE`` for ``name`` (a temp name during the rebuild)."""
    return f"""
    CREATE TABLE {name} (
        run_id TEXT NOT NULL CHECK ({_RUN_CHECK}),
        publication_id TEXT NOT NULL REFERENCES publications (publication_id)
            CHECK ({_PUBLICATION_CHECK}),
        stage TEXT NOT NULL CHECK (stage IN ({_STAGE_NAMES_SQL})),
        call_kind TEXT NOT NULL CHECK (call_kind IN ({_KIND_NAMES_SQL})),
        model_tag TEXT NOT NULL CHECK (length(model_tag) BETWEEN 1 AND 200),
        input_tokens INTEGER NOT NULL CHECK (input_tokens >= 0),
        output_tokens INTEGER NOT NULL CHECK (output_tokens >= 0),
        usd REAL NOT NULL CHECK (usd >= 0),
        created_at TEXT NOT NULL CHECK (length(created_at) BETWEEN 20 AND 24),
        CHECK (call_kind <> 'embed' OR usd = 0)
    ) STRICT
    """


def stage_spend_control_ddl(name: str) -> tuple[str, ...]:
    """The spend index, for ``name``."""
    return (f"CREATE INDEX stage_spend_publication ON {name} (publication_id, stage)",)


_DDL: Final = (
    stage_spend_table_ddl("stage_spend"),
    *stage_spend_control_ddl("stage_spend"),
)

_INSERT: Final = (
    "INSERT INTO stage_spend (run_id, publication_id, stage, call_kind, model_tag,"
    " input_tokens, output_tokens, usd, created_at)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_SELECT: Final = (
    "SELECT run_id, publication_id, stage, call_kind, model_tag, input_tokens, output_tokens,"
    " usd, created_at FROM stage_spend"
)


@dataclass(frozen=True)
class StageSpendRow:
    """One ``stage_spend`` row: the metered split of one call, plus its identity and time.

    It is the meter's :class:`martes.orchestrate.spend.SpendEntry` with the run, the publication
    and the write timestamp added at the call site; the caller builds it from the entry the
    meter returned, so the row and the meter share one cost figure.
    """

    run_id: str
    publication_id: str
    stage: StageName
    call_kind: CallKind
    model_tag: str
    input_tokens: int
    output_tokens: int
    usd: float
    created_at: str


def ensure_stage_spend_schema(database: Database) -> None:
    """Create the spend table if this database has none (idempotent).

    The publication table is created first: every spend row references the publication it bills.
    """
    ensure_publication_schema(database)
    database.apply_schema(STAGE_SPEND_COMPONENT, STAGE_SPEND_SCHEMA_VERSION, _DDL)


def write_stage_spend(database: Database, rows: Sequence[StageSpendRow]) -> list[StageSpendRow]:
    """Insert one row per metered call in one transaction; return the rows written.

    The table is an append-only billing record: a rerun's calls are new rows, each billing once.
    An embedding row with a non-zero ``usd`` is refused by the table's CHECK rather than stored.
    A caller that hands a non-row is refused: the table keeps ``StageSpendRow`` and nothing else.
    """
    for row in rows:
        if not isinstance(row, StageSpendRow):
            raise TypeError("the stage_spend table keeps StageSpendRow rows only")
    with database.transaction() as conn:
        for row in rows:
            conn.execute(
                _INSERT,
                (
                    row.run_id,
                    row.publication_id,
                    row.stage,
                    row.call_kind,
                    row.model_tag,
                    row.input_tokens,
                    row.output_tokens,
                    row.usd,
                    row.created_at,
                ),
            )
    return list(rows)


def _row_for(values: tuple[Any, ...]) -> StageSpendRow:
    """A stored row as the writer's own shape (the table's CHECKs pin every field)."""
    (
        run_id,
        publication_id,
        stage,
        call_kind,
        model_tag,
        input_tokens,
        output_tokens,
        usd,
        created_at,
    ) = values
    return StageSpendRow(
        run_id=str(run_id),
        publication_id=str(publication_id),
        stage=stage,  # the table CHECK pins the closed set
        call_kind=call_kind,  # the table CHECK pins the closed set
        model_tag=str(model_tag),
        input_tokens=int(input_tokens),
        output_tokens=int(output_tokens),
        usd=float(usd),
        created_at=str(created_at),
    )


def read_stage_spend(database: Database, publication_id: str) -> list[StageSpendRow]:
    """Every spend row the publication has, in the order the calls were billed."""
    rows = database.query(_SELECT + " WHERE publication_id = ? ORDER BY rowid", (publication_id,))
    return [_row_for(values) for values in rows]
