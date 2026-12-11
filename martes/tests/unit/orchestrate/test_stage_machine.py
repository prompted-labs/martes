"""The stage machine: fixed order, terminal states, the job correlation (S07; design §B.6.2).

The machine sequences the stages a run registers, in the ``martes.stage/1`` order rather than the
mapping's order, binds the publication id as the ``job_id`` for every line a stage emits, and
stops at the first failed row. It records nothing itself: ``record`` is the wire pass's seat.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

import pytest

from martes.contracts.publish import Publication
from martes.contracts.stage import STAGE_ORDER, StageName, StageState
from martes.contracts.stage import Stage as StageRow
from martes.obs.context import current_job_id
from martes.orchestrate.ingest import StageMachine, StageRun

PUBLICATION_ID = "pub_" + "a" * 32
STAGED_AT = "2026-12-07T00:00:00Z"


def _publication(**over: Any) -> Publication:
    values: dict[str, Any] = {
        "publication_id": PUBLICATION_ID,
        "doi": "10.1234/example",
        "inbox_job_id": "inbox:run1:1",
        "pdf_sha256": "a" * 64,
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


@dataclass
class Dummy:
    """One scripted stage: it returns a row for its own name and records what it saw."""

    name: StageName
    state: StageState = "ok"
    reason: str | None = None
    calls: list[str] = field(default_factory=list)
    job_ids: list[str | None] = field(default_factory=list)

    async def run(self, context: Publication) -> StageRow:
        self.calls.append(self.name)
        self.job_ids.append(current_job_id())
        return StageRow(
            publication_id=context.publication_id,
            stage=self.name,
            seq=STAGE_ORDER.index(self.name) + 1,
            state=self.state,
            reason_code=self.reason,
            duration_ms=0,
            started_at=STAGED_AT,
        )


@dataclass
class Liar:
    """A stage that returns someone else's row (a programming error the machine must refuse)."""

    async def run(self, context: Publication) -> StageRow:
        return StageRow(
            publication_id=context.publication_id,
            stage="extract",
            seq=STAGE_ORDER.index("extract") + 1,
            state="ok",
            reason_code=None,
            duration_ms=0,
            started_at=STAGED_AT,
        )


def test_stages_run_in_the_contract_order_not_the_mapping_order() -> None:
    late = Dummy("qdrant")
    early = Dummy("parse")
    middle = Dummy("extract")
    machine = StageMachine({"qdrant": late, "extract": middle, "parse": early})

    run = asyncio.run(machine.run(_publication()))

    assert [row.stage for row in run.rows] == ["parse", "extract", "qdrant"]
    assert early.calls == ["parse"] and middle.calls == ["extract"] and late.calls == ["qdrant"]
    assert run.complete and run.failed is None


def test_a_failed_stage_stops_the_machine_and_names_itself_in_the_run() -> None:
    failed = Dummy("parse", state="failed", reason="pdf_unreadable")
    after = Dummy("extract")

    run = asyncio.run(StageMachine({"parse": failed, "extract": after}).run(_publication()))

    assert [row.stage for row in run.rows] == ["parse"]
    assert run.failed is not None
    assert run.failed.state == "failed" and run.failed.reason_code == "pdf_unreadable"
    assert not run.complete
    assert after.calls == []


def test_a_skipped_stage_does_not_stop_the_machine() -> None:
    skipped = Dummy("transcribe", state="skipped")
    after = Dummy("markdown")

    run = asyncio.run(
        StageMachine({"transcribe": skipped, "markdown": after}).run(_publication())
    )

    assert [row.state for row in run.rows] == ["skipped", "ok"]
    assert run.complete and run.failed is None
    assert after.calls == ["markdown"]


def test_every_stage_runs_with_the_publication_id_as_the_job_id() -> None:
    stage = Dummy("parse")

    asyncio.run(StageMachine({"parse": stage}).run(_publication()))

    assert stage.job_ids == [PUBLICATION_ID]


def test_the_recorder_sees_every_row_in_order() -> None:
    recorded: list[str] = []
    machine = StageMachine(
        {"parse": Dummy("parse"), "extract": Dummy("extract")},
        record=lambda row: recorded.append(row.stage),
    )

    asyncio.run(machine.run(_publication()))

    assert recorded == ["parse", "extract"]


def test_an_unregistered_stage_is_never_run() -> None:
    run = asyncio.run(StageMachine({"parse": Dummy("parse")}).run(_publication()))

    assert [row.stage for row in run.rows] == ["parse"]


def test_a_stage_name_outside_the_contract_is_refused() -> None:
    with pytest.raises(ValueError):
        StageMachine({"bogus": Dummy("parse")})


def test_an_empty_machine_is_refused() -> None:
    with pytest.raises(ValueError):
        StageMachine({})


def test_a_stage_that_returns_a_foreign_row_is_refused() -> None:
    with pytest.raises(ValueError):
        asyncio.run(StageMachine({"parse": Liar()}).run(_publication()))


def test_an_empty_run_has_no_failure_and_is_complete() -> None:
    run = StageRun(rows=())

    assert run.failed is None and run.complete
