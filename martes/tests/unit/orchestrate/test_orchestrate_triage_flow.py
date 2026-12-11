"""The triage state machine end to end, offline (plan S-47; DoD 2, 3, 5, 9; MF-4, MF-10, MF-11).

The fixtures are in ``conftest.py``: a real store, audit chain, gate over the toy policy tree, real
evidence fetch over scripted sources, and the real dossier, rank, validate and render stages, with
a scripted C-06 daemon. A passing run is checked for its order of events, its run row, its single
config-snapshot row, its master result and what it rendered.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from martes.audit import read_rows
from martes.contracts.result import MasterResult
from martes.state import RunRow
from martes.state import read_run as _read_run


def read_run(database: Any, run_id: str) -> RunRow:
    row = _read_run(database, run_id)
    assert row is not None
    return row


def test_a_triage_run_passes_the_gate_before_any_remote_call_and_completes(world: Any) -> None:
    outcome = world.run()

    assert (outcome.exit_code, outcome.status) == (0, "complete")
    # the classifier (policy.classified) came first; every remote-role call followed it
    assert world.daemon.events == [
        "read_tags",
        *(["classify_fixed:shape_validation"] * 4),
        "classify_fixed:policy_decision",
        "classify",
        "chat:martes.prompt.query_spec",
        "chat:martes.prompt.write_up",
    ]
    assert world.opened == 1
    assert world.daemon.closed is True
    result = outcome.result
    assert isinstance(result, MasterResult)
    assert result.writeup_status.state == "validated"
    assert [c.rank for c in result.candidates] == [1, 2, 3]
    assert outcome.rendered
    assert json.loads(outcome.result_json)["run_id"] == "orch1"


def test_research_is_reported_absent_and_the_sources_are_listed(world: Any) -> None:
    result = world.run().result

    assert result.coverage.research == "absent"
    assert result.versions.ontology == "absent"
    assert [s.provider for s in result.sources] == ["materials_project", "cod", "oqmd"]
    assert result.sources[0].database_version == "2026.09.28"
    assert result.coverage.gaps == []


def test_the_run_row_is_finished_and_holds_no_request_text(world: Any) -> None:
    world.run()

    row = read_run(world.database, "orch1")
    assert (row.status, row.exit_code, row.mode) == ("complete", 0, "triage")
    assert row.daemon_bind_check == "loopback_only"
    assert row.request_byte_length == len(world.request.encode())
    assert row.query_spec is not None
    assert world.canary not in repr(row)


def test_one_config_snapshot_row_is_written_for_an_admitted_run(world: Any) -> None:
    outcome = world.run()

    rows = list(read_rows(world.database, world.key, kind="config_snapshot"))
    assert len(rows) == 1
    assert dict(rows[0].fields)["config_hash"] == outcome.result.effective_config_hash


def test_every_remote_call_carries_the_gate_pass_and_the_write_up_holds_no_request_text(
    world: Any,
) -> None:
    world.run()

    interpret, writeup = world.daemon.calls
    assert world.canary in interpret.document
    assert world.canary not in writeup.document
    assert interpret.granted is not None
    assert json.loads(interpret.document)["mode"] == "triage"
    assert json.loads(writeup.document)["input"] == "martes.prompt_input.write_up/0"
    assert {c.role for c in world.daemon.calls} == {"martes"}


def test_the_spend_of_both_remote_calls_is_counted(world: Any) -> None:
    result = world.run().result

    # one unit per million tokens, input and output: (400 + 120 + 900 + 300) / 1e6
    assert result.coverage.spend_used == pytest.approx(0.00172)
