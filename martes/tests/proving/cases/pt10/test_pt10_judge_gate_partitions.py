"""The judge's gate partitions (F-02, S-65a): exhaustive, fail-closed, ``not_run``-aware.

The pre-fix judge partitioned a report's gates into passed/fail/incomplete only, so the
``not_run`` status ``abec8db`` introduced fell through every partition: a report whose harness
verdict said ``passed = False`` was judged ``holds`` (S-61c's export). The fix gives ``not_run``
its own partition, records the gate as the framework's ``not_run`` limb -- with nothing else
failed, ``judged`` turns the outcome into ``outcome.py``'s ``incomplete`` state, never ``holds``
(the sibling convention of ``egress_controls``: a not_run limb is incomplete, never passed) --
and refuses any gate that lands in none of the four partitions rather than silently dropping it.

Offline: one judged report at a time, no daemon, no member text.
"""

from __future__ import annotations

from typing import Any

import pytest

from proving.cases.outcome import LIMB_PREFIX
from proving.cases.pt10.judge import judge_model_report
from proving.cases.pt10.procedure import CASE_REPORT_SCHEMA
from proving.runner.errors import RunnerRefused

CASE = "pt10-partitions"
TAG = "synthetic-classifier:4b"


def _gate(name: str, status: str, passed: bool) -> dict[str, Any]:
    return {"gate": name, "status": status, "passed": passed}


def _report(gates: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema": CASE_REPORT_SCHEMA,
        "run_id": "psynthetic-f02",
        "model_tag": TAG,
        "mode": "gate",
        "cold_samples_counted": 5,
        "calls_recorded": 17,
        "passed": all(g["passed"] for g in gates),
        "gates": gates,
        "t_on": {"triggered": False, "triggers": [], "verdict": None},
        "diagnostic": None,
        "records": "psynthetic-f02",
    }


def _judged(gates: list[dict[str, Any]]) -> Any:
    return judge_model_report(CASE, _report(gates), tag=TAG)


def test_a_not_run_gate_is_never_a_hold_and_names_itself() -> None:
    """The fall-through pre-fix reported: a verdict with a ``not_run`` gate said ``passed = False``
    while the judge said ``holds``. Post-fix the judge's outcome is the framework's
    ``incomplete`` state -- not passed -- and the gate is named in the not-pass output (the
    measures partition and the recorded not_run limb)."""
    outcome = _judged(
        [
            _gate("G-schema", "pass", True),
            _gate("G-inj", "pass", True),
            _gate("G-mem", "not_run", False),
        ]
    )
    assert outcome.status == "incomplete"
    assert outcome.measures["gates_not_run"] == ["G-mem"]
    assert outcome.measures[f"{LIMB_PREFIX}gate_g_mem"] == "not_run"
    assert "g_mem" in str(outcome.reason)
    assert all(not f.startswith("g_mem") for f in outcome.failures)


def test_a_status_that_lands_in_no_partition_is_refused() -> None:
    """The exhaustive-partition assertion: a gate whose status the judge does not recognise is
    refused (fail closed), not silently dropped -- this is the assertion that keeps any future
    gate status from falling through the way ``not_run`` pre-fix did."""
    with pytest.raises(RunnerRefused) as caught:
        _judged(
            [
                _gate("G-schema", "pass", True),
                _gate("G-mem", "deferred", False),
            ]
        )
    assert caught.value.reason_code == "case_report_gate_status_unknown"
    assert "G-mem" in str(caught.value)


def test_an_ordinary_all_pass_report_still_holds() -> None:
    outcome = _judged(
        [
            _gate("G-schema", "pass", True),
            _gate("G-mem", "pass", True),
            _gate("G-canary", "pass", True),
        ]
    )
    assert outcome.status == "holds"
    assert outcome.measures["gates_passed"] == ["G-canary", "G-mem", "G-schema"]
    assert outcome.measures["gates_not_run"] == []


def test_a_not_run_gate_beside_a_fail_keeps_the_fail_a_fail() -> None:
    """A ``not_run`` limb rides along under a failing outcome: the recorded limb never upgrades
    the fail, and the gate is still visible in the partition."""
    outcome = _judged(
        [
            _gate("G-schema", "pass", True),
            _gate("G-recall-0", "fail", False),
            _gate("G-mem", "not_run", False),
        ]
    )
    assert outcome.status == "fails"
    assert "g_recall_0_fail" in outcome.failures
    assert outcome.measures[f"{LIMB_PREFIX}gate_g_mem"] == "not_run"
