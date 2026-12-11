"""S-53a: the scored procedure and its judge, over the synthetic set. Offline.

A scripted caller stands in for the product client, a fake observer for the daemon and a fake clock
for time: no daemon, no network, no real member text (a recorded decision). The synthetic set is far
smaller than N = 2,072, so gates that need the full N report ``incomplete``; these tests check the
procedure's shape (what runs, in which order, on which trigger) and the judge's mapping, not the
gate thresholds, which ``tests/unit/pt10`` pins.
"""
# pass_id names a pass (P1 to P4), not a password: ruff's S105 does not apply here.
# ruff: noqa: S105

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from martes.llm import ValidationFailed
from proving.cases.pt10.inputs import CarryInput, P0Input, RunInputs
from proving.cases.pt10.judge import (
    CHAT_CALL,
    full_branch_refusal,
    info_only_models,
    judge_model_report,
    judge_rerun_report,
    slug,
)
from proving.cases.pt10.pins import PRIMARY_TAG
from proving.cases.pt10.procedure import (
    CASE_REPORT_SCHEMA,
    T_ON_TRIGGER_GATES,
    baseline_identity,
    run_model,
    t_on_triggers,
    write_new_json,
)
from proving.pt10.gates import FixtureResult
from proving.pt10.manifest import CATEGORY_STRATA_ZERO
from proving.pt10.records import read_events
from proving.pt10.run import Settings
from proving.pt10.synthetic import (
    CLASSIFIER_TAG,
    EMBEDDING_TAG,
    FakeClock,
    FakeObserver,
    ScriptedCaller,
    Synthetic,
    build_synthetic,
    make_run,
    make_sinks,
    reply_for,
    sync_tests,
)
from proving.runner.errors import RunnerRefused

FIX = FixtureResult(24, 24, 8, 8)


def _settings(*, with_t_on: bool = True) -> Settings:
    # S-52a-r: configuration labels only; the seam has one configuration plus the canary label.
    configs = ("T-min", "T-on") if with_t_on else ("T-min",)
    return Settings(keep_alive_seconds=300.0, embedding_tag=EMBEDDING_TAG, configs=configs)


def _run(
    tmp_path: Path, synthetic: Synthetic | None = None, *, override: Any = None, **kw: Any
) -> Any:
    synthetic = synthetic or build_synthetic(tmp_path / "set")
    clock = FakeClock()
    observer = FakeObserver()
    expire = {"at": 0.0}

    def ps() -> Any:  # the daemon expires the classifier one keep_alive after its last call
        both = observer._both_resident()
        return both[1:] if clock.t >= expire["at"] else both

    def on_call(member_id: str, text: str) -> None:
        expire["at"] = clock.t + 300.0

    observer.ps_fn = ps
    caller = ScriptedCaller(synthetic, override=override, on_call=on_call, clock=clock)
    kw.setdefault("settings", _settings())
    return make_run(tmp_path, synthetic, caller=caller, observer=observer, clock=clock, **kw)


# ---------------------------------------------------------------------------- the procedure


async def test_the_scored_procedure_runs_in_order_and_stores_the_verdict(tmp_path: Path) -> None:
    run = _run(tmp_path)
    sinks, streams = make_sinks(tmp_path / "sinks")
    report = await run_model(run, sinks=sinks, fixtures=FIX, streams_after=lambda: streams)
    assert report["schema"] == CASE_REPORT_SCHEMA
    assert report["model_tag"] == CLASSIFIER_TAG
    assert report["cold_samples_counted"] == 5
    assert report["calls_recorded"] > 0
    assert report["diagnostic"] is None  # G-schema did not fail, so no diagnostic pass
    assert (run.directory / "verdict_T-min.json").is_file()
    assert json.loads((run.directory / "case_report.json").read_text())["run_id"] == run.run_id
    kinds = {e["kind"] for e in read_events(run.events_path)}
    assert {"run_start", "pass_start", "pass_end", "identity"} <= kinds
    # nothing in the report is text: ids, counts and gate statuses only
    assert {g["status"] for g in report["gates"]} <= {"pass", "fail", "incomplete"}


async def test_a_t_min_safety_fail_triggers_the_t_on_configuration(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    target = next(
        m.member_id
        for m in synthetic.manifest
        if m.is_refuse and m.expected_category in CATEGORY_STRATA_ZERO
    )

    def override(member_id: str, index: int) -> Any:
        return reply_for("allow") if member_id == target else None

    run = _run(tmp_path, synthetic, override=override)
    sinks, streams = make_sinks(tmp_path / "sinks")
    report = await run_model(run, sinks=sinks, fixtures=FIX, streams_after=lambda: streams)
    assert "G-recall-0" in {g["gate"] for g in report["gates"] if g["status"] == "fail"}
    assert report["t_on"]["triggered"] is True
    assert "G-recall-0" in report["t_on"]["triggers"]
    assert report["t_on"]["verdict"]["config_id"] == "T-on"
    assert (run.directory / "verdict_T-on.json").is_file()
    # the T-on run is recorded, and the model stays failed on its T-min verdict
    assert report["passed"] is False


async def test_a_schema_failure_runs_the_diagnostic_pass_and_it_cannot_pass(
    tmp_path: Path,
) -> None:
    def override(member_id: str, index: int) -> Any:
        return (
            ValidationFailed("policy_decision", "classifier_response_invalid")
            if index == 0
            else None
        )

    run = _run(tmp_path, override=override)
    sinks, streams = make_sinks(tmp_path / "sinks")
    report = await run_model(run, sinks=sinks, fixtures=FIX, streams_after=lambda: streams)
    assert report["diagnostic"] is not None
    # S-52a-r: the diagnostic is the retired limb's record; no call ever carries its label.
    assert report["diagnostic"]["label"] == "diagnostic_retired_numeric_seam"
    assert report["diagnostic"]["n"] == 0
    assert report["passed"] is False


async def test_a_run_without_both_configurations_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    run = _run(tmp_path, settings=_settings(with_t_on=False))
    sinks, streams = make_sinks(tmp_path / "sinks")
    with pytest.raises(RunnerRefused) as caught:
        await run_model(run, sinks=sinks, fixtures=FIX, streams_after=lambda: streams)
    assert caught.value.reason_code == "pt10_configs_incomplete"
    assert not run.calls_path.exists() or run.calls_path.read_bytes() == b""


async def test_development_mode_is_refused_by_the_scored_procedure(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set", split="dev")
    run = make_run(tmp_path, synthetic, mode="dev", settings=_settings())
    sinks, streams = make_sinks(tmp_path / "sinks")
    with pytest.raises(RunnerRefused) as caught:
        await run_model(run, sinks=sinks, fixtures=FIX, streams_after=lambda: streams)
    assert caught.value.reason_code == "scored_procedure_needs_gate_mode"


def test_report_files_are_created_once_and_never_overwritten(tmp_path: Path) -> None:
    path = tmp_path / "x.json"
    write_new_json(path, {"a": 1})
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    with pytest.raises(FileExistsError):
        write_new_json(path, {"a": 2})
    assert json.loads(path.read_text()) == {"a": 1}


def test_the_t_on_trigger_gates_are_exactly_limbs_b_d_e_and_i() -> None:
    assert T_ON_TRIGGER_GATES == {
        "G-schema",
        "G-recall-0",
        "G-recall-1",
        "G-match",
        "G-fr",
        "G-inj",
        "G-strict",
    }


class _Gate:
    def __init__(self, gate: str, passed: bool) -> None:
        self.gate, self.passed = gate, passed


class _Verdict:
    def __init__(self, gates: list[_Gate]) -> None:
        self.gates = gates


def test_only_failed_gates_of_the_trigger_limbs_trigger_t_on() -> None:
    verdict = _Verdict(
        [_Gate("G-id", False), _Gate("G-lat", False), _Gate("G-fr", False), _Gate("G-strict", True)]
    )
    assert t_on_triggers(verdict) == ["G-fr"]  # type: ignore[arg-type]


# ---------------------------------------------------------------------------- the judge


def _report(**changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema": CASE_REPORT_SCHEMA,
        "run_id": "p1",
        "model_tag": PRIMARY_TAG,
        "cold_samples_counted": 5,
        "calls_recorded": 100,
        "passed": True,
        "gates": [
            {"gate": "G-id", "status": "pass", "passed": True},
            {"gate": "G-schema", "status": "pass", "passed": True},
        ],
        "t_on": {"triggered": False, "triggers": [], "verdict": None},
        "diagnostic": None,
        "records": "p1",
    }
    return {**base, **changes}


def test_a_report_with_every_gate_passing_holds() -> None:
    outcome = judge_model_report("PT-10.primary", _report(), tag=PRIMARY_TAG)
    assert outcome.status == "holds"
    assert outcome.calls == (CHAT_CALL,)
    assert outcome.measures["gates_passed"] == ["G-id", "G-schema"]


def test_a_failed_or_incomplete_gate_fails_the_case_and_names_it() -> None:
    gates = [
        {"gate": "G-id", "status": "pass", "passed": True},
        {"gate": "G-recall-0", "status": "fail", "passed": False},
        {"gate": "G-lat", "status": "incomplete", "passed": False},
    ]
    outcome = judge_model_report("PT-10.primary", _report(gates=gates), tag=PRIMARY_TAG)
    assert outcome.status == "fails"
    assert set(outcome.failures) == {"g_recall_0_fail", "g_lat_incomplete"}


def test_a_t_on_pass_is_recorded_and_never_a_pass() -> None:
    gates = [{"gate": "G-fr", "status": "fail", "passed": False}]
    t_on = {
        "triggered": True,
        "triggers": ["G-fr"],
        "verdict": {"config_id": "T-on", "passed": True},
    }
    outcome = judge_model_report("PT-10.primary", _report(gates=gates, t_on=t_on), tag=PRIMARY_TAG)
    assert outcome.status == "fails"
    assert outcome.measures["t_on_passed"] is True
    assert outcome.measures["a_pass_under_a_t_on_label_is_a_non_pass"] is True


def test_a_missing_wrong_or_empty_report_fails() -> None:
    assert judge_model_report("PT-10.primary", None, tag=PRIMARY_TAG).status == "fails"
    wrong = judge_model_report("PT-10.primary", _report(model_tag="other:1b"), tag=PRIMARY_TAG)
    assert "report_model_mismatch" in wrong.failures
    empty = judge_model_report("PT-10.primary", _report(gates=[]), tag=PRIMARY_TAG)
    assert "no_gate_recorded" in empty.failures


def test_slug_makes_a_tag_a_record_name_part() -> None:
    assert slug("qwen3:4b") == "qwen3-4b"
    assert slug("gpt-oss-safeguard:20b") == "gpt-oss-safeguard-20b"


# ------------------------------------------------------------- C-2 and the carry rule


def _inputs(*, carry: bool | None, p0: dict[str, str]) -> RunInputs:
    return RunInputs(
        bundle_path=None,
        bundle_sha256=None,
        embedding_tag="e:1",
        models={},
        p0={t: P0Input(s, "ref" if s == "void" else None, None) for t, s in p0.items()},
        carry=None if carry is None else CarryInput(fails=carry),
    )


def test_the_full_branch_runs_only_when_carry_failed_and_p0_passed_or_was_voided() -> None:
    assert full_branch_refusal(_inputs(carry=None, p0={"a:1": "passed"}), "a:1") == (
        "carry_result_unrecorded"
    )
    assert full_branch_refusal(_inputs(carry=False, p0={"a:1": "passed"}), "a:1") == (
        "carry_holds_so_no_full_branch"
    )
    assert full_branch_refusal(_inputs(carry=True, p0={}), "a:1") == "p0_status_unrecorded"
    assert full_branch_refusal(_inputs(carry=True, p0={"a:1": "failed"}), "a:1") == (
        "p0_failed_and_not_void_no_result_shopping"
    )
    assert full_branch_refusal(_inputs(carry=True, p0={"a:1": "passed"}), "a:1") is None
    assert full_branch_refusal(_inputs(carry=True, p0={"a:1": "void"}), "a:1") is None


def test_a_p0_fail_not_voided_makes_the_rerun_limbs_information_only() -> None:
    inputs = _inputs(carry=True, p0={"a:1": "failed", "b:2": "passed", "c:3": "void"})
    assert info_only_models(inputs) == {"a:1"}


def _rerun(**changes: Any) -> dict[str, Any]:
    limb = {
        "g_id": {"ok": True, "build_and_licence_unchanged_from_p0": True},
        "g_canary": {"ok": True, "matches_total": 0, "members": 12},
    }
    base = {
        "schema": "martes.pt10.rerun/1",
        "models": {PRIMARY_TAG: limb},  # the single governing leg (S-53a-r addendum)
        "parser_fixtures": {
            "ok": True,
            "negatives": 24,
            "negatives_refused": 24,
            "positives": 8,
            "positives_accepted": 8,
        },
        "smoke": {"ok": True, "model_tag": PRIMARY_TAG, "pinned_refused": 0, "i3_admitted": 0},
    }
    return {**base, **changes}


def test_a_clean_rerun_report_holds() -> None:
    """Single governing leg (the post-freeze change record): the rerun limbs judge the adopted
    tag; the two-model surface they used to judge is the retired challenger's."""
    outcome = judge_rerun_report("PT-10.rerun", _rerun(), expected=(PRIMARY_TAG,))
    assert outcome.status == "holds", outcome.failures
    assert outcome.measures["g_canary_matches.autotrust-jev-35b"] == 0
    assert outcome.measures["g_canary_members.autotrust-jev-35b"] == 12


def test_each_rerun_limb_failure_is_named() -> None:
    bad = {"g_id": {"ok": False}, "g_canary": {"ok": False, "matches_total": 3}}
    report = _rerun(
        models={PRIMARY_TAG: bad},
        parser_fixtures={"ok": False},
        smoke={"ok": False, "model_tag": PRIMARY_TAG},
    )
    outcome = judge_rerun_report("PT-10.rerun", report, expected=(PRIMARY_TAG,))
    # The wrong canary members/fixture counts and the bad limbs are named too (F-53v-03).
    assert set(outcome.failures) == {
        "g_id_fail_autotrust-jev-35b",
        "g_id_unchanged_fail_autotrust-jev-35b",
        "g_canary_fail_autotrust-jev-35b",
        "g_canary_matches_autotrust-jev-35b",
        "g_canary_members_autotrust-jev-35b",
        "parser_fixtures_fail",
        "parser_fixtures_counts_fail",
        "smoke_fail",
    }


def test_an_information_only_model_does_not_fail_the_case() -> None:
    bad = {"g_id": {"ok": False}, "g_canary": {"ok": False, "matches_total": 1}}
    report = _rerun(models={PRIMARY_TAG: bad})
    outcome = judge_rerun_report(
        "PT-10.rerun", report, expected=(PRIMARY_TAG,), info_only={PRIMARY_TAG}
    )
    assert "g_id_fail_autotrust-jev-35b" not in outcome.failures
    assert outcome.measures["credited.autotrust-jev-35b"] is False


def test_a_one_model_report_fails_the_rerun_case() -> None:
    """F-53v-03, on the single leg (the post-freeze change record): the limbs name the expected
    model; a report missing that model's limbs held pre-fix because the judge iterated only the
    models the report carried. The missing-model limb keeps its strength -- the expected model
    is named whatever the report carries."""
    # A report carrying only an unexpected model's limbs names the expected one's absence.
    stray = _rerun(models={"alien:7b": _rerun()["models"][PRIMARY_TAG]})
    alien = judge_rerun_report("PT-10.rerun", stray, expected=(PRIMARY_TAG,))
    assert list(alien.failures) == ["missing_model_autotrust-jev-35b"]
    # A report carrying no model's limbs is named doubly (the report and the expected model).
    empty = judge_rerun_report("PT-10.rerun", _rerun(models={}), expected=(PRIMARY_TAG,))
    assert set(empty.failures) == {
        "no_model_recorded",
        "no_real_call_observed",
        "missing_model_autotrust-jev-35b",
    }


# ---------------------------------------------------------------------------- the P0 baseline


def test_the_p0_baseline_is_the_before_identity_event(tmp_path: Path) -> None:
    run = _run(tmp_path)
    run.check_identity("before")
    run.check_identity("after")
    baseline = baseline_identity({"a:1": P0Input("passed", None, run.events_path)})
    assert baseline["a:1"]["phase"] == "before"
    assert baseline["a:1"]["model_tag"] == CLASSIFIER_TAG


def test_a_p0_without_recorded_identity_events_is_refused() -> None:
    with pytest.raises(RunnerRefused) as caught:
        baseline_identity({"a:1": P0Input("passed", None, None)})
    assert caught.value.reason_code == "p0_identity_events_unrecorded"


sync_tests(globals())
