"""Offline self-tests for the DOCTOR judge after doctor's ``degraded`` outcome (fixL8d, plan S-13).

G2 plan amendment 4 item 6 and ``S-18_S-26_ruling.md`` sections 2.1 to 2.3: the judge keys on
``checks_failed``, not on ``outcome == "ok"``; a fenced ``degraded`` OPTIMADE line is not a
failure; every OPTIMADE timeout records its phase as a code and a ``connect``-phase timeout is a
hard failure routed to the driver; ``policy_hash`` equals the package-only hash; and each listed
provider returns ``ok`` in at least one S-26 run (the credit floor) or the limb is not run, unmet
for provider reasons.

The degraded and timed-out lines are written by the product itself: ``doctor._optimade_failure``
(which reads the phase from the error and asks the egress layer's ``info_probe_degraded``) over
``_Report``, with errors made by ``DependencyUnavailable.timed_out``. Earlier S-26 runs are real
``RunRecord`` documents holding the judge's own ``as_data``, serialised and read back from disk.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from test_cases_doctor_live import (
    LOOPBACK,
    absent_tag,
    build,
    edit,
    failing_mp,
    good_tail,
    unreachable,
)
from test_cases_pt3 import ABSENT, clean_count

from martes.cli import doctor
from martes.cli.doctor import _Report
from martes.egress import (
    DEGRADED_TIMEOUT_PHASES,
    TIMEOUT_PHASES,
    DependencyUnavailable,
    OptimadeClient,
)
from martes.egress.services import optimade_service_id
from proving.cases.catalog import case
from proving.cases.doctor_live import (
    CONNECT_PHASE,
    DEGRADED_PHASES,
    DOCTOR_PROVIDERS,
    FLOOR_UNMET,
    NEGATIVE_CASES,
    PriorRun,
    PriorRuns,
    judge_doctor,
    judge_negative,
    prior_runs,
    read_prior_runs,
)
from proving.cases.engine_controls import RunSummary
from proving.cases.outcome import CaseOutcome
from proving.cases.pt8 import RECORDS_ENV
from proving.runner.record import RunRecord

ENGINE = "sha256:" + "2" * 64
OLD = "sha256:" + "9" * 64
PINS = {"engine": ENGINE}
FLOOR = "limb.optimade_ok_floor_"
FROM = "optimade_ok_floor_"  # the limb's own measures: <provider>_from, <provider>_run_id


def failure_line(provider: str, error: DependencyUnavailable) -> Callable[[_Report], None]:
    """Write ``provider``'s OPTIMADE line through the product's own failure path."""
    client = cast(OptimadeClient, SimpleNamespace(service_id=optimade_service_id(provider)))

    def write(report: _Report) -> None:
        doctor._optimade_failure(report, client, provider, error)

    return write


def timeout(provider: str, phase: str, *, tls: bool = True) -> DependencyUnavailable:
    return DependencyUnavailable.timed_out(
        optimade_service_id(provider), timeout_phase=phase, tls_verified=tls, hops=0
    )


def tail_with(
    provider: str, write: Callable[[_Report], None], base: Callable[[_Report], None] = good_tail
) -> Callable[[_Report], None]:
    """``base`` with ``provider``'s ``ok`` OPTIMADE line replaced by ``write``'s line."""

    def tail(report: _Report) -> None:
        real = report.passed

        def passed(check: str, fields: Any = None) -> None:
            if check == "optimade" and (fields or {}).get("provider") == provider:
                write(report)
                return
            real(check, fields)

        report.passed = passed  # type: ignore[method-assign]
        try:
            base(report)
        finally:
            report.passed = real  # type: ignore[method-assign]

    return tail


@pytest.fixture
def negatives(capsys: pytest.CaptureFixture[str]) -> dict[str, RunSummary]:
    return {
        "wrong_key": build(failing_mp(None), capsys),
        "removed_key": build(failing_mp("credential_absent"), capsys),
        "unreachable_daemon": build(unreachable, capsys),
        "absent_tag": build(absent_tag, capsys),
    }


def judge(
    positive: RunSummary | None,
    negatives: dict[str, RunSummary],
    prior: PriorRuns | None = None,
) -> CaseOutcome:
    return judge_doctor(
        positive,
        negatives,
        LOOPBACK,
        LOOPBACK,
        real_key=clean_count(),
        receiver=ABSENT,
        prior=prior,
    )


def degraded_oqmd(capsys: pytest.CaptureFixture[str], phase: str = "reading_body") -> RunSummary:
    return build(tail_with("oqmd", failure_line("oqmd", timeout("oqmd", phase))), capsys)


def stored(outcome: CaseOutcome, *, run_id: str, image: str = ENGINE) -> dict[str, Any]:
    """``outcome`` as a real S-26 run record on ``image`` (serialised and parsed back)."""
    record = RunRecord(run_id=run_id, step_id="S-26", key_ids={})
    record.record_image("engine", reference="martes-engine", observed=image, pinned=ENGINE)
    record.add_result(case("DOCTOR").record_name, image="engine", data=outcome.as_data())
    loaded = json.loads(record.serialise())
    assert isinstance(loaded, dict)
    return loaded


# ------------------------------------------------------------- degraded is not a failure


def test_the_product_writes_these_lines_degraded_on_the_egress_layer_evidence(
    capsys: pytest.CaptureFixture[str],
) -> None:
    run = degraded_oqmd(capsys)
    lines = [r.fields for r in run.results if r.fields.get("check") == "optimade"]
    oqmd = next(f for f in lines if f.get("provider") == "oqmd")
    assert oqmd["status"] == "degraded" and oqmd["timeout_phase"] == "reading_body"
    summary = next(r.fields for r in run.results if r.fields.get("record") == "summary")
    assert summary["outcome"] == "degraded" and summary["checks_failed"] == 0
    assert summary["checks_degraded"] == 1 and run.exit_code == 0


def test_a_degraded_oqmd_line_is_not_a_failure_and_is_recorded_as_codes(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary]
) -> None:
    out = judge(degraded_oqmd(capsys), negatives)
    assert not out.failures, out.failures
    assert "summary_not_ok" not in out.failures
    m = out.measures
    assert m["optimade_oqmd_status"] == "degraded" and m["optimade_cod_status"] == "ok"
    assert m["optimade_oqmd_degraded_reason"] == "egress_timeout"
    assert m["optimade_oqmd_timeout_phase"] == "reading_body"
    assert m["degraded_lines"] == 1 and m["checks_degraded"] == 1
    assert m["summary_outcome"] == "degraded"
    assert "engine:doctor_optimade_oqmd_degraded" in out.calls
    assert "engine:doctor_optimade_oqmd" not in out.calls


def test_a_5xx_degraded_line_is_admitted_without_a_phase(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary]
) -> None:
    error = DependencyUnavailable(
        optimade_service_id("cod"), "dependency_server_error", redirect_followed=False
    )
    out = judge(build(tail_with("cod", failure_line("cod", error)), capsys), negatives)
    assert not out.failures, out.failures
    assert out.measures["optimade_cod_degraded_reason"] == "dependency_server_error"
    assert "optimade_cod_timeout_phase" not in out.measures


def test_summary_is_keyed_on_checks_failed_and_must_match_its_degraded_count(
    capsys: pytest.CaptureFixture[str],
) -> None:
    run = degraded_oqmd(capsys)
    said_ok = edit(run, {"record": "summary"}, outcome="ok")
    assert "summary_outcome_not_its_degraded_count" in judge(said_ok, {}).failures
    miscounted = edit(run, {"record": "summary"}, checks_degraded=0)
    assert "summary_degraded_count_mismatch" in judge(miscounted, {}).failures
    strict = edit(run, {"record": "summary"}, strict=True)
    assert "summary_strict_without_the_option" in judge(strict, {}).failures
    failed = edit(run, {"record": "summary"}, checks_failed=1, outcome="degraded")
    assert "summary_not_ok" in judge(failed, {}).failures
    clean = build(good_tail, capsys)
    said_degraded = edit(clean, {"record": "summary"}, outcome="degraded")
    assert "summary_outcome_not_its_degraded_count" in judge(said_degraded, {}).failures


@pytest.mark.parametrize(
    ("match", "changes", "failure"),
    [
        ({"check": "materials_project"}, {"status": "degraded"}, "degraded_outside_optimade_"),
        (
            {"check": "optimade", "provider": "oqmd"},
            {"timeout_phase": "connect"},
            "degraded_phase_not_admitted_oqmd",
        ),
        (
            {"check": "optimade", "provider": "oqmd"},
            {"timeout_phase": "tls"},
            "degraded_phase_not_admitted_oqmd",
        ),
        (
            {"check": "optimade", "provider": "oqmd"},
            {"reason_code": "dependency_unavailable"},
            "degraded_reason_not_admitted_oqmd",
        ),
        (
            {"check": "optimade", "provider": "oqmd"},
            {"provider": "unlisted"},
            "degraded_provider_not_listed_unlisted",
        ),
    ],
)
def test_a_degraded_line_outside_its_fence_fails(
    capsys: pytest.CaptureFixture[str],
    match: dict[str, Any],
    changes: dict[str, Any],
    failure: str,
) -> None:
    run = degraded_oqmd(capsys)
    if match.get("check") == "materials_project":
        run = edit(run, {"record": "summary"}, checks_degraded=2)
    failures = judge(edit(run, match, **changes), {}).failures
    assert any(f.startswith(failure) for f in failures), (failure, failures)


def test_the_degraded_phases_are_pinned_here_and_agree_with_the_egress_layer() -> None:
    assert frozenset({"awaiting_response", "reading_body"}) == DEGRADED_PHASES
    assert frozenset(DEGRADED_TIMEOUT_PHASES) == DEGRADED_PHASES
    assert CONNECT_PHASE in TIMEOUT_PHASES and CONNECT_PHASE not in DEGRADED_PHASES


# ---------------------------------------------------------------------- timeout phases


def test_a_connect_phase_timeout_is_a_hard_failure_routed_to_the_driver(
    capsys: pytest.CaptureFixture[str],
) -> None:
    run = build(tail_with("oqmd", failure_line("oqmd", timeout("oqmd", "connect"))), capsys)
    line = next(r.fields for r in run.results if r.fields.get("provider") == "oqmd")
    assert line["status"] == "failed" and line["timeout_phase"] == "connect"
    out = judge(run, {})
    assert "connect_phase_timeout_oqmd" in out.failures
    assert "check_failed_optimade" in out.failures
    assert out.measures["optimade_oqmd_timeout_phase"] == "connect"
    assert out.measures["optimade_oqmd_routed_to_driver"] == "connect_phase_timeout"
    assert out.measures["optimade_oqmd_status"] == "failed"


@pytest.mark.parametrize("phase", sorted(TIMEOUT_PHASES - {"connect"}))
def test_every_other_timeout_phase_is_recorded_as_its_code(
    capsys: pytest.CaptureFixture[str], phase: str
) -> None:
    out = judge(degraded_oqmd(capsys, phase), {})
    assert out.measures["optimade_oqmd_timeout_phase"] == phase
    assert "optimade_oqmd_routed_to_driver" not in out.measures
    assert "connect_phase_timeout_oqmd" not in out.failures


@pytest.mark.parametrize("phase", [None, "", "somewhere_else"])
def test_a_timeout_without_a_recorded_phase_fails(
    capsys: pytest.CaptureFixture[str], phase: str | None
) -> None:
    run = edit(degraded_oqmd(capsys), {"provider": "oqmd"}, timeout_phase=phase)
    out = judge(run, {})
    assert "timeout_phase_unrecorded_oqmd" in out.failures
    assert out.measures["optimade_oqmd_timeout_phase"] == "unrecorded"


def test_negative_runs_admit_a_degraded_line_and_hold_every_timeout_phase(
    capsys: pytest.CaptureFixture[str],
) -> None:
    base = failing_mp(None)
    tolerant = build(
        tail_with("cod", failure_line("cod", timeout("cod", "awaiting_response")), base), capsys
    )
    measures: dict[str, Any] = {}
    assert judge_negative(NEGATIVE_CASES["wrong_key"], tolerant, measures) == []
    assert measures["negative_wrong_key_optimade_cod_timeout_phase"] == "awaiting_response"
    assert measures["negative_wrong_key_degraded_lines"] == 1
    connect = build(tail_with("cod", failure_line("cod", timeout("cod", "connect")), base), capsys)
    measures = {}
    problems = judge_negative(NEGATIVE_CASES["wrong_key"], connect, measures)
    assert "negative_wrong_key_connect_phase_timeout_cod" in problems
    assert measures["negative_wrong_key_optimade_cod_routed_to_driver"] == "connect_phase_timeout"
    unrecorded = edit(tolerant, {"provider": "cod"}, timeout_phase=None)
    assert "negative_wrong_key_timeout_phase_unrecorded_cod" in judge_negative(
        NEGATIVE_CASES["wrong_key"], unrecorded
    )


def test_judge_doctor_carries_the_negative_runs_phase_codes(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary]
) -> None:
    base = failing_mp(None)
    wrong_key = build(
        tail_with("cod", failure_line("cod", timeout("cod", "reading_body")), base), capsys
    )
    out = judge(build(good_tail, capsys), {**negatives, "wrong_key": wrong_key})
    assert out.status == "holds", out
    assert out.measures["negative_wrong_key_optimade_cod_timeout_phase"] == "reading_body"


# ------------------------------------------------------------------------ policy_hash


@pytest.mark.parametrize(
    "changes",
    [
        {"policy_hash_matches_package": False},
        {"effective_policy_hash": "5" * 64},
        {"effective_policy_hash": None, "package_policy_hash": None},
        {"effective_policy_hash": "", "package_policy_hash": ""},
    ],
)
def test_policy_hash_must_equal_the_package_only_hash(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary], changes: dict[str, Any]
) -> None:
    run = edit(build(good_tail, capsys), {"check": "policy_hash"}, **changes)
    out = judge(run, negatives)
    assert "policy_hash_not_package_only" in out.failures, out.failures
    assert out.measures["policy_hash_package_only"] is False


def test_policy_hash_package_only_is_recorded_on_a_pass(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary]
) -> None:
    out = judge(build(good_tail, capsys), negatives)
    assert out.status == "holds" and out.measures["policy_hash_package_only"] is True


# ------------------------------------------------------------------------- credit floor


def test_a_provider_never_ok_leaves_the_floor_not_run_unmet_for_provider_reasons(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary]
) -> None:
    out = judge(degraded_oqmd(capsys), negatives)
    assert out.status == "incomplete" and not out.passed and not out.failures, out
    assert out.measures[f"{FLOOR}oqmd"] == "not_run"
    assert out.measures[f"{FLOOR}oqmd.reason"] == FLOOR_UNMET
    assert out.reason is not None and "optimade_ok_floor_oqmd" in out.reason
    for provider in ("alexandria", "cod"):
        assert out.measures[f"{FLOOR}{provider}"] == "holds"
        assert out.measures[f"{FROM}{provider}_from"] == "this_run"


def test_an_earlier_credited_s26_run_with_ok_meets_the_floor(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary]
) -> None:
    earlier = PriorRuns((PriorRun("s26a", {p: "ok" for p in DOCTOR_PROVIDERS}),))
    out = judge(degraded_oqmd(capsys), negatives, prior=earlier)
    assert out.status == "holds", out
    assert out.measures[f"{FROM}oqmd_from"] == "earlier_run"
    assert out.measures[f"{FROM}oqmd_run_id"] == "s26a"
    assert out.measures["optimade_floor_prior_runs"] == 1
    degraded_too = PriorRuns((PriorRun("s26a", {"oqmd": "degraded"}),))
    assert judge(degraded_oqmd(capsys), negatives, prior=degraded_too).status == "incomplete"


def test_the_floor_reads_real_s26_records_across_runs(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary], tmp_path: Path
) -> None:
    first = judge(degraded_oqmd(capsys), negatives)
    assert first.status == "incomplete"
    second_run = build(
        tail_with("cod", failure_line("cod", timeout("cod", "awaiting_response"))), capsys
    )
    assert judge(second_run, negatives).status == "incomplete"  # cod never ok on its own
    path = tmp_path / "S-26" / "s26a" / "run_record.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(json.dumps(stored(first, run_id="s26a")).encode())
    prior = read_prior_runs({RECORDS_ENV: str(tmp_path)}, default_root=None, pins=PINS)
    assert [r.run_id for r in prior.runs] == ["s26a"]
    assert prior.runs[0].statuses["oqmd"] == "degraded" and prior.runs[0].statuses["cod"] == "ok"
    second = judge(second_run, negatives, prior=prior)
    assert second.status == "holds", second
    assert second.measures[f"{FROM}cod_from"] == "earlier_run"
    assert second.measures[f"{FROM}oqmd_from"] == "this_run"
    assert read_prior_runs({}, default_root=tmp_path, pins=PINS).runs == prior.runs
    assert read_prior_runs({}, default_root=None, pins=PINS) == PriorRuns()


def test_prior_runs_skip_other_images_uncredited_and_unusable_results(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary]
) -> None:
    ok = judge(build(good_tail, capsys), negatives)
    assert ok.status == "holds"
    good = stored(ok, run_id="s26good")
    other_image = stored(ok, run_id="s26old", image=OLD)
    uncredited = stored(ok, run_id="s26uncredited")
    uncredited["results"][0]["credited"] = False
    unusable = stored(ok, run_id="s26unusable")
    unusable["results"][0]["data"] = "not a mapping"
    other_step = {**stored(ok, run_id="s18"), "step_id": "S-18"}
    other_name = stored(ok, run_id="s26othername")
    other_name["results"][0]["name"] = "pt-3"
    not_a_list = {**stored(ok, run_id="s26nolist"), "results": {"x": 1}}
    mixed = stored(ok, run_id="s26mixed")  # its result is on the pin; another image is not
    mixed["images"]["test_runner"] = {
        "reference": "martes-test-runner",
        "observed": OLD,
        "pinned": OLD,
        "matches_pin": True,
    }
    records = [good, other_image, uncredited, unusable, other_step, other_name, not_a_list, mixed]
    prior = prior_runs(records, PINS, unreadable=2)
    assert [r.run_id for r in prior.runs] == ["s26good"]
    assert prior.skipped == 4 and prior.unreadable == 2
    assert prior_runs([good], None).runs == ()  # no usable pins: nothing matches
    out = judge(degraded_oqmd(capsys), negatives, prior=prior)
    assert out.measures["optimade_floor_prior_skipped"] == 4
    assert out.measures["optimade_floor_prior_unreadable"] == 2


def test_the_floor_needs_the_earlier_ok_from_the_same_provider(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary]
) -> None:
    others = PriorRuns((PriorRun("s26a", {"alexandria": "ok", "cod": "ok", "oqmd": "failed"}),))
    out = judge(degraded_oqmd(capsys), negatives, prior=others)
    assert out.measures[f"{FLOOR}oqmd"] == "not_run"


def test_a_failed_positive_run_never_meets_the_floor_from_itself(
    capsys: pytest.CaptureFixture[str],
) -> None:
    run = edit(build(good_tail, capsys), {"provider": "oqmd"}, status="failed")
    out = judge(run, {})
    assert out.status == "fails" and out.measures[f"{FLOOR}oqmd"] == "not_run"
    missing = judge(None, {})
    assert all(missing.measures[f"{FLOOR}{p}"] == "not_run" for p in DOCTOR_PROVIDERS)


def test_a_record_of_the_outcome_keeps_every_new_measure_key_valid(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary]
) -> None:
    connect = build(tail_with("oqmd", failure_line("oqmd", timeout("oqmd", "connect"))), capsys)
    for out in (judge(degraded_oqmd(capsys), negatives), judge(connect, negatives)):
        data = stored(out, run_id="s26keys")["results"][0]["data"]
        assert data["measures"] == dict(out.measures)


def test_the_live_doctor_test_feeds_the_floor_its_earlier_runs() -> None:
    source = (Path(__file__).resolve().parents[3] / "live" / "test_live_doctor.py").read_text()
    assert "read_prior_runs(default_root=STAGING_ROOT, pins=h.pins.pins)" in source
    assert "prior=prior," in source
