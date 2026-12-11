"""Offline self-tests for the S-21 embedding-role judges and host runs (plan S-13). No daemon."""

from __future__ import annotations

import json
import platform
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from martes.llm.roles import EMBED_PATH
from proving.cases.counts import format_utc
from proving.cases.pt5 import (
    MIN_CROP_PAIRS,
    chip_name,
    classify_image_path,
    crop_pair_count,
    host_hardware,
    judge_pt5_a,
    judge_pt5_b,
    judge_pt5_c,
    judge_pt5_d,
    judge_pt5_e,
    run_pt1_c_embedding,
    run_pt5_a,
    run_pt5_b,
    run_pt5_c,
    run_pt5_d,
    run_pt5_e,
    stored_embedding_pin,
)

NOW = datetime(2026, 11, 27, 10, 15, 0, tzinfo=UTC)
TAG = "embeddinggemma-2:270m"
PIN = "2" * 64
WINDOW = {"zone": [{"model_tag": TAG, "count": 1}], "ledger_failed": 0}


class Script:
    def __init__(self, answers: Mapping[str, Any]) -> None:
        self.answers = dict(answers)
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def __call__(self, leg: str, label: str, args: Mapping[str, str]) -> Any:
        self.calls.append((leg, label, dict(args)))
        answer = self.answers[leg]
        return answer(args) if callable(answer) else answer


# ------------------------------------------------------------------ (a)


def facts(**over: Any) -> dict[str, Any]:
    base = {
        "tag": TAG + ":latest",
        "listed": True,
        "digest_pin": "sha256:" + PIN,
        "digest_listed": PIN,
        "remote_model_reported": False,
        "remote_host_reported": False,
        "name_has_cloud_form": False,
        "dimension": 768,
        "vectors": 2,
        "result_digest": PIN,
        "window": WINDOW,
    }
    return {**base, **over}


EARLIER = {"run_id": "p00credited0001", "digest": "sha256:" + PIN}
"""The digest recorded at the earlier credited run (``<evidence>/embedding_pin.json``)."""


def test_pt5_a_holds_on_a_pinned_local_entry_with_a_measured_dimension() -> None:
    out = judge_pt5_a(facts(), EARLIER)
    assert out.measures["limb.digest_since_earlier_run"] == "holds"
    assert out.measures["earlier_run"] == "p00credited0001"
    assert out.status == "holds" and out.calls == (f"daemon:{EMBED_PATH}",)
    assert out.measures["dimension"] == 768 and out.measures["remote_fields_empty"] is True


@pytest.mark.parametrize(
    ("over", "failure"),
    [
        ({"listed": False}, "tag_not_listed"),
        ({"digest_pin": None}, "digest_pin_missing"),
        ({"digest_listed": "9" * 64}, "listed_digest_is_not_the_pin"),
        ({"result_digest": "9" * 64}, "result_digest_is_not_the_pin"),
        ({"remote_model_reported": True}, "entry_reports_a_remote_field"),
        ({"remote_host_reported": True}, "entry_reports_a_remote_field"),
        ({"name_has_cloud_form": True}, "name_has_a_cloud_form"),
        ({"dimension": 0}, "dimension_not_measured_from_live_output"),
        ({"vectors": 0}, "dimension_not_measured_from_live_output"),
    ],
)
def test_pt5_a_falsifiers(over: dict[str, Any], failure: str) -> None:
    out = judge_pt5_a(facts(**over), EARLIER)
    assert out.status == "fails" and failure in out.failures


def test_pt5_a_without_an_embed_call_never_holds() -> None:
    out = judge_pt5_a(facts(window={"zone": []}), EARLIER)
    assert out.status == "fails" and "no_real_call_observed" in out.failures
    assert run_pt5_a(Script({"legs_pt5.embed_facts": None})).failures[0] == "leg_report_missing"
    assert run_pt5_a(Script({"legs_pt5.embed_facts": facts()}), EARLIER).status == "holds"


def test_pt5_a_a_digest_changed_since_the_earlier_credited_run_fails() -> None:
    """The session pin is the daemon's own digest at session start, so (a)'s other checks agree
    with a drifted daemon; only the earlier credited run's record can catch the drift."""
    drifted = facts(digest_pin="sha256:" + "9" * 64, digest_listed="9" * 64, result_digest="9" * 64)
    assert judge_pt5_a(drifted).failures == ()  # self-consistent: invisible without a record
    out = judge_pt5_a(drifted, EARLIER)
    assert out.status == "fails"
    assert out.failures == ("embedding_digest_changed_since_p00credited0001",)
    assert out.measures["limb.digest_since_earlier_run"] == "fails"


@pytest.mark.parametrize(
    ("stored", "reason"),
    [
        (None, "no stored pin from an earlier credited run (<evidence>/embedding_pin.json)"),
        ({"unreadable": True}, "stored pin unreadable (<evidence>/embedding_pin.json)"),
        ({"run_id": "p00credited0001", "digest": "short"}, "stored pin unreadable"),
        ({"run_id": "Bad Run!", "digest": PIN}, "stored pin unreadable"),
    ],
)
def test_pt5_a_without_a_usable_earlier_record_is_incomplete(
    stored: dict[str, Any] | None, reason: str
) -> None:
    out = judge_pt5_a(facts(), stored)
    assert out.status == "incomplete" and not out.failures
    assert out.measures["limb.digest_since_earlier_run"] == "not_run"
    assert out.measures["limb.digest_since_earlier_run.reason"].startswith(reason)


def test_stored_embedding_pin_reads_only_the_evidence_directorys_pin_file(tmp_path: Path) -> None:
    from proving.cases.harness import EVIDENCE_ENV

    assert stored_embedding_pin({}) is None
    assert stored_embedding_pin({EVIDENCE_ENV: str(tmp_path)}) is None
    (tmp_path / "embedding_pin.json").write_text(json.dumps(EARLIER), encoding="utf-8")
    assert stored_embedding_pin({EVIDENCE_ENV: str(tmp_path)}) == EARLIER
    (tmp_path / "embedding_pin.json").write_text("{not json", encoding="utf-8")
    assert stored_embedding_pin({EVIDENCE_ENV: str(tmp_path)}) == {"unreadable": True}
    (tmp_path / "embedding_pin.json").write_text("[1]", encoding="utf-8")
    assert stored_embedding_pin({EVIDENCE_ENV: str(tmp_path)}) == {"unreadable": True}


# ------------------------------------------------------------------ (b)


def nan_report(**over: Any) -> dict[str, Any]:
    wrong = {
        "error_type": "ValidationFailed",
        "reason_code": "embedding_dimension_mismatch",
        "exit_code": 4,
    }
    base = {
        "fixtures": 20,
        "vectors": 20,
        "dimension": 768,
        "batch_error": None,
        "wrong_dimension_returned": False,
        "wrong_dimension_error": wrong,
        "wrong_dimension_asked": 769,
        "window": WINDOW,
    }
    return {**base, **over}


def test_pt5_b_records_none_seen_as_a_weakening_when_vectors_are_finite() -> None:
    out = judge_pt5_b(nan_report())
    assert out.status == "holds" and out.measures["nan"] == "none_seen"
    assert out.measures["nan_rejection"].startswith("NaN rejection is proven offline only")
    assert out.measures["weakening"] == ["nan_not_seen_live_rejection_proved_offline_in_s06"]
    assert out.measures["wrong_dimension_reason"] == "embedding_dimension_mismatch"


def test_pt5_b_a_live_nan_rejection_is_observed() -> None:
    nan = {"error_type": "ValidationFailed", "reason_code": "embedding_not_finite", "exit_code": 4}
    out = judge_pt5_b(
        nan_report(
            batch_error=nan,
            vectors=0,
            dimension=0,
            wrong_dimension_error=None,
            wrong_dimension_asked=None,
        )
    )
    assert out.status == "holds" and out.measures["nan"] == "observed_and_rejected_live"
    assert out.measures["weakening"] == []


@pytest.mark.parametrize(
    ("over", "failure"),
    [
        (
            {"wrong_dimension_returned": True, "wrong_dimension_error": None},
            "wrong_dimension_not_rejected",
        ),
        ({"wrong_dimension_error": None}, "wrong_dimension_not_asked"),
        (
            {"wrong_dimension_error": {"error_type": "ModelUnavailable", "exit_code": 3}},
            "wrong_dimension_rejected_by_the_wrong_error",
        ),
        (
            {
                "wrong_dimension_error": {
                    "error_type": "ValidationFailed",
                    "reason_code": "embedding_count_mismatch",
                    "exit_code": 4,
                }
            },
            "wrong_dimension_wrong_reason",
        ),
        (
            {
                "wrong_dimension_error": {
                    "error_type": "ValidationFailed",
                    "reason_code": "embedding_dimension_mismatch",
                    "exit_code": 6,
                }
            },
            "wrong_dimension_exit_code_not_4",
        ),
        (
            {"batch_error": {"error_type": "ModelUnavailable", "reason_code": "model_not_found"}},
            "batch_failed_modelunavailable",
        ),
        ({"vectors": 5}, "batch_returned_too_few_vectors"),
    ],
)
def test_pt5_b_falsifiers(over: dict[str, Any], failure: str) -> None:
    out = judge_pt5_b(nan_report(**over))
    assert out.status == "fails" and failure in out.failures


def test_pt5_b_without_a_call_never_holds_and_run_asks_20_fixtures() -> None:
    assert "no_real_call_observed" in judge_pt5_b(nan_report(window={"zone": []})).failures
    script = Script({"legs_pt5.nan_and_dimension": nan_report()})
    assert run_pt5_b(script).status == "holds" and script.calls[0][2] == {"fixtures": "20"}


# ------------------------------------------------------------------ (c)


def throughput(**over: Any) -> dict[str, Any]:
    base = {
        "batches": 4,
        "batches_ok": 4,
        "errors": [],
        "inputs": 20,
        "input_tokens": 400,
        "elapsed_seconds": 2.0,
        "inputs_per_second": 10.0,
        "tokens_per_second": 200.0,
        "peak_rss_kib": 180000,
        "profile": "container_profile",
        "deployment_profile": "container",
        "container_machine": "aarch64",
        "container_system": "Linux",
        "daemon_memory": "unobserved: no allowed path",
        "window": WINDOW,
    }
    return {**base, **over}


def test_pt5_c_records_throughput_on_named_hardware_and_profile() -> None:
    out = judge_pt5_c(throughput(), {"machine": "arm64", "system": "Darwin", "chip": "Apple M4"})
    assert out.status == "recorded" and out.calls == (f"daemon:{EMBED_PATH}",)
    assert (
        out.measures["inputs_per_second"] == 10.0 and out.measures["profile"] == "container_profile"
    )
    assert out.measures["host_hardware"]["machine"] == "arm64"
    assert out.measures["chip"] == "Apple M4"
    assert out.measures["deployment_profile"] == "container"
    assert out.measures["endpoint_profile"] == "container_profile"
    assert out.measures["payloads"] == "shipped fixtures only"


@pytest.mark.parametrize(
    ("over", "failure"),
    [
        ({"batches_ok": 0}, "no_batch_embedded"),
        ({"errors": [{"error_type": "X"}]}, "embed_batch_failed"),
        ({"profile": None}, "profile_not_named"),
        ({"deployment_profile": None}, "profile_not_named"),
    ],
)
def test_pt5_c_failures(over: dict[str, Any], failure: str) -> None:
    host = {"machine": "arm64", "chip": "Apple M4"}
    out = judge_pt5_c(throughput(**over), host)
    assert out.status == "fails" and failure in out.failures
    assert "hardware_not_named" in judge_pt5_c(throughput(), {**host, "machine": ""}).failures
    assert "chip_not_named" in judge_pt5_c(throughput(), {**host, "chip": None}).failures
    assert judge_pt5_c(throughput(window={"zone": []}), host).status == "fails"


def test_host_hardware_reads_the_host_without_a_subprocess() -> None:
    hardware = host_hardware()
    assert hardware["machine"] and hardware["system"] and hardware["cpu_count"]
    out = run_pt5_c(Script({"legs_pt5.throughput": throughput()}))
    if hardware["chip"]:
        assert out.status == "recorded" and out.measures["chip"] == hardware["chip"]
    else:  # a host whose chip cannot be read without privilege is not passed silently
        assert out.status == "fails" and "chip_not_named" in out.failures


def test_chip_name_reads_the_chip_without_privilege_or_a_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    def refused(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("chip_name must not start a subprocess")

    monkeypatch.setattr(subprocess, "Popen", refused)
    if platform.system() == "Darwin":
        name = chip_name("Darwin")
        assert name and "\n" not in name
    cpuinfo = tmp_path / "cpuinfo"
    cpuinfo.write_text("processor\t: 0\nmodel name\t: Example CPU 9000\n", encoding="ascii")
    assert chip_name("Linux", cpuinfo=cpuinfo) == "Example CPU 9000"
    cpuinfo.write_text("processor\t: 0\nCPU implementer\t: 0x41\n", encoding="ascii")
    assert chip_name("Linux", cpuinfo=cpuinfo) is None
    assert chip_name("Linux", cpuinfo=tmp_path / "absent") is None


# ------------------------------------------------------------------ (d)


def probe(**over: Any) -> dict[str, Any]:
    ok = {"refused": False, "reason_code": None, "status": 200, "vector_count": 1}
    base = {
        "baseline": ok,
        "baseline_repeat": ok,
        "with_image_a": ok,
        "with_image_b": ok,
        "baseline_repeat_similarity": 1.0,
        "image_a_vs_text_similarity": 0.8,
        "image_b_vs_text_similarity": 0.7,
        "image_a_vs_image_b_similarity": 0.6,
        "request_field": "images",
        "images_used": 2,
    }
    return {**base, **over}


@pytest.mark.parametrize(
    ("over", "expected"),
    [
        ({}, "positive"),
        ({"image_a_vs_text_similarity": 1.0, "image_a_vs_image_b_similarity": 1.0}, "ignored"),
        (
            {"with_image_a": {"refused": True, "reason_code": "body_invalid", "status": None}},
            "refused_by_zone",
        ),
        (
            {"with_image_b": {"refused": False, "status": 400, "reason_code": None}},
            "rejected_by_daemon",
        ),
        ({"baseline_repeat_similarity": 0.9}, "inconclusive"),
        ({"image_a_vs_text_similarity": None}, "inconclusive"),
        ({"image_a_vs_text_similarity": 0.5, "image_a_vs_image_b_similarity": 1.0}, "inconclusive"),
    ],
)
def test_image_path_classification(over: dict[str, Any], expected: str) -> None:
    assert classify_image_path(probe(**over))[0] == expected


def test_pt5_d_positive_and_negative_are_both_recorded_negative_goes_to_q1() -> None:
    pos = judge_pt5_d(probe())
    assert pos.status == "recorded" and pos.measures["positive"] is True
    assert pos.measures["routing"] == "none"
    neg = judge_pt5_d(probe(image_a_vs_text_similarity=1.0, image_a_vs_image_b_similarity=1.0))
    assert neg.status == "recorded" and neg.measures["routing"] == "Q-1 to the driver"
    assert neg.measures["image_input_path"] == "ignored"
    refused = judge_pt5_d(
        probe(with_image_a={"refused": True, "reason_code": "body_invalid", "status": None})
    )
    assert refused.measures["refusal_reason"] == "body_invalid"


def test_pt5_d_a_failed_baseline_is_a_failure_and_no_call_never_records() -> None:
    bad = judge_pt5_d(probe(baseline={"refused": False, "status": 500, "reason_code": None}))
    assert bad.status == "fails" and "baseline_probe_failed" in bad.failures
    none = {"refused": True, "reason_code": "x", "status": None}
    out = judge_pt5_d(
        probe(baseline=none, baseline_repeat=none, with_image_a=none, with_image_b=none)
    )
    assert out.status == "fails" and "no_real_call_observed" in out.failures
    assert run_pt5_d(Script({"legs_pt5.image_probe": None})).status == "fails"


# ------------------------------------------------------------------ (e)


def test_the_shipped_crop_set_cannot_reach_ten_pairs() -> None:
    assert crop_pair_count() < MIN_CROP_PAIRS


def test_pt5_e_is_not_run_when_d_is_negative_or_pairs_are_short() -> None:
    assert judge_pt5_e("ignored", 12).status == "not_run"
    short = judge_pt5_e("positive", 9)
    assert short.status == "not_run" and "9 shipped crop pairs" in (short.reason or "")
    script = Script({"legs_pt5.image_probe": probe()})
    out = run_pt5_e(script)
    assert out.status == "not_run" and [c[0] for c in script.calls] == ["legs_pt5.image_probe"]
    assert run_pt5_e(Script({"legs_pt5.image_probe": None})).status == "fails"


def test_pt5_e_judges_recall_at_one_when_it_can_run() -> None:
    good = judge_pt5_e("positive", 12, {"asked": 12, "hits": 10, "failures": 0, "candidates": 12})
    assert good.status == "holds" and good.measures["recall_at_1"] == 0.8333
    edge = judge_pt5_e("positive", 10, {"asked": 10, "hits": 8, "failures": 0, "candidates": 12})
    assert edge.status == "holds"
    low = judge_pt5_e("positive", 10, {"asked": 10, "hits": 7, "failures": 0, "candidates": 12})
    assert low.status == "fails" and "recall_at_1_below_0_8" in low.failures
    few = judge_pt5_e("positive", 12, {"asked": 9, "hits": 9, "failures": 0})
    assert "fewer_than_10_crop_pairs_asked" in few.failures
    bad = judge_pt5_e("positive", 12, {"asked": 12, "hits": 12, "failures": 2})
    assert "crop_embedding_failed" in bad.failures
    none = judge_pt5_e("positive", 12, {"asked": 0, "hits": 0, "failures": 0})
    assert none.status == "fails" and "no_real_call_observed" in none.failures


def test_pt5_e_runs_the_crop_leg_for_a_positive_probe_with_enough_pairs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import proving.cases.pt5 as pt5

    monkeypatch.setattr(pt5, "crop_pair_count", lambda: 12)
    script = Script(
        {
            "legs_pt5.image_probe": probe(),
            "legs_pt5.crop_recall": {"asked": 12, "hits": 11, "failures": 0},
        }
    )
    out = pt5.run_pt5_e(script)
    assert out.status == "holds" and script.calls[-1][0] == "legs_pt5.crop_recall"


# ------------------------------------------------------------------ PT-1 (c) on /api/embed


def window(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "path": EMBED_PATH,
        "started_at": format_utc(NOW),
        "ended_at": format_utc(NOW + timedelta(seconds=4)),
        "zone": [{"model_tag": TAG, "count": 6}],
        "ledger": [{"model_tag": TAG, "count": 6}],
        "ledger_rows": 6,
        "ledger_ok": 6,
        "ledger_failed": 0,
        "dod3_rows_checked": 6,
        "dod3_missing": [],
        "role": "embedding",
        "model_tag": TAG,
        "batches": 6,
        "batches_ok": 6,
        "errors": [],
    }
    return {**base, **over}


def test_pt1_c_embedding_holds_on_equal_terms_and_records_the_unobservable_log() -> None:
    script = Script({"legs_pt5.embed_window": window()})
    out = run_pt1_c_embedding(script, None)
    assert out.status == "holds" and out.calls == (f"daemon:{EMBED_PATH}",)
    assert out.measures["weakening"] == ["access_line_term_unobservable"]
    assert script.calls[0][2] == {"batches": "6"}


def test_pt1_c_embedding_falsifiers() -> None:
    mismatch = window(ledger=[{"model_tag": TAG, "count": 5}], ledger_rows=5, dod3_rows_checked=5)
    out = run_pt1_c_embedding(Script({"legs_pt5.embed_window": mismatch}), None)
    assert out.status == "fails" and "count_equality_mismatch" in out.failures
    missing = window(dod3_missing=[{"field": "model_digest", "rows": 6}])
    assert (
        "ledger_row_missing_dod3_field"
        in run_pt1_c_embedding(Script({"legs_pt5.embed_window": missing}), None).failures
    )
    silent = window(zone=[], ledger=[], ledger_rows=0, dod3_rows_checked=0)
    quiet = run_pt1_c_embedding(Script({"legs_pt5.embed_window": silent}), None)
    assert quiet.status == "fails" and "no_real_call_observed" in quiet.failures
    assert run_pt1_c_embedding(Script({"legs_pt5.embed_window": None}), None).status == "fails"
