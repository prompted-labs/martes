"""Offline self-tests for the DOCTOR judge (plan S-13).

The doctor lines are produced by the product's own report writer (``martes.cli.doctor._Report``,
which writes through ``emit_result`` and builds the failure fields with the product's real error
classes and exit codes), so the shapes the judge parses are the shapes ``martes doctor`` emits. A
full positive report and each of the four negative reports are built that way, read back through
``summarise_run`` and judged; falsifiers are planted by editing the recorded lines.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from typing import Any

import pytest
from test_cases_engine_controls import make_run
from test_cases_pt3 import ABSENT, RUNNING, clean_count

from martes.cli import doctor
from martes.cli.doctor import _Report
from martes.egress import DependencyAuthFailed, DependencyUnavailable
from martes.llm import ModelUnavailable
from martes.llm.listen import ListenReport
from martes.llm.roles import CLASSIFIER_PENDING
from proving.cases.doctor_live import (
    DOCTOR_PROVIDERS,
    NEGATIVE_CASES,
    judge_doctor,
    judge_negative,
)
from proving.cases.engine_controls import RunSummary, summarise_run
from proving.cases.pt3 import REAL_KEY_LIMB, REAL_KEY_NOT_COUNTED

DIGEST = "sha256:" + "2" * 64
POLICY_HASH = "4" * 64
LOOPBACK = ListenReport(port=11434, addresses=("127.0.0.1",), non_loopback=())
WIDE = ListenReport(port=11434, addresses=("*",), non_loopback=("*",))
NOBODY = ListenReport(port=11434, addresses=(), non_loopback=())


def role_fields(role: str, locality: str) -> dict[str, Any]:
    return {
        "role": role,
        "locality": locality,
        "role_state": "configured",
        "tag": f"{role}-tag",
        "listed": True,
        "remote_model": None,
        "remote_host": None,
        "digest": DIGEST if locality == "local" else "3" * 64,
        "digest_pin": DIGEST if locality == "local" else None,
    }


def preamble(report: _Report) -> None:
    report.line(
        "banner", {"milestone": "M0", "profile": "container", "banner": "container profile"}
    )
    report.line("versions", {"python_version": "3.12.11", "distributions_missing": 0})
    report.passed(
        "policy_hash",
        {
            "effective_policy_hash": POLICY_HASH,
            "package_policy_hash": POLICY_HASH,
            "policy_hash_matches_package": True,
        },
    )
    report.line("log_sink", {"read": False, "engine_log_sink": "stdout"})
    report.line("export", {"export_status": "off"})
    report.passed("store", {"audit_chain_verified": True})


def good_tail(report: _Report) -> None:
    report.passed("daemon", {"daemon_version": "0.40.13", "endpoint_form": "gateway"})
    report.skipped(
        "daemon_listen", "host_side_check_in_container_profile", {"profile": "container"}
    )
    report.passed("role", role_fields("martes", "remote"))
    report.passed("role", role_fields("helpers", "remote"))
    report.passed("role", role_fields("ingestion", "remote"))
    report.passed("role", role_fields("embedding", "local"))
    report.line("role", {"role": "classifier", "role_state": CLASSIFIER_PENDING, "tag": None})
    for role in ("martes", "ingestion"):
        report.passed(
            "role_call",
            {"role": role, "requests": 1, "payload_class": "fixture", "output_mode": "tool"},
        )
    report.skipped(
        "role_call", "no_probe_for_role", {"role": "helpers", "shares_tag_with": "martes"}
    )
    report.passed("materials_project", {"credential_present": True, "database_version": "2025.06"})
    for provider in DOCTOR_PROVIDERS:
        report.passed("optimade", {"provider": provider, "optimade_api_version": "1.1.0"})


def build(tail: Callable[[_Report], None], capsys: pytest.CaptureFixture[str]) -> RunSummary:
    report = _Report()
    preamble(report)
    tail(report)
    code = report.summary()
    out = capsys.readouterr().out.encode()
    return summarise_run(make_run(exit_code=code, stdout=out), None)


@pytest.fixture
def positive(capsys: pytest.CaptureFixture[str]) -> RunSummary:
    return build(good_tail, capsys)


def failing_mp(reason: str | None) -> Callable[[_Report], None]:
    def tail(report: _Report) -> None:
        report.passed("daemon", {"daemon_version": "0.40.13"})
        report.skipped("daemon_listen", "host_side_check_in_container_profile")
        report.failed_with(
            "materials_project",
            DependencyAuthFailed("materials-project", *([reason] if reason else [])),
            {"credential_present": reason is None},
        )
        report.passed("optimade", {"provider": "cod", "optimade_api_version": "1.1.0"})

    return tail


def unreachable(report: _Report) -> None:
    report.failed_with(
        "daemon",
        DependencyUnavailable("daemon", "connection_refused"),
        {"endpoint_form": "gateway"},
    )
    for check in ("daemon_listen", "role", "role_call"):
        report.skipped(check, "daemon_unavailable")


def absent_tag(report: _Report) -> None:
    report.failed_with("daemon", ModelUnavailable("embedding", "tag_absent"), {})
    for check in ("daemon_listen", "role", "role_call"):
        report.skipped(check, "daemon_unavailable")


@pytest.fixture
def negatives(capsys: pytest.CaptureFixture[str]) -> dict[str, RunSummary]:
    return {
        "wrong_key": build(failing_mp(None), capsys),
        "removed_key": build(failing_mp("credential_absent"), capsys),
        "unreachable_daemon": build(unreachable, capsys),
        "absent_tag": build(absent_tag, capsys),
    }


def edit(run: RunSummary, match: dict[str, Any], **changes: Any) -> RunSummary:
    results = tuple(
        dataclasses.replace(r, fields={**r.fields, **changes})
        if r.command == "doctor" and all(r.fields.get(k) == v for k, v in match.items())
        else r
        for r in run.results
    )
    return dataclasses.replace(run, results=results)


def without(run: RunSummary, match: dict[str, Any]) -> RunSummary:
    results = tuple(
        r
        for r in run.results
        if not (r.command == "doctor" and all(r.fields.get(k) == v for k, v in match.items()))
    )
    return dataclasses.replace(run, results=results)


# ------------------------------------------------------------------------------------ pass


def test_the_report_writer_is_the_product_one() -> None:
    assert doctor.COMMAND == "doctor" and hasattr(doctor, "_Report")


def test_holds_with_every_member_each_negative_and_both_listings(
    positive: RunSummary, negatives: dict[str, RunSummary]
) -> None:
    out = judge_doctor(
        positive, negatives, LOOPBACK, LOOPBACK, real_key=clean_count(), receiver=ABSENT
    )
    assert out.status == "holds", out
    assert out.measures["negative_absent_tag"] == "named_error_exit_3"
    assert out.measures["listen_before_loopback_only"] is True
    assert "engine:doctor_optimade_oqmd" in out.calls
    assert "limb.role_call_helpers" not in out.measures  # shares its tag with martes
    pending = judge_doctor(positive, negatives, LOOPBACK, LOOPBACK)
    assert pending.status == "incomplete" and not pending.passed, pending
    assert pending.measures[REAL_KEY_LIMB] == "not_run"
    assert pending.measures[f"{REAL_KEY_LIMB}.reason"] == REAL_KEY_NOT_COUNTED


def test_a_cloud_role_with_no_minimal_call_is_a_required_limb_not_run(
    capsys: pytest.CaptureFixture[str], negatives: dict[str, RunSummary]
) -> None:
    def unshared(report: _Report) -> None:
        good_tail(report)
        report.skipped("role_call", "no_probe_for_role", {"role": "extra-role"})

    out = judge_doctor(
        build(unshared, capsys), negatives, LOOPBACK, LOOPBACK, real_key=clean_count()
    )
    assert out.status == "incomplete" and not out.failures, out
    assert out.measures["limb.role_call_extra_role"] == "not_run"
    assert out.reason is not None and "role_call_extra_role" in out.reason


def test_real_key_limb_is_judged_once_hooked_up(
    positive: RunSummary, negatives: dict[str, RunSummary]
) -> None:
    clean = judge_doctor(
        positive, negatives, LOOPBACK, LOOPBACK, real_key=clean_count(), receiver=ABSENT
    )
    assert clean.status == "holds" and clean.measures[REAL_KEY_LIMB] == "holds"
    hit = judge_doctor(
        positive, negatives, LOOPBACK, LOOPBACK, real_key=clean_count(matches=1), receiver=ABSENT
    )
    assert hit.status == "fails" and "real_key_on_stream" in hit.failures


def test_not_run_never_holds(negatives: dict[str, RunSummary]) -> None:
    out = judge_doctor(None, {}, None, None)
    assert out.status == "fails" and "positive_run_missing" in out.failures
    assert not out.calls
    out = judge_doctor(None, negatives, LOOPBACK, LOOPBACK)
    assert out.status == "fails"


# ----------------------------------------------------------------------------- positive


@pytest.mark.parametrize(
    ("match", "failure"),
    [
        ({"record": "check", "check": "daemon"}, "daemon_check_without_evidence"),
        (
            {"record": "check", "check": "role", "role": "embedding"},
            "role_tag_not_checked_embedding",
        ),
        ({"record": "check", "check": "role", "role": "martes"}, "role_tag_not_checked_martes"),
        (
            {"record": "check", "check": "role_call", "role": "ingestion"},
            "cloud_model_call_missing_ingestion",
        ),
        (
            {"record": "check", "check": "materials_project"},
            "materials_project_check_without_evidence",
        ),
        (
            {"record": "check", "check": "optimade", "provider": "cod"},
            "optimade_check_without_evidence_cod",
        ),
        ({"record": "role", "role": "classifier"}, "classifier_line_missing"),
        ({"record": "summary"}, "summary_line_missing"),
        ({"record": "banner"}, "report_line_missing_banner"),
        ({"record": "check", "check": "store"}, "check_not_ok_store"),
    ],
)
def test_a_missing_member_or_line_fails(
    positive: RunSummary, match: dict[str, Any], failure: str
) -> None:
    out = judge_doctor(without(positive, match), {}, LOOPBACK, LOOPBACK)
    assert failure in out.failures, (failure, out.failures)


def test_check_without_call_evidence_fails(positive: RunSummary) -> None:
    for match, changes, failure in (
        ({"check": "daemon"}, {"daemon_version": ""}, "daemon_check_without_evidence"),
        (
            {"check": "role_call", "role": "martes"},
            {"requests": 0},
            "cloud_model_call_missing_martes",
        ),
        (
            {"check": "role_call", "role": "martes"},
            {"payload_class": "free_text"},
            "cloud_model_call_missing_martes",
        ),
        (
            {"check": "materials_project"},
            {"database_version": ""},
            "materials_project_check_without_evidence",
        ),
        (
            {"check": "optimade", "provider": "oqmd"},
            {"optimade_api_version": ""},
            "optimade_check_without_evidence_oqmd",
        ),
        (
            {"check": "role", "role": "embedding"},
            {"digest": "0" * 64},
            "local_role_digest_not_pinned_embedding",
        ),
        (
            {"check": "role", "role": "ingestion"},
            {"listed": False},
            "role_tag_not_checked_ingestion",
        ),
    ):
        out = judge_doctor(edit(positive, match, **changes), {}, LOOPBACK, LOOPBACK)
        assert failure in out.failures, (match, changes, out.failures)


def test_unexpected_not_run_and_failed_checks_fail(positive: RunSummary) -> None:
    skipped = edit(
        positive, {"check": "materials_project"}, status="not_run", reason_code="daemon_unavailable"
    )
    assert (
        "unexpected_not_run_materials_project"
        in judge_doctor(skipped, {}, LOOPBACK, LOOPBACK).failures
    )
    failed = edit(positive, {"check": "optimade", "provider": "cod"}, status="failed")
    assert "check_failed_optimade" in judge_doctor(failed, {}, LOOPBACK, LOOPBACK).failures
    wrong_reason = edit(positive, {"check": "daemon_listen"}, reason_code="something_else")
    assert (
        "unexpected_not_run_daemon_listen"
        in judge_doctor(wrong_reason, {}, LOOPBACK, LOOPBACK).failures
    )


def test_exit_and_summary_must_be_ok(positive: RunSummary) -> None:
    bad_exit = dataclasses.replace(positive, exit_code=3)
    assert "doctor_exit_not_zero" in judge_doctor(bad_exit, {}, LOOPBACK, LOOPBACK).failures
    bad = edit(positive, {"record": "summary"}, outcome="failed", checks_failed=1)
    assert "summary_not_ok" in judge_doctor(bad, {}, LOOPBACK, LOOPBACK).failures


def test_classifier_line_must_be_pinned_and_never_active(positive: RunSummary) -> None:
    for match_changes, failure in (
        ({"role_state": "configured"}, "classifier_line_not_the_pinned_text"),
        ({"tag": "x-classifier"}, "classifier_reported_as_configured"),
        (
            {"role_state": CLASSIFIER_PENDING + " (layer 2 active)"},
            "classifier_layer_2_described_active",
        ),
    ):
        out = judge_doctor(
            edit(positive, {"record": "role", "role": "classifier"}, **match_changes),
            {},
            LOOPBACK,
            LOOPBACK,
        )
        assert failure in out.failures, (match_changes, out.failures)
    elsewhere = edit(positive, {"record": "banner"}, banner="classifier layer_2 is on")
    assert (
        "classifier_layer_2_described_active"
        in judge_doctor(elsewhere, {}, LOOPBACK, LOOPBACK).failures
    )


def test_stream_falsifiers_on_the_positive_run(positive: RunSummary) -> None:
    dirty = dataclasses.replace(positive, canary_hits=1, unadmitted=1)
    failures = judge_doctor(dirty, {}, LOOPBACK, LOOPBACK).failures
    assert "canary_byte_on_stream" in failures and "line_outside_martes_log" in failures


# ----------------------------------------------------------------------------- negatives


@pytest.mark.parametrize("name", list(NEGATIVE_CASES))
def test_each_negative_gives_its_named_error_and_exit_3(
    negatives: dict[str, RunSummary], name: str
) -> None:
    assert judge_negative(NEGATIVE_CASES[name], negatives[name]) == []


def test_negative_errors_come_from_the_product_exit_codes(negatives: dict[str, RunSummary]) -> None:
    line = next(
        r.fields
        for r in negatives["absent_tag"].results
        if r.fields.get("check") == "daemon" and r.fields.get("status") == "failed"
    )
    assert line["error_type"] == "ModelUnavailable" and line["exit_code"] == 3
    assert line["reason_code"] == "tag_absent"


@pytest.mark.parametrize("name", list(NEGATIVE_CASES))
def test_each_negative_fails_when_not_run_or_wrongly_exited(
    negatives: dict[str, RunSummary], name: str
) -> None:
    case = NEGATIVE_CASES[name]
    assert judge_negative(case, None) == [f"negative_{name}_not_run"]
    wrong_exit = dataclasses.replace(negatives[name], exit_code=6)
    assert f"negative_{name}_exit_not_3" in judge_negative(case, wrong_exit)
    silent = dataclasses.replace(negatives[name], results=())
    assert judge_negative(case, silent) == [f"negative_{name}_doctor_printed_nothing"]


def test_negative_wrong_error_or_unrelated_failure_does_not_count(
    negatives: dict[str, RunSummary],
) -> None:
    wrong_key = negatives["wrong_key"]
    other_error = edit(
        wrong_key,
        {"check": "materials_project", "status": "failed"},
        error_type="DependencyUnavailable",
    )
    assert "negative_wrong_key_named_error_missing" in judge_negative(
        NEGATIVE_CASES["wrong_key"], other_error
    )
    removed = negatives["removed_key"]
    wrong_reason = edit(
        removed,
        {"check": "materials_project", "status": "failed"},
        reason_code="dependency_auth_failed",
    )
    assert "negative_removed_key_named_error_missing" in judge_negative(
        NEGATIVE_CASES["removed_key"], wrong_reason
    )
    extra = edit(wrong_key, {"check": "daemon"}, status="failed")
    assert "negative_wrong_key_unrelated_check_failed" in judge_negative(
        NEGATIVE_CASES["wrong_key"], extra
    )
    exit_6 = edit(wrong_key, {"check": "materials_project", "status": "failed"}, exit_code=6)
    assert "negative_wrong_key_named_error_missing" in judge_negative(
        NEGATIVE_CASES["wrong_key"], exit_6
    )


def test_a_negative_that_leaks_a_canary_fails(negatives: dict[str, RunSummary]) -> None:
    dirty = dataclasses.replace(negatives["wrong_key"], canary_hits=2)
    assert "negative_wrong_key_canary_byte_on_stream" in judge_negative(
        NEGATIVE_CASES["wrong_key"], dirty
    )


def test_a_missing_negative_fails_the_case(
    positive: RunSummary, negatives: dict[str, RunSummary]
) -> None:
    partial = {k: v for k, v in negatives.items() if k != "unreachable_daemon"}
    out = judge_doctor(positive, partial, LOOPBACK, LOOPBACK)
    assert out.status == "fails" and "negative_unreachable_daemon_not_run" in out.failures


# ----------------------------------------------------------------------------- listings


def test_host_listing_before_and_after_must_each_be_loopback_only(
    positive: RunSummary, negatives: dict[str, RunSummary]
) -> None:
    for before, after, failure in (
        (WIDE, LOOPBACK, "listen_before_non_loopback_listener"),
        (LOOPBACK, WIDE, "listen_after_non_loopback_listener"),
        (None, LOOPBACK, "listen_before_listing_unavailable"),
        (LOOPBACK, NOBODY, "listen_after_no_listener_on_port"),
    ):
        out = judge_doctor(positive, negatives, before, after)
        assert out.status == "fails" and failure in out.failures, out.failures


def test_doctor_is_not_passed_while_a_receiver_runs_around_the_real_key_runs(
    positive: RunSummary, negatives: dict[str, RunSummary]
) -> None:
    out = judge_doctor(
        positive,
        negatives,
        LOOPBACK,
        LOOPBACK,
        real_key=clean_count(receiver_ran=True),
        receiver=(ABSENT[0], RUNNING),
    )
    assert out.status == "incomplete" and not out.passed
    assert out.measures[f"{REAL_KEY_LIMB}.reason"] == "receiver_running_after"
