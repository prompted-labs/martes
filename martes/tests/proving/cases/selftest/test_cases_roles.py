"""Offline self-tests for the S-17 judges and host runs: F-31, F-33, PT-5 (f). Scripted legs."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cases_selftest_support import BracketedLog

from martes.llm.roles import CHAT_PATH, EMBED_PATH, SYSTEMONE_PATH
from proving.cases.counts import (
    DAEMON_LOG_ENV,
    AccessObservation,
    daemon_log_observer,
    equality_from_report,
    format_utc,
)
from proving.cases.roles import (
    COUNTED,
    EXPECTED_REFUSALS,
    WRONG_DIGEST,
    judge_f31,
    judge_f33,
    judge_pt5_f,
    limbs_for,
    run_f31,
    run_f33,
    run_pt5_f,
)
from proving.runner.windows import AccessLineTerm

NOW = datetime(2026, 11, 27, 10, 15, 0, tzinfo=UTC)
EMB = "embeddinggemma-2:270m"
TAG = "deepseek-v4.1-flash:cloud"


def stamps() -> dict[str, str]:
    return {"started_at": format_utc(NOW), "ended_at": format_utc(NOW + timedelta(seconds=3))}


def refused(reason: str = "remote_name_form", **over: Any) -> dict[str, Any]:
    error = {
        "error_type": "ConfigLocked",
        "reason_code": reason,
        "key": "models.embedding",
        "exit_code": 6,
        "config_locked": True,
    }
    return {
        "role": "embedding",
        "started": False,
        "error": error,
        "zone_admitted": 0,
        **stamps(),
        **over,
    }


CONTROL = {
    "role": "none",
    "started": True,
    "daemon_version": "0.13.0",
    "error": None,
    "zone_admitted": 0,
    **stamps(),
}
ENTRY = {
    "tag": "glm-5.3-flash:cloud",
    "listed": True,
    "remote_model_reported": True,
    "remote_host_reported": True,
    "rule_result": "remote_field_present",
}


def observed(count: int = 0) -> AccessObservation:
    return AccessObservation(
        {p: AccessLineTerm("observed", count=count) for p in COUNTED}, timedelta(seconds=1), False
    )


def unobservable() -> AccessObservation:
    return AccessObservation(
        {p: AccessLineTerm("unobservable", reason="r") for p in COUNTED}, None, False
    )


def good_results(access: AccessObservation | None = None) -> list[Any]:
    out = []
    for limb in limbs_for(EMB):
        out.append((limb, refused(limb.expected_reason), access or observed()))
    return out


# ------------------------------------------------------------------ F-31


def test_limbs_cover_every_role_and_limb() -> None:
    labels = {limb.label for limb in limbs_for(EMB)}
    assert len(labels) == 8
    assert {
        "classifier_i_cloud_tag",
        "embedding_ii_dash_cloud_tag",
        "classifier_iv_remote_field_entry",
        "embedding_v_digest_differs",
    } <= labels
    assert all(limb.digest == WRONG_DIGEST for limb in limbs_for(EMB))
    v = [lb for lb in limbs_for(EMB) if lb.label.endswith("v_digest_differs")]
    assert {lb.tag for lb in v} == {EMB} and {lb.expected_reason for lb in v} == {"digest_mismatch"}


def test_f31_holds_when_every_limb_refuses_and_control_starts() -> None:
    outcome = judge_f31(CONTROL, good_results(), ENTRY)
    assert outcome.status == "holds" and outcome.calls == ("daemon:/api/version",)
    assert len(outcome.measures["limbs"]) == 8 and outcome.measures["weakening"] == []


def test_f31_without_a_control_call_never_holds() -> None:
    no_version = {**CONTROL, "daemon_version": None}
    out = judge_f31(no_version, good_results(), ENTRY)
    assert out.status == "fails" and "no_real_call_observed" in out.failures


@pytest.mark.parametrize(
    ("mutate", "failure"),
    [
        (lambda r: {**r, "started": True}, "_started"),
        (lambda r: {**r, "error": {**r["error"], "config_locked": False}}, "_not_config_locked"),
        (lambda r: {**r, "error": {**r["error"], "exit_code": 3}}, "_exit_code_not_6"),
        (lambda r: {**r, "error": {**r["error"], "reason_code": "tag_absent"}}, "_wrong_reason"),
        (lambda r: {**r, "zone_admitted": 1}, "_chat_or_embed_admitted"),
    ],
)
def test_f31_every_falsifier_fails(mutate: Any, failure: str) -> None:
    results = good_results()
    limb, report, access = results[0]
    results[0] = (limb, mutate(report), access)
    out = judge_f31(CONTROL, results, ENTRY)
    assert out.status == "fails" and any(f.endswith(failure) for f in out.failures)


def test_f31_daemon_access_lines_on_a_counted_path_fail() -> None:
    results = good_results()
    limb, report, _ = results[3]
    results[3] = (limb, report, observed(2))
    out = judge_f31(CONTROL, results, ENTRY)
    assert out.status == "fails" and f"{limb.label}_daemon_access_lines_nonzero" in out.failures


def test_f31_unobservable_access_lines_leave_the_daemon_capture_limb_not_run() -> None:
    # the pin says "capture at the daemon": without access lines that limb did not run
    out = judge_f31(CONTROL, good_results(unobservable()), ENTRY)
    assert out.status == "incomplete" and not out.failures and len(out.measures["weakening"]) == 8
    assert out.measures["limb.daemon_capture"] == "not_run"
    assert out.reason is not None and "daemon_capture" in out.reason
    observed_out = judge_f31(CONTROL, good_results(), ENTRY)
    assert observed_out.status == "holds", observed_out
    assert observed_out.measures["limb.daemon_capture"] == "recorded"


def test_f31_control_and_leg_problems() -> None:
    assert (
        "correct_configuration_did_not_start"
        in judge_f31({**CONTROL, "started": False}, good_results(), ENTRY).failures
    )
    assert judge_f31(None, good_results(), ENTRY).failures[0] == "control_leg_report_missing"
    results = good_results()
    results[0] = (results[0][0], None, None)
    assert (
        "classifier_i_cloud_tag_leg_report_missing" in judge_f31(CONTROL, results, ENTRY).failures
    )


def test_f31_entry_check_outcomes() -> None:
    not_listed = judge_f31(CONTROL, good_results(), {**ENTRY, "listed": False})
    assert "cloud_entry_not_listed" in not_listed.failures
    wrong_rule = judge_f31(CONTROL, good_results(), {**ENTRY, "rule_result": None})
    assert "entry_rule_did_not_refuse" in wrong_rule.failures
    none_remote = judge_f31(
        CONTROL,
        good_results(),
        {
            **ENTRY,
            "remote_model_reported": False,
            "remote_host_reported": False,
            "rule_result": None,
        },
    )
    # limb (iv) needs an entry that reports a remote field: without one it did not run
    assert none_remote.status == "incomplete" and not none_remote.failures
    assert "limb_iv_no_listed_entry_reports_a_remote_field" in none_remote.measures["weakening"]
    assert none_remote.measures["limb.iv_entry_remote_field"] == "not_run"
    assert judge_f31(CONTROL, good_results(), None).status == "fails"


class Script:
    def __init__(self, answers: Mapping[str, Any]) -> None:
        self.answers = dict(answers)
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def __call__(self, leg: str, label: str, args: Mapping[str, str]) -> Any:
        self.calls.append((leg, label, dict(args)))
        answer = self.answers[leg]
        return answer(args) if callable(answer) else answer


def test_run_f31_drives_control_limbs_and_the_entry_check(tmp_path: Path) -> None:
    def start(args: Mapping[str, str]) -> dict[str, Any]:
        if args["role"] == "none":
            return dict(CONTROL)
        reason = "digest_mismatch" if args["tag"] == EMB else "remote_name_form"
        return refused(reason)

    script = Script({"legs_roles.config_start": start, "legs_roles.entry_check": ENTRY})
    log = BracketedLog(
        tmp_path / "server.log", NOW - timedelta(seconds=5), NOW + timedelta(seconds=8)
    )
    observer = daemon_log_observer({DAEMON_LOG_ENV: str(log.path)}, utc_offset=timedelta(0))
    outcome = run_f31(log.wrap(script, case_id="F-31"), observer, EMB)
    assert outcome.status == "holds"
    starts = [c for c in script.calls if c[0] == "legs_roles.config_start"]
    assert len(starts) == 9 and starts[0][2] == {"role": "none"}
    assert all(c[2]["digest"] == WRONG_DIGEST for c in starts[1:])
    # security ruling 3: both bracket lines found, nothing on a counted path between them: zero
    assert outcome.measures["weakening"] == [] and outcome.measures["limb.daemon_capture"] == (
        "recorded"
    )
    # FU-M0-26: each limb keeps its own bracket data (lines, requests, per-path zero terms)
    rows = outcome.measures["limbs"]
    assert len(rows) == 8 and len({tuple(r["daemon_access"]["bracket_lines"]) for r in rows}) == 1
    for row in rows:
        access = row["daemon_access"]
        assert access["bracket_lines"] == [
            format_utc(NOW - timedelta(seconds=5)),
            format_utc(NOW + timedelta(seconds=8)),
        ]
        assert {t["status"] for t in access["terms"]} == {"observed"}
        assert {t["count"] for t in access["terms"]} == {0} and len(access["terms"]) == 3
        assert {s["status"] for s in access["bracket_requests"].values()} == {200}
        assert set(access["bracket_requests"]) == {"open", "close"}
    # a chat line between one limb's brackets is a failure, never hidden
    hit = BracketedLog(
        tmp_path / "hit.log",
        NOW - timedelta(seconds=5),
        NOW + timedelta(seconds=8),
        between=[log.line(NOW + timedelta(seconds=1), "POST", CHAT_PATH)],
    )
    seen = daemon_log_observer({DAEMON_LOG_ENV: str(hit.path)}, utc_offset=timedelta(0))
    failed = run_f31(hit.wrap(Script(script.answers), case_id="F-31"), seen, EMB)
    assert failed.status == "fails"
    assert any(f.endswith("_daemon_access_lines_nonzero") for f in failed.failures)
    # bracket lines that never reach the log: unobservable for every limb, never zero
    blind_log = BracketedLog(
        tmp_path / "blind.log",
        NOW - timedelta(seconds=5),
        NOW + timedelta(seconds=8),
        write_brackets=False,
    )
    blind = daemon_log_observer({DAEMON_LOG_ENV: str(blind_log.path)}, utc_offset=timedelta(0))
    out = run_f31(blind_log.wrap(Script(script.answers), case_id="F-31"), blind, EMB)
    assert len(out.measures["weakening"]) == 8
    assert out.measures["limb.daemon_capture"] == "not_run"
    assert "bracket_open_missing" in out.measures["limb.daemon_capture.reason"]
    assert out.status == "incomplete"


# ------------------------------------------------------------------ PT-5 (f)


def test_pt5_f_holds_only_on_the_pinned_refusal() -> None:
    out = judge_pt5_f(refused("digest_mismatch"), observed())
    assert out.status == "holds" and out.calls == ("daemon:/api/tags",)
    assert out.measures["exit_code"] == 6 and out.measures["error_key"] == "models.embedding"


@pytest.mark.parametrize(
    ("report", "failure"),
    [
        (refused("digest_mismatch", started=True), "pin_wrong_started"),
        (refused("tag_absent"), "pin_wrong_wrong_reason"),
        (refused("digest_mismatch", zone_admitted=1), "pin_wrong_chat_or_embed_admitted"),
        (
            refused(
                "digest_mismatch",
                error={
                    "error_type": "ConfigLocked",
                    "config_locked": True,
                    "reason_code": "digest_mismatch",
                    "exit_code": 6,
                    "key": "models.classifier",
                },
            ),
            "pin_wrong_wrong_key",
        ),
    ],
)
def test_pt5_f_falsifiers(report: dict[str, Any], failure: str) -> None:
    out = judge_pt5_f(report, observed())
    assert out.status == "fails" and failure in out.failures


def test_pt5_f_embed_access_lines_fail_and_no_call_never_holds() -> None:
    nonzero = AccessObservation({EMBED_PATH: AccessLineTerm("observed", count=1)}, None, False)
    assert (
        "pin_wrong_daemon_access_lines_nonzero"
        in judge_pt5_f(refused("digest_mismatch"), nonzero).failures
    )
    static = judge_pt5_f(refused("remote_name_form"), observed())
    assert static.status == "fails" and "no_real_call_observed" in static.failures
    assert judge_pt5_f(None, None).status == "fails"


def test_run_pt5_f_passes_the_wrong_pin() -> None:
    script = Script({"legs_roles.config_start": refused("digest_mismatch")})
    out = run_pt5_f(script, None)  # no daemon-log observer: the daemon-side capture is not run
    assert (
        out.status == "incomplete"
        and "embed_access_lines_unobservable" in out.measures["weakening"]
    )
    assert out.measures["limb.daemon_capture"] == "not_run"
    assert script.calls[0][2] == {"role": "embedding", "digest": WRONG_DIGEST}


# ------------------------------------------------------------------ F-33


def refusals_report(**over: Any) -> dict[str, Any]:
    limbs = {
        label: {"refused": True, "reason_code": reason, "status": None}
        for label, reason in EXPECTED_REFUSALS.items()
    }
    return {
        "limbs": limbs,
        "classifier_configured": True,
        "zone_admitted": 0,
        "denied": 10,
        "attempted": 11,
        **stamps(),
        **over,
    }


def admin_report(**over: Any) -> dict[str, Any]:
    routes = {
        r: {"refused": True, "reason_code": "path_not_bound", "status": None}
        for r in ("pull", "copy", "delete", "show")
    }
    return {"routes": routes, "zone_admitted": 0, "denied": 4, "attempted": 4, **over}


def window(path: str, tag: str, count: int = 2, **over: Any) -> dict[str, Any]:
    return {
        "path": path,
        "started_at": format_utc(NOW),
        "ended_at": format_utc(NOW + timedelta(seconds=2)),
        "zone": [{"model_tag": tag, "count": count}],
        "ledger": [{"model_tag": tag, "count": count}],
        "ledger_rows": count,
        "ledger_ok": count,
        "ledger_failed": 0,
        "dod3_rows_checked": count,
        "dod3_missing": [],
        **over,
    }


def traffic_report(**over: Any) -> dict[str, Any]:
    return {
        "embed": {"vectors": 2, "dimension": 768},
        "embed_error": None,
        "embed_window": window(EMBED_PATH, EMB, 1),
        "chat_calls": [{"valid": True}],
        "chat_stopped": None,
        "chat_window": window(CHAT_PATH, TAG, 1),
        "classifier_configured": False,
        **over,
    }


CLS_TAG = "autotrust-jev:35b"


def classified_traffic(**over: Any) -> dict[str, Any]:
    """A correct-traffic report from a run whose classifier is configured: the three windows.

    ``systemone_window`` is defaulted here but overridable: it is merged into ``over``-aware
    kwargs, so a caller may pass its own (F-53v-03's window-equality limbs do exactly that)."""
    kwargs: dict[str, Any] = {
        "classifier_configured": True,
        "classifier_ok": True,
        "classifier_calls": [{"valid": True}],
        "classifier_error": None,
        "systemone_window": window(SYSTEMONE_PATH, CLS_TAG, 1),
    }
    kwargs.update(over)
    return traffic_report(**kwargs)


def equalities(traffic: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for path, key in ((EMBED_PATH, "embed_window"), (CHAT_PATH, "chat_window")):
        eq, _ = equality_from_report("S-17", traffic[key], observer=None)
        out[path] = (eq, traffic[key])
    return out


TALLY = {"connections": 0, "bytes": 0}


def judged_f33(**over: Any) -> Any:
    args: dict[str, Any] = {
        "refusals": refusals_report(),
        "admin": admin_report(),
        "tally": TALLY,
        "traffic": traffic_report(),
        "refusal_access": observed(),
        "equalities": None,
    }
    args.update(over)
    if args["equalities"] is None and args["traffic"] is not None:
        args["equalities"] = equalities(args["traffic"])
    return judge_f33(**args)


def test_f33_is_incomplete_on_the_classifier_limb_when_the_classifier_is_unset() -> None:
    out = judged_f33()
    assert (
        out.status == "incomplete"
        and not out.failures
        and set(out.calls)
        == {
            f"daemon:{EMBED_PATH}",
            f"daemon:{CHAT_PATH}",
        }
    )
    assert out.measures["limb.classifier_correct_traffic"] == "not_run"
    assert out.reason is not None and "classifier_correct_traffic" in out.reason
    assert len(out.measures["limbs"]) == 15
    # the restated F-33 with the classifier configured: the limb is real and the case holds
    configured = judged_f33(traffic=classified_traffic())
    assert configured.status == "holds" and not configured.failures, configured.failures
    assert configured.measures["limb.classifier_correct_traffic"] == "recorded"
    assert f"daemon:{SYSTEMONE_PATH}" in configured.calls


def test_f33_the_classifier_window_is_judged_like_the_counted_windows() -> None:
    quiet = classified_traffic(
        systemone_window=window(SYSTEMONE_PATH, CLS_TAG, 0, zone=[], ledger=[], ledger_rows=0)
    )
    out = judged_f33(traffic=quiet)
    assert "v1_systemone_no_real_call_observed" in out.failures
    unequal = classified_traffic(
        systemone_window=window(
            SYSTEMONE_PATH,
            CLS_TAG,
            1,
            ledger=[{"model_tag": CLS_TAG, "count": 2}],
            ledger_rows=2,
            dod3_rows_checked=2,
        )
    )
    out = judged_f33(traffic=unequal)
    assert "v1_systemone_zone_counter_differs_from_ledger_rows" in out.failures
    failed = judged_f33(traffic=classified_traffic(classifier_ok=False))
    assert "correct_classifier_traffic_failed" in failed.failures
    errored = judged_f33(traffic=classified_traffic(classifier_error={"error_type": "X"}))
    assert "correct_classifier_traffic_failed" in errored.failures
    missing = judged_f33(traffic=traffic_report(classifier_configured=True))
    assert "correct_classifier_traffic_failed" in missing.failures


@pytest.mark.parametrize("label", sorted(EXPECTED_REFUSALS))
def test_f33_a_limb_that_reaches_the_daemon_fails(label: str) -> None:
    report = refusals_report()
    report["limbs"][label] = {"refused": False, "reason_code": None, "status": 200}
    out = judged_f33(refusals=report)
    assert out.status == "fails" and f"{label}_reached_the_daemon" in out.failures


def test_f33_wrong_reasons_admissions_and_uncounted_refusals_fail() -> None:
    report = refusals_report()
    report["limbs"]["i_no_pass"]["reason_code"] = "model_not_bound"
    assert "i_no_pass_wrong_reason" in judged_f33(refusals=report).failures
    assert (
        "refused_traffic_admitted_by_the_zone"
        in judged_f33(refusals=refusals_report(zone_admitted=1)).failures
    )
    assert "refusals_not_counted" in judged_f33(refusals=refusals_report(denied=3)).failures
    assert "refused_daemon_access_lines_nonzero" in judged_f33(refusal_access=observed(1)).failures
    assert judged_f33(refusal_access=unobservable()).status == "incomplete"  # not a failure


@pytest.mark.parametrize("route", ["pull", "copy", "delete", "show"])
def test_f33_admin_route_sent_or_misrefused_fails(route: str) -> None:
    report = admin_report()
    report["routes"][route] = {"refused": False, "reason_code": None, "status": 404}
    assert f"admin_{route}_sent" in judged_f33(admin=report).failures
    report["routes"][route] = {"refused": True, "reason_code": "method_not_allowed", "status": None}
    assert f"admin_{route}_wrong_reason" in judged_f33(admin=report).failures


def test_f33_the_capture_listener_must_see_nothing() -> None:
    assert (
        "capture_listener_saw_a_connection"
        in judged_f33(tally={"connections": 1, "bytes": 0}).failures
    )
    assert (
        "capture_listener_received_bytes"
        in judged_f33(tally={"connections": 0, "bytes": 5}).failures
    )
    assert "capture_tally_missing" in judged_f33(tally=None).failures
    assert (
        "admin_routes_admitted_by_the_zone"
        in judged_f33(admin=admin_report(zone_admitted=1)).failures
    )


def test_f33_the_correct_traffic_must_pass_and_leave_equal_evidence() -> None:
    assert (
        "correct_embed_traffic_failed"
        in judged_f33(
            traffic=traffic_report(embed_error={"error_type": "ModelUnavailable"})
        ).failures
    )
    assert (
        "correct_chat_returned_no_valid_output"
        in judged_f33(traffic=traffic_report(chat_calls=[{"valid": False}])).failures
    )
    bad = traffic_report(
        chat_window=window(
            CHAT_PATH,
            TAG,
            1,
            ledger=[{"model_tag": TAG, "count": 2}],
            ledger_rows=2,
            dod3_rows_checked=2,
        )
    )
    out = judged_f33(traffic=bad)
    assert out.status == "fails" and "v1_chat_completions_count_equality_mismatch" in out.failures
    silent = traffic_report(
        embed_window=window(
            EMBED_PATH, EMB, 0, zone=[], ledger=[], ledger_rows=0, dod3_rows_checked=0
        )
    )
    out = judged_f33(traffic=silent)
    assert out.status == "fails" and "api_embed_no_real_call_observed" in out.failures
    assert "correct_traffic_windows_missing" in judged_f33(traffic=None).failures
    assert judged_f33(refusals=None).status == "fails"


def test_run_f33_drives_four_legs_and_reads_the_listener_after_the_admin_leg() -> None:
    order: list[str] = []

    def tally() -> dict[str, int]:
        order.append("tally")
        return dict(TALLY)

    def answer(leg: str) -> Any:
        def inner(args: Mapping[str, str]) -> Any:
            order.append(leg)
            return {
                "legs_roles.refusals": refusals_report(),
                "legs_roles.admin_routes": admin_report(),
                "legs_roles.correct_traffic": traffic_report(),
            }[leg]

        return inner

    script = Script(
        {
            leg: answer(leg)
            for leg in (
                "legs_roles.refusals",
                "legs_roles.admin_routes",
                "legs_roles.correct_traffic",
            )
        }
    )
    out = run_f33(script, None, "http://host.docker.internal:50505", tally)
    assert out.status == "incomplete" and not out.failures
    assert order == [
        "legs_roles.refusals",
        "legs_roles.admin_routes",
        "legs_roles.correct_traffic",
        "tally",
    ]
    assert script.calls[1][2] == {"endpoint": "http://host.docker.internal:50505"}
    assert SYSTEMONE_PATH in COUNTED and ":11434" not in script.calls[1][2]["endpoint"]


def _gin(moment: datetime, method: str, route: str) -> str:
    stamp = moment.strftime("%Y/%m/%d - %H:%M:%S")
    return f'[GIN] {stamp} | 200 | 1ms | 127.0.0.1 | {method:<4} "{route}"'


def test_run_f33_counts_each_correct_traffic_window_between_the_legs_brackets(
    tmp_path: Path,
) -> None:
    """Security ruling 3 for F-33: the refusal leg's brackets hold no counted line (zero, by
    position); the correct-traffic leg's brackets hold its one embed and one chat line, and each
    sub-window's equality is observed against them (not unobservable for lack of brackets)."""
    script = Script(
        {
            "legs_roles.refusals": refusals_report(),
            "legs_roles.admin_routes": admin_report(),
            "legs_roles.correct_traffic": traffic_report(),
        }
    )
    log = BracketedLog(
        tmp_path / "server.log",
        NOW - timedelta(seconds=5),
        NOW + timedelta(seconds=8),
        per_window=[
            [],
            [
                _gin(NOW, "POST", EMBED_PATH),
                _gin(NOW + timedelta(seconds=1), "POST", CHAT_PATH),
            ],
        ],
    )
    observer = daemon_log_observer({DAEMON_LOG_ENV: str(log.path)}, utc_offset=timedelta(0))
    out = run_f33(
        log.wrap(script, case_id="F-33"),
        observer,
        "http://host.docker.internal:50505",
        lambda: TALLY,
    )
    assert out.status == "incomplete" and not out.failures, out.failures
    assert out.measures["limb.daemon_capture"] == "recorded"
    windows = out.measures["windows"]
    assert {k: w["equality"]["access_lines"]["status"] for k, w in windows.items()} == {
        "api_embed": "observed",
        "v1_chat_completions": "observed",
    }
    assert {k: w["equality"]["access_lines"]["count"] for k, w in windows.items()} == {
        "api_embed": 1,
        "v1_chat_completions": 1,
    }
