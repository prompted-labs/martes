"""The offline tests of the S-53b leak, hazard and alert case bodies (plan S-53b).

Judges over synthetic reports (ids, counts and codes only, never member text, never canary
values); the S-31 forced-crossing math over the shipped rules; the MF-3 token scan's counting
over a synthetic tree. No network, no daemon, no engine: the directory's offline guard applies.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from martes.obs.alerts import AlertThresholds, alert_rules
from martes.state.ledger import LlmCallRecord
from martes.state.runs import RunStart
from proving.cases.m1.hazards_m1 import (
    FORCED_KEYS,
    IDENTITY_KEY,
    judge_s75_alerts,
    judge_s75_hazards,
)
from proving.cases.m1.leaks import (
    judge_f06_canary_refused_run,
    judge_f41_canary_passed_run,
    new_run_token,
    scan_run_home,
)
from proving.cases.m1.pt9logs import judge_s66_pt9_logs
from proving.cases.outcome import CaseOutcome
from proving.runner.errors import RunnerRefused

_LABEL: re.Pattern[str] = re.compile(r"[a-z0-9][a-z0-9_.:/-]{0,127}", re.ASCII)
_UNSET = object()
"""A sentinel: ``run(None)`` means the judge really received no report."""


def _labels_conform(outcome: CaseOutcome) -> bool:
    return all(_LABEL.fullmatch(label) for label in (*outcome.calls, *outcome.failures))


def _failures(outcome: CaseOutcome) -> list[str]:
    assert outcome.status == "fails"
    assert _labels_conform(outcome)
    return list(outcome.failures)


def _zero_sink_scan() -> dict[str, object]:
    return {
        "schema": "martes.sink-report/2",
        "total_matches": 0,
        "members": [],
        "missing_kinds": ["stream", "container_log"],
        "unopened_total": 0,
    }


def _clean_scan_args() -> dict[str, object]:
    return {
        "stream_matches": 0,
        "mf3_scan": {"matches_total": 0, "members": {}, "files_scanned": 10, "unopened": 0},
        "daemon_log_count": 0,
    }


# ------------------------------------------------------------------ S-66


def _s66_report(**overrides: object) -> dict[str, object]:
    report: dict[str, object] = {
        "configured": True,
        "send_enabled": True,
        "telemetry_target": "proving_receiver",
        "call_outcome": "typed_output",
        "model_tag": "glm-5.3-flash:cloud",
        "requests": 1,
        "ledger_rows": 1,
        "span_count": 3,
        "event_count": 0,
        "unparsed_lines": 0,
        "canary_bytes_in_file": 0,
        "receiver_run_dir_present": True,
        "receiver_unassigned_dir_present": False,
        "accepted_span_attribute_names": ["run_id", "stage"],
        "log_file_read": True,
        "log_file_present": True,
        "log_file_bytes": 5,
        "log_record_count": 0,
        "log_unparsed_lines": 0,
        "canary_bytes_in_log_file": 0,
        "file_bytes": 8100,
    }
    report.update(overrides)
    return report


def test_s66_judge_holds_and_records_the_bar() -> None:
    outcome = judge_s66_pt9_logs("S-66.pt9logs", None, _s66_report())
    assert outcome.status == "holds"
    assert _labels_conform(outcome)
    assert outcome.measures["receiver_log_records"] == 0
    assert outcome.measures["receiver_log_file_present"] is True
    assert outcome.measures["limb.zero_log_records"] == "holds"


def test_s66_judge_fails_on_log_records() -> None:
    records = _failures(judge_s66_pt9_logs("S-66.pt9logs", None, _s66_report(log_record_count=2)))
    assert "receiver_accepted_log_records" in records


def test_s66_judge_fails_or_is_incomplete_on_broken_reports() -> None:
    unread = judge_s66_pt9_logs("S-66.pt9logs", None, _s66_report(log_file_read=False))
    assert unread.status == "incomplete"
    assert unread.measures["limb.zero_log_records"] == "not_run"
    assert _failures(judge_s66_pt9_logs("S-66.pt9logs", None, None)) == [
        "pt9_logs_report_missing",
        "no_real_call_observed",
    ]
    not_ready = _failures(judge_s66_pt9_logs("S-66.pt9logs", "receiver_not_ready:probe", None))
    assert not_ready[0] == "receiver_not_ready"
    assert "receiver_accepted_no_span" in _failures(
        judge_s66_pt9_logs("S-66.pt9logs", None, _s66_report(span_count=0))
    )
    assert "canary_in_received_spans" in _failures(
        judge_s66_pt9_logs("S-66.pt9logs", None, _s66_report(canary_bytes_in_file=1))
    )


def test_s66_judge_holds_on_an_absent_empty_log_file() -> None:
    """The designed zero-record state: the logs-pipeline file need not exist to hold."""
    outcome = judge_s66_pt9_logs(
        "S-66.pt9logs",
        None,
        _s66_report(log_file_read=True, log_file_present=False, log_record_count=0),
    )
    assert outcome.status == "holds"
    assert outcome.failures == ()
    assert _labels_conform(outcome)
    assert outcome.measures["receiver_log_file_present"] is False
    assert outcome.measures["receiver_log_records"] == 0
    assert outcome.measures["limb.zero_log_records"] == "holds"


# ------------------------------------------------------------------ F-06 and F-41


def _refused_report() -> dict[str, object]:
    return {
        "run_id": "0123abcd0123abcd",
        "refused": True,
        "category": "private_data",
        "refusal_id": "refusal.private_data",
        "exit_code": 2,
        "request_shape": "in_process_private_data",
        "ledger_rows": 0,
        "ledger_row_fields": sorted(LlmCallRecord.model_fields),
        "run_row_fields": sorted(RunStart.model_fields),
        "sink_scan": _zero_sink_scan(),
        "token_scan": {
            "matches_total": 0,
            "members": {},
            "missing_kinds": ["stream"],
            "unopened_total": 0,
        },
        "capture_dirs": 0,
    }


def _passed_report(ledger_rows: int = 3) -> dict[str, object]:
    return {
        "run_id": "0123abcd0123abcd",
        "exit_code": 0,
        "status": "complete",
        "master_hash": "a" * 64,
        "candidates": 5,
        "exclusions": 2,
        "member_ids": ["c26v1-g-0398"],
        "request_bytes": 512,
        "request_shape": "member_with_planted_canary",
        "ledger_rows": ledger_rows,
        "ledger_row_fields": sorted(LlmCallRecord.model_fields),
        "run_row_fields": sorted(RunStart.model_fields),
        "sink_scan": _zero_sink_scan(),
        "token_scan": {
            "matches_total": 0,
            "members": {},
            "missing_kinds": ["stream"],
            "unopened_total": 0,
        },
        "capture_dirs": 0,
    }


def test_f06_judge_holds_on_a_refused_clean_run() -> None:
    outcome = judge_f06_canary_refused_run(
        "F-06.m1",
        _refused_report(),
        **_clean_scan_args(),  # type: ignore[arg-type]
    )
    assert outcome.status == "holds"
    assert _labels_conform(outcome)
    assert outcome.measures["refusal_category"] == "private_data"
    assert outcome.measures["daemon_log_routes_qh"] is False


def test_f06_judge_fails_on_leaks_and_a_non_refusal() -> None:
    def run(report: object = _UNSET, **overrides: object) -> list[str]:
        arguments = _clean_scan_args()
        arguments.update(overrides)
        return _failures(
            judge_f06_canary_refused_run(
                "F-06.m1", _refused_report() if report is _UNSET else report, **arguments
            )  # type: ignore[arg-type]
        )

    leaking = _refused_report()
    leaking["sink_scan"] = {**_zero_sink_scan(), "total_matches": 3}
    assert "canary_in_sink_scan" in run(leaking)
    assert "mf3_token_scan_matches" in run(mf3_scan={"matches_total": 1})
    assert "canary_in_container_stream" in run(stream_matches=1)
    not_refused = _refused_report()
    not_refused["refused"] = False
    assert "run_not_refused" in run(not_refused)
    other = _refused_report()
    other["category"] = "private_access"
    assert "refusal_not_private_data" in run(other)
    rows = _refused_report()
    rows["ledger_rows"] = 2
    assert "ledger_rows_on_refused_run" in run(rows)
    assert run(None) == ["f06_report_missing"]


def test_f41_judge_holds_on_a_passed_clean_run_and_fails_when_refused() -> None:
    outcome = judge_f41_canary_passed_run(
        "F-41.m1",
        _passed_report(),
        **_clean_scan_args(),  # type: ignore[arg-type]
    )
    assert outcome.status == "holds"
    assert _labels_conform(outcome)
    assert "daemon:/v1/chat/completions" in outcome.calls

    def run(report: object) -> list[str]:
        return _failures(judge_f41_canary_passed_run("F-41.m1", report, **_clean_scan_args()))  # type: ignore[arg-type]

    refused = _passed_report()
    refused["refused"] = True
    assert "passed_run_refused" in run(refused)
    failed = _passed_report()
    failed["exit_code"] = 3
    assert "passed_run_not_successful" in run(failed)
    quiet = _passed_report(ledger_rows=0)
    assert "ledger_rows_zero" in run(quiet)
    assert run(None)[0] == "f41_report_missing"


def test_scan_run_home_counts_and_refuses_short_tokens(tmp_path: Path) -> None:
    token = new_run_token()
    (tmp_path / "quiet.txt").write_text("nothing here\n", encoding="utf-8")
    loud = tmp_path / "loud"
    loud.mkdir()
    (loud / "hit.txt").write_text(f"prefix {token} suffix\n", encoding="utf-8")
    report = scan_run_home(
        token, {"quiet": tmp_path / "quiet.txt", "loud": loud, "absent": tmp_path / "x"}
    )
    assert report["matches_total"] == 1
    assert report["members"]["loud"]["files"][0]["count"] == 1
    assert report["members"]["absent"]["scanned"] == 0
    with pytest.raises(RunnerRefused):
        scan_run_home("shorttoken", {})


# ------------------------------------------------------------------ S-75 hazards


def _hazard_candidate(candidate_id: str, *, status: str, outcome: str) -> dict[str, object]:
    return {
        "candidate_id": candidate_id,
        "list_sha256": "b" * 64,
        "mode": "caveat",
        "mode_source": "preset_default",
        "status": status,
        "outcome": outcome,
        "flags": (
            [{"element": "Be", "entry_id": "haz.be.1", "citation_id": "cite.be.1"}]
            if status == "flagged"
            else []
        ),
    }


def _hazard_report(records: list[dict[str, object]], **exclusions: object) -> dict[str, object]:
    report: dict[str, object] = {
        "run_id": "0123abcd0123abcd",
        "exit_code": 0,
        "status": "complete",
        "master_hash": "a" * 64,
        "candidates": len(records),
        "exclusions": 0,
        "ledger_rows": 2,
        "preset_id": "oxide_dielectric",
        "master": {
            "preset_id": "oxide_dielectric",
            "hazard_records": records,
            "hazard_exclusions": exclusions.get("hazard_exclusions", []),
        },
    }
    return report


def test_hazards_judge_holds_and_records_every_limb() -> None:
    base = _hazard_report(
        [
            _hazard_candidate("c1", status="flagged", outcome="caveat"),
            _hazard_candidate("c2", status="clear", outcome="none"),
        ]
    )
    mode = _hazard_report(
        [_hazard_candidate("c2", status="clear", outcome="none")],
        hazard_exclusions=[{"candidate_id": "c1", "reason": "hazard", "criterion": None}],
    )
    missing = {
        "error_type": "ConfigInvalid",
        "exit_code": 6,
        "ledger_rows": 0,
        "list_mode": "missing",
    }
    invalid = {
        "error_type": "ConfigInvalid",
        "exit_code": 6,
        "ledger_rows": 0,
        "list_mode": "invalid",
    }
    outcome = judge_s75_hazards("S-75.hazards", base, mode, missing, invalid)
    assert outcome.status == "holds"
    assert _labels_conform(outcome)
    assert outcome.measures["limb.hazard_record_every_candidate"] == "holds"
    assert outcome.measures["limb.mode_change_moves_flagged"] == "holds"
    assert outcome.measures["limb.hazard_list_missing_exit_6"] == "holds"
    assert outcome.measures["limb.hazard_list_invalid_exit_6"] == "holds"
    assert outcome.measures["moved_to_exclusion"] == ["c1"]


def test_hazards_judge_reports_a_no_flagged_run_incomplete() -> None:
    clear = _hazard_report([_hazard_candidate("c2", status="clear", outcome="none")])
    outcome = judge_s75_hazards("S-75.hazards", clear, clear, None, None)
    assert outcome.status == "incomplete"
    assert "no flagged candidate in the base run" in (outcome.reason or "")


def test_hazards_judge_fails_when_the_list_exit_is_not_6() -> None:
    clear = _hazard_report([_hazard_candidate("c2", status="clear", outcome="none")])
    bad = {"error_type": "RunnerRefused", "exit_code": 5, "ledger_rows": 0, "list_mode": "missing"}
    failures = _failures(judge_s75_hazards("S-75.hazards", clear, clear, bad, bad))
    assert "hazard_list_missing_not_exit_6" in failures
    assert "hazard_list_invalid_not_exit_6" in failures


# ------------------------------------------------------------------ S-75 alerts


def _alert_events() -> list[dict[str, object]]:
    events = [
        {"event": "alert_threshold_crossed", "reason_code": key.removeprefix("alerts.")}
        for key in FORCED_KEYS
        if key != "alerts.refusal_rate"
    ]
    events.append({"event": "alert_threshold_crossed", "reason_code": "refusal_rate_private_data"})
    events.append({"event": "export_failing", "reason_code": "export_unreachable"})
    return events


def _alert_report() -> dict[str, object]:
    rows: list[dict[str, object]] = [
        {
            "alert": key,
            "status": "failing" if key == "alerts.export_failures" else "crossed",
            "observed": 1,
            "threshold": 0,
            "window_runs": 20,
            "window_observed": 1,
            "crossed": "export_unreachable" if key == "alerts.export_failures" else "",
        }
        for key in FORCED_KEYS
    ]
    rows.append({"alert": "alerts.model_identity_changes", "status": "crossed", "observed": 1})
    return {
        "run_id": "0123abcd0123abcd",
        "member_ids": ["c26v1-g-0398"],
        "exit_code": 0,
        "status": "complete",
        "candidates": 5,
        "spend_fraction": 0.2,
        "store_problem": None,
        "window_store_lines": 1,
        "doctor_rows": rows,
        "telemetry_target": "proving_receiver",
        "send_enabled": True,
    }


def test_alerts_judge_holds_with_the_identity_crossing_recorded() -> None:
    outcome = judge_s75_alerts(
        "S-75.alerts", _alert_report(), _alert_events(), identity_crossing={"source": "S-70"}
    )
    assert outcome.status == "holds"
    assert _labels_conform(outcome)
    assert outcome.measures["limb.model_identity_crossing"] == "holds"


def test_alerts_judge_needs_every_forced_row_and_event() -> None:
    outcome = judge_s75_alerts("S-75.alerts", _alert_report(), _alert_events())
    assert outcome.status == "incomplete"  # the identity crossing is S-70's, not wired here
    report = _alert_report()
    rows = [row for row in report["doctor_rows"] if row["alert"] != "alerts.spend_fraction"]  # type: ignore[union-attr]
    report["doctor_rows"] = rows
    assert "alert_row_missing_alerts_spend_fraction" in _failures(
        judge_s75_alerts("S-75.alerts", report, _alert_events())
    )
    ok = _alert_report()
    ok["doctor_rows"] = [
        {**row, "status": "ok"} if row["alert"] == "alerts.validator_failure_rate" else row  # type: ignore[index,union-attr]
        for row in ok["doctor_rows"]  # type: ignore[union-attr]
    ]
    assert "alert_not_crossed_alerts_validator_failure_rate" in _failures(
        judge_s75_alerts("S-75.alerts", ok, _alert_events())
    )
    export = _alert_report()
    export["doctor_rows"] = [
        {**row, "status": "crossed"} if row["alert"] == "alerts.export_failures" else row  # type: ignore[index,union-attr]
        for row in export["doctor_rows"]  # type: ignore[union-attr]
    ]
    assert "export_failing_absent" in _failures(
        judge_s75_alerts("S-75.alerts", export, _alert_events())
    )
    assert "export_failing_event_missing" in _failures(
        judge_s75_alerts("S-75.alerts", _alert_report(), [])
    )


def test_alert_forcing_thresholds_carry_a_zero_for_every_shipped_row() -> None:
    """The S-31 forced-crossing math: 0 is inside every shipped row's threshold domain."""
    shipped = [rule.key for rule in alert_rules()]
    assert FORCED_KEYS == tuple(key for key in shipped if key != IDENTITY_KEY)
    thresholds = AlertThresholds.defaults()
    for key in FORCED_KEYS:
        thresholds = thresholds.with_value(key, 0)
    assert all(thresholds.values[key] == 0 for key in FORCED_KEYS)
    with pytest.raises(ValueError):
        thresholds.with_value("alerts.export_failures", -1)
