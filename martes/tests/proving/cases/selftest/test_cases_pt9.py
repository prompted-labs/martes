"""Offline self-tests for the PT-9 / F-44 judges, the receiver leg and the telemetry program.

The program is run for real, in a subprocess, for every case that makes no network call (the
off-export cases, each refused switch, the destination record); its output is read back through
``summarise_run`` and judged, so the result shape the judge parses is the shape the program emits.
The keyed case needs the receiver, so its judge is tested on constructed recorded-shape input.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Final

import pytest
from test_cases_engine_controls import canaries, make_run, result_line

from proving.cases.engine_controls import RunSummary, summarise_run
from proving.cases.pt9 import (
    F44_CASES,
    LOG_RECORDS_UNREAD,
    OFF_CASES,
    PT9_CASES,
    READINESS_LINE,
    REFUSED_CASES,
    judge_f44,
    judge_pt9,
)
from proving.cases.runner.legs_pt0 import received_run_dir
from proving.cases.runner.legs_pt9 import (
    LOGS_FILE,
    RECEIVED_ROOT,
    SPANS_FILE,
    UNASSIGNED_RUN,
    received_report,
    run_files,
    summarise_logs,
    summarise_received,
)
from proving.runner.errors import RunnerRefused
from proving.sinks.canary import CanarySet

MARTES = Path(__file__).resolve().parents[4]
PROGRAM = MARTES / "tests" / "proving" / "cases" / "engine" / "prog_pt9_case.py"
SEARCH = "CANARY-pt9searchsearchsearchsearch0123"
API = "CANARY-pt9apiapiapiapiapiapiapi0123456"
TOKEN = "CANARY-pt9tokentokentokentokentoken01"  # noqa: S105


def test_program_compiles() -> None:
    compile(PROGRAM.read_text(encoding="utf-8"), str(PROGRAM), "exec")


def run_case(case: str, tmp: Path) -> RunSummary:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(MARTES / "src"),
        "HOME": str(tmp),
        "MARTES_SEARCH_KEY": SEARCH,
    }
    if case == "api_key":
        env["LOGFIRE_API_KEY"] = API
    done = subprocess.run(  # noqa: S603 - fixed interpreter and repository program
        [sys.executable, "-c", PROGRAM.read_text(encoding="utf-8"), case],
        cwd=tmp,
        env=env,
        capture_output=True,
        check=False,
        timeout=120,
    )
    run = make_run(exit_code=done.returncode, stdout=done.stdout, stderr=done.stderr)
    return summarise_run(run, canaries_for(SEARCH, API, TOKEN))


def canaries_for(*values: str) -> Any:
    from proving.sinks.canary import CanarySet

    return CanarySet(list(values))


@pytest.fixture(scope="module")
def real_runs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, RunSummary]:
    runs: dict[str, RunSummary] = {}
    for case in (*OFF_CASES, *REFUSED_CASES, "destination"):
        directory = tmp_path_factory.mktemp(case.replace(":", "_"))
        runs[case] = run_case(case, directory)
    return runs


def test_real_off_and_refused_cases_hold_under_f44(real_runs: dict[str, RunSummary]) -> None:
    outcome = judge_f44(real_runs)
    assert outcome.status == "holds", outcome.failures
    assert len(outcome.calls) == len(F44_CASES)
    assert outcome.measures["public_host_connect_attempts"] == 0


def test_real_runs_have_the_shape_the_judge_reads(real_runs: dict[str, RunSummary]) -> None:
    for case in OFF_CASES:
        fields = real_runs[case].result("pt9_case").fields  # type: ignore[union-attr]
        assert fields["send_enabled"] is False and fields["connects"] == 0
        assert real_runs[case].has_event("telemetry_export_disabled")
        assert real_runs[case].canary_hits == 0
    refused = real_runs["refused:LOGFIRE_BASE_URL"].result("pt9_case")
    assert refused is not None and refused.fields["refused"] is True
    destination = real_runs["destination"].result("pt9_case")
    assert destination is not None and "logfire-us.pydantic.dev" in str(
        destination.fields["default_destination_url"]
    )


def test_pt9_without_the_keyed_case_does_not_hold(real_runs: dict[str, RunSummary]) -> None:
    outcome = judge_pt9(real_runs, None, None)
    assert outcome.status == "fails"
    assert "case_not_run_keyed_receiver" in outcome.failures


# ------------------------------------------------------------------- constructed shapes


def case_run(case: str, **override: Any) -> RunSummary:
    fields: dict[str, Any] = {
        "case": case,
        "configured": True,
        "refused": False,
        "send_enabled": False,
        "spans_emitted": 1,
        "sdk_file_count": 0,
        "sdk_files": "",
        "sdk_dir_canary_bytes": 0,
        "api_key_canary_present_after": False,
        "connects": 0,
        "public_connects_refused": 0,
        "names_resolved": "",
        "http_requests": "",
        "daemon_chat_admitted": 0,
        "daemon_embed_admitted": 0,
        "credentials_files_written": 2,
    }
    events = b""
    if case in OFF_CASES:
        from test_cases_engine_controls import log_line

        events = log_line("telemetry_export_disabled", component="martes.obs.telemetry")
    if case in REFUSED_CASES:
        fields.update({"configured": False, "refused": True, "error_type": "TelemetryConfigError"})
    if case == "keyed_receiver":
        fields.update(
            {
                "send_enabled": True,
                "names_resolved": "otlp-receiver",
                "http_requests": (
                    "GET otlp-receiver:4318/v1/info | POST otlp-receiver:4318/v1/traces"
                ),
            }
        )
    if case == "destination":
        fields.update(
            {
                "configured": False,
                "default_target": "logfire",
                "receiver_url": "http://otlp-receiver:4318",
                "default_destination_url": "https://logfire-us.pydantic.dev",
            }
        )
    fields.update(override.pop("fields", {}))
    out = result_line("pt9_case", **fields) + events
    return summarise_run(make_run(stdout=out, **override), canaries())


def all_runs(**replace: RunSummary) -> dict[str, RunSummary]:
    runs = {case: case_run(case) for case in PT9_CASES}
    runs.update(replace)
    return runs


GOOD_RECEIVER = {
    "span_count": 1,
    "event_count": 1,
    "unparsed_lines": 0,
    "non_allowlisted_attribute_count": 0,
    "event_attribute_outside_pair_count": 0,
    "body_attribute_count": 0,
    "resource_outside_allowlist_count": 0,
    "canary_bytes_in_file": 0,
    "log_file_read": True,
    "log_file_present": True,
    "log_file_bytes": 0,
    "log_record_count": 0,
    "log_unparsed_lines": 0,
    "canary_bytes_in_log_file": 0,
}


def test_pt9_holds_on_constructed_clean_input_and_records_the_additions() -> None:
    outcome = judge_pt9(all_runs(), GOOD_RECEIVER, 0)
    assert outcome.status == "holds", outcome.failures
    assert outcome.measures["readiness_line"] == READINESS_LINE
    assert outcome.measures["default_destination_url"] == "https://logfire-us.pydantic.dev"
    assert outcome.measures["sdk_contacts_base_url_for_lookup"] is True
    assert outcome.measures["sdk_lookup_requests"] == ["GET otlp-receiver:4318/v1/info"]
    assert outcome.measures["public_host_connect_attempts"] == 0


@pytest.mark.parametrize(
    ("case", "override", "failure"),
    [
        ("keyless", {"fields": {"send_enabled": True}}, "export_not_disabled_keyless"),
        ("sentinel", {"fields": {"connects": 2}}, "export_attempted_sentinel"),
        ("sentinel", {"fields": {"public_connects_refused": 1}}, "export_attempted_sentinel"),
        ("api_key", {"fields": {"api_key_canary_present_after": True}}, "api_key_not_cleared"),
        (
            "credentials_file",
            {"fields": {"names_resolved": "logfire-us.pydantic.dev"}},
            "export_lookup_or_request_credentials_file",
        ),
        (
            "credentials_file",
            {"fields": {"credentials_files_written": 0}},
            "credentials_file_not_placed",
        ),
        (
            "stdout_canary",
            {"fields": {"sdk_dir_canary_bytes": 3}},
            "canary_in_sdk_dir_stdout_canary",
        ),
        (
            "refused:LOGFIRE_CONSOLE",
            {"fields": {"configured": True, "refused": False}},
            "started_with_refused_switch_refused_logfire_console",
        ),
        (
            "keyless",
            {"fields": {"daemon_chat_admitted": 1}},
            "off_lane_daemon_count_nonzero_keyless",
        ),
    ],
)
def test_each_pt9_falsifier_fails_with_its_name(
    case: str, override: dict[str, Any], failure: str
) -> None:
    outcome = judge_pt9(all_runs(**{case: case_run(case, **override)}), GOOD_RECEIVER, 0)
    assert outcome.status == "fails" and failure in outcome.failures


def test_a_canary_on_a_stream_or_a_stray_line_falsifies() -> None:
    out = result_line(
        "pt9_case",
        configured=True,
        refused=False,
        send_enabled=False,
        connects=0,
        public_connects_refused=0,
        names_resolved="",
        http_requests="",
        daemon_chat_admitted=0,
        daemon_embed_admitted=0,
        sdk_dir_canary_bytes=0,
    )
    leaked = summarise_run(make_run(stdout=out + f"{SEARCH}\n".encode()), canaries_for(SEARCH))
    outcome = judge_f44(all_runs(stdout_canary=leaked))
    assert "canary_on_stream_stdout_canary" in outcome.failures
    assert "line_outside_martes_log_stdout_canary" in outcome.failures


@pytest.mark.parametrize(
    ("receiver", "log_hits", "failure"),
    [
        (None, 0, "receiver_report_missing"),
        ({**GOOD_RECEIVER, "span_count": 0}, 0, "receiver_accepted_no_span"),
        (
            {**GOOD_RECEIVER, "non_allowlisted_attribute_count": 2},
            0,
            "non_allowlisted_attribute_exported",
        ),
        ({**GOOD_RECEIVER, "body_attribute_count": 1}, 0, "body_attribute_exported"),
        (
            {**GOOD_RECEIVER, "event_attribute_outside_pair_count": 1},
            0,
            "exception_event_not_reduced",
        ),
        ({**GOOD_RECEIVER, "event_count": 0}, 0, "exception_event_missing"),
        ({**GOOD_RECEIVER, "canary_bytes_in_file": 4}, 0, "canary_in_received_spans"),
        (GOOD_RECEIVER, 5, "canary_in_receiver_log"),
        (GOOD_RECEIVER, None, "receiver_log_unread"),
        # S28-04: the receiver's separate log-records file must hold zero records
        ({**GOOD_RECEIVER, "log_record_count": 1}, 0, "receiver_accepted_log_records"),
        ({**GOOD_RECEIVER, "log_unparsed_lines": 1}, 0, "receiver_log_file_unparsed"),
        ({**GOOD_RECEIVER, "canary_bytes_in_log_file": 3}, 0, "canary_in_received_logs"),
    ],
)
def test_each_receiver_falsifier(
    receiver: dict[str, Any] | None, log_hits: int | None, failure: str
) -> None:
    outcome = judge_pt9(all_runs(), receiver, log_hits)
    assert outcome.status == "fails" and failure in outcome.failures


def test_pt9_fails_when_the_default_destination_is_not_recorded() -> None:
    bad = case_run("destination", fields={"default_destination_url": "https://elsewhere.example"})
    assert (
        "default_destination_unrecorded_or_changed"
        in judge_pt9(all_runs(destination=bad), GOOD_RECEIVER, 0).failures
    )


def test_a_missing_case_cannot_hold() -> None:
    runs = all_runs()
    del runs["sentinel"]
    outcome = judge_pt9(runs, GOOD_RECEIVER, 0)
    assert outcome.status == "fails" and "case_not_run_sentinel" in outcome.failures
    assert judge_f44({}).status == "fails"


# ------------------------------------------------------------------------- receiver leg


def otlp_line(
    span_attrs: dict[str, str], event_attrs: dict[str, str], resource: dict[str, str]
) -> bytes:
    def attrs(d: dict[str, str]) -> list[dict[str, Any]]:
        return [{"key": k, "value": {"stringValue": v}} for k, v in d.items()]

    document = {
        "resourceSpans": [
            {
                "resource": {"attributes": attrs(resource)},
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "name": "s",
                                "attributes": attrs(span_attrs),
                                "events": [{"name": "exception", "attributes": attrs(event_attrs)}],
                            }
                        ]
                    }
                ],
            }
        ]
    }
    return (json.dumps(document) + "\n").encode()


def test_receiver_summary_names_what_the_allowlist_would_drop() -> None:
    clean = summarise_received(
        otlp_line(
            {"run_id": "p1abc", "stage": "probe"},
            {"error_type": "RuntimeError", "reason_code": "x"},
            {},
        )
    )
    assert clean["span_count"] == 1 and clean["non_allowlisted_attribute_count"] == 0
    assert clean["event_attribute_outside_pair_count"] == 0 and clean["body_attribute_count"] == 0

    dirty = summarise_received(
        otlp_line(
            {"run_id": "p1abc", "http.request.body.text": "x", "zz_attribute_canary": "y"},
            {"exception.message": "z", "error_type": "E"},
            {"host.name": "h"},
        )
        + b"not json\n"
    )
    assert dirty["non_allowlisted_attribute_count"] == 2
    assert "http.request.body.text" in dirty["non_allowlisted_attribute_names"]
    assert dirty["body_attribute_count"] == 1
    assert dirty["event_attribute_names_outside_pair"] == "exception.message"
    assert dirty["resource_outside_allowlist_count"] == 1 and dirty["unparsed_lines"] == 1
    assert summarise_received(b"")["span_count"] == 0


# ------------------------------------------------------------------ S28-04: zero log records


def _log_line(records: int) -> bytes:
    """One OTLP-JSON logs export line holding ``records`` log records (a planted record body)."""
    doc = {
        "resourceLogs": [
            {
                "resource": {"attributes": []},
                "scopeLogs": [
                    {
                        "scope": {"name": "logfire"},
                        "logRecords": [
                            {"severityText": "INFO", "body": {"stringValue": "planted"}}
                            for _ in range(records)
                        ],
                    }
                ],
            }
        ]
    }
    return json.dumps(doc).encode() + b"\n"


def test_the_log_records_judge_counts_a_planted_record_and_fails_pt9() -> None:
    planted = summarise_logs(_log_line(0) + _log_line(2))
    assert planted["log_record_count"] == 2 and planted["log_unparsed_lines"] == 0
    assert "planted" not in json.dumps(planted)
    receiver = {**GOOD_RECEIVER, **planted, "canary_bytes_in_log_file": 0}
    outcome = judge_pt9(all_runs(), receiver, 0)
    assert outcome.status == "fails" and "receiver_accepted_log_records" in outcome.failures
    assert outcome.measures["limb.zero_log_records"] == "fails"
    assert outcome.measures["receiver_log_records"] == 2


def test_zero_records_hold_and_an_absent_file_is_zero_but_recorded_absent() -> None:
    for data in (_log_line(0), b"", None):
        report = summarise_logs(data)
        assert report["log_record_count"] == 0
        receiver = {**GOOD_RECEIVER, **report, "canary_bytes_in_log_file": 0}
        outcome = judge_pt9(all_runs(), receiver, 0)
        assert outcome.status == "holds", outcome.failures
        assert outcome.measures["limb.zero_log_records"] == "holds"
        assert outcome.measures["receiver_log_file_present"] is (data is not None)
    assert summarise_logs(b"not json\n")["log_unparsed_lines"] == 1
    assert summarise_logs(b"[1]\n")["log_unparsed_lines"] == 1


def test_an_unread_log_file_is_not_run_and_pt9_is_incomplete() -> None:
    unread = {
        k: v for k, v in GOOD_RECEIVER.items() if not k.startswith(("log_", "canary_bytes_in_log"))
    }
    for receiver in (
        unread,
        {**unread, "log_file_read": False, "log_file_error": "PermissionError"},
    ):
        outcome = judge_pt9(all_runs(), receiver, 0)
        assert outcome.status == "incomplete" and not outcome.passed, outcome
        assert outcome.measures["limb.zero_log_records"] == "not_run"
        assert outcome.measures["limb.zero_log_records.reason"] == LOG_RECORDS_UNREAD


def test_the_leg_reads_the_files_the_receiver_pipelines_write_per_run() -> None:
    """The leg's paths are the receiver config's per-run ``file`` and ``file/logs`` paths
    (``/data/${env:MARTES_RUN_ID}/...``) under the test-runner mount (``/received``)."""
    text = (MARTES / "deploy" / "otlp-receiver" / "config.yaml").read_text()
    logs = text.split("\n  file/logs:\n", 1)[1].split("\n\n", 1)[0]
    assert f"    path: /data/${{env:MARTES_RUN_ID}}/{LOGS_FILE}" in logs.splitlines()
    assert f"    path: /data/${{env:MARTES_RUN_ID}}/{SPANS_FILE}" in text.splitlines()
    pipeline = text.rsplit("\n    logs:\n", 1)[1]
    assert "      exporters: [file/logs]" in pipeline.splitlines()[:2]
    assert RECEIVED_ROOT == Path("/received")
    spans, logs_path = run_files(RECEIVED_ROOT, "p24d9q4k3622djh")
    assert spans == Path("/received/p24d9q4k3622djh/spans.jsonl")
    assert logs_path == Path("/received/p24d9q4k3622djh/logs.jsonl")
    assert received_run_dir("p24d9q4k3622djh") == spans.parent
    compose = (MARTES / "deploy" / "compose.yaml").read_text()
    assert f"MARTES_RUN_ID: ${{MARTES_RUN_ID:-{UNASSIGNED_RUN}}}" in compose


@pytest.mark.parametrize("bad", ["../other", "a/b", "", "UPPER"])
def test_the_receiver_paths_refuse_a_run_id_that_leaves_the_run_directory(bad: str) -> None:
    with pytest.raises(RunnerRefused):
        run_files(RECEIVED_ROOT, bad)


RUN: Final = "p24d9q4k3622djh"
OTHER: Final = "p24d9zzzzzzzzzz"


def _span_line(name: str = "query") -> bytes:
    span = {"name": name, "attributes": [], "events": []}
    return (json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]}) + "\n").encode()


def _run_log_line() -> bytes:
    record = {"body": {"stringValue": "x"}}
    return (
        json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": [record]}]}]}) + "\n"
    ).encode()


def _canaries() -> CanarySet:
    return CanarySet([SEARCH, API, TOKEN])


def _report(root: Path, run_id: str = RUN) -> dict[str, Any]:
    return received_report(root, run_id, _canaries(), wait_seconds=0.0, settle_seconds=0.0)


def test_a_stale_top_level_file_or_another_runs_directory_is_never_counted(tmp_path: Path) -> None:
    """Deploy S-10 fixL2: old top-level files and other runs' directories hold spans, log records
    and canaries; this run's directory does not exist. The report is zero records, no canary."""
    (tmp_path / SPANS_FILE).write_bytes(_span_line() * 3 + API.encode())
    (tmp_path / LOGS_FILE).write_bytes(_run_log_line() * 2)
    other = tmp_path / OTHER
    other.mkdir()
    (other / SPANS_FILE).write_bytes(_span_line() * 5 + TOKEN.encode())
    (other / LOGS_FILE).write_bytes(_run_log_line())
    report = _report(tmp_path)
    assert report["span_count"] == 0 and report["file_bytes"] == 0
    assert report["canary_bytes_in_file"] == 0
    assert report["log_file_present"] is False and report["log_record_count"] == 0
    assert report["canary_bytes_in_log_file"] == 0
    assert report["receiver_run_dir_present"] is False


def test_only_this_runs_directory_is_counted(tmp_path: Path) -> None:
    (tmp_path / SPANS_FILE).write_bytes(_span_line() * 3)
    other = tmp_path / OTHER
    other.mkdir()
    (other / SPANS_FILE).write_bytes(_span_line() * 5)
    mine = tmp_path / RUN
    mine.mkdir()
    (mine / SPANS_FILE).write_bytes(_span_line())
    (mine / LOGS_FILE).write_bytes(_run_log_line())
    report = _report(tmp_path)
    assert report["span_count"] == 1
    assert report["log_file_present"] is True and report["log_record_count"] == 1
    assert report["receiver_run_dir_present"] is True
    assert report["receiver_unassigned_dir_present"] is False


def test_a_run_directory_without_files_is_zero_records(tmp_path: Path) -> None:
    (tmp_path / RUN).mkdir()
    report = _report(tmp_path)
    assert report["span_count"] == 0 and report["log_file_read"] is True
    assert report["log_file_present"] is False


def test_spans_in_the_sentinel_directory_name_the_unset_run_id(tmp_path: Path) -> None:
    """The receiver ran without this run's id: its spans went to ``unassigned/``, never read."""
    sentinel = tmp_path / UNASSIGNED_RUN
    sentinel.mkdir()
    (sentinel / SPANS_FILE).write_bytes(_span_line() * 4)
    report = _report(tmp_path)
    assert report["span_count"] == 0 and report["receiver_unassigned_dir_present"] is True
    outcome = judge_pt9(all_runs(), report, 0)
    assert not outcome.passed
    assert {"receiver_accepted_no_span", "receiver_run_id_unassigned"} <= set(outcome.failures)
