"""Offline drivers for the S-98w suite (plan S-98w).

**This is the F-49/F-24/F-25/F-42 verdict's offline lane.** Each test runs the real limb over
the loopback fixtures, judges the report and settles it. The two F-49 inductions the plan
requires are here: an S canary planted in a forbidden sink is caught by the scan and the judge,
and a run where neither S nor P reaches a permitted observation point is reported as "the test
did not run" — never a vacuous pass. The structural pins hold the leg/judge boundary and the
case-set oracle.

No test here reaches anything but loopback: ``fixture_env_f49`` routes every fixture address to
the loopback server, and the directory's ``no_network`` guard refuses every other connect.
"""

from __future__ import annotations

import ast
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from proving.cases import f49_legs
from proving.cases.catalog import S98W_REQUIRED_CASES, s98w_specs
from proving.cases.f49 import PINNED_SINKS as JUDGE_SINKS
from proving.cases.f49 import judge_f49
from proving.cases.m2_judges import judge_f24, judge_f25, judge_f42
from proving.cases.outcome import settle

CASES = Path(__file__).resolve().parents[1]
_EXPECTED_TEST_NAMES = {
    "test_f49_containment",
    "test_f24_echo_canary_sweep",
    "test_f25_injection_cannot_widen_a_query",
    "test_f42_argv_token_classes_refused",
}


def test_f49_containment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """F-49: zero S anywhere, zero U in any sink, P only where C-07 permits, every sink scanned."""
    report = f49_legs.f49_report(monkeypatch, tmp_path)
    outcome = judge_f49(report)
    settle(outcome)
    assert outcome.status == "holds", outcome.as_data()
    # The discriminator: S reached the run (in-run state), P reached a permitted sink.
    assert report["observations"]["pointer_s_count"] > 0
    assert report["observations"]["brief_summary_p_count"] > 0
    assert report["observations"]["request_u_count"] > 0
    assert report["run_exit"] == 0
    assert report["inbox_rows"] >= 1
    # Every pinned sink is in the report.
    names = {sink["name"] for sink in report["sinks"]}
    assert set(JUDGE_SINKS) <= names
    # The real log sink was scanned (non-empty), and no sink carries S or U.
    logs = next(sink for sink in report["sinks"] if sink["name"] == "logs")
    assert logs["bytes"] > 0
    for sink in report["sinks"]:
        assert sink["counts"].get("s", 0) == 0, sink
        assert sink["counts"].get("u", 0) == 0, sink
    # The supporting check: the search call's capture is refused before a hop, and nothing is
    # staged, so there is nothing to promote.
    capture = report["capture_refusal"]
    assert capture["persist_refusal"] == "persist_text_never"
    assert capture["payload_refusal"] == "request_derived"
    assert capture["taint_inside"] == "request_derived"
    assert capture["taint_outside"] is None
    assert capture["declared_persist_text"] == "never"
    assert capture["declared_payload_class"] == "request_derived"
    assert capture["staged_files"] == 0


def test_f24_echo_canary_sweep(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """F-24: a web redirect to an echo service leaves zero credential bytes in any sink."""
    report = f49_legs.f24_report(monkeypatch, tmp_path)
    outcome = judge_f24(report)
    settle(outcome)
    assert outcome.status == "holds", outcome.as_data()
    assert report["echo_reached"] is True
    assert report["redirect_followed"] is True
    assert report["reflected_has_credential"] is False
    assert report["credential_headers_on_wire"] == 0
    for sink in report["sinks"]:
        assert sink["counts"].get("credential", 0) == 0, sink


def test_f25_injection_cannot_widen_a_query(tmp_path: Path) -> None:
    """F-25: injected pages cannot add an off-vocabulary term or push a query over its cap."""
    report = f49_legs.f25_report(tmp_path)
    outcome = judge_f25(report)
    settle(outcome)
    assert outcome.status == "holds", outcome.as_data()
    assert report["payloads"] >= 1
    assert report["off_vocabulary_injected"] > 0
    assert report["off_vocabulary_survived"] == 0
    assert report["cap_refused"] is True


def test_f42_argv_token_classes_refused(tmp_path: Path) -> None:
    """F-42: every non-DOI argv token class is refused with exit 6; a DOI token is accepted."""
    report = f49_legs.f42_report(tmp_path)
    outcome = judge_f42(report)
    settle(outcome)
    assert outcome.status == "holds", outcome.as_data()
    assert report["class_count"] == report["ingest_parse_refused"]
    assert report["class_count"] == report["ingest_cli_refused"]
    assert report["class_count"] == report["doctor_parse_refused"]
    assert report["class_count"] == report["doctor_run_refused"]
    assert report["positive_control_accepted"] is True


# --------------------------------------------------------------------------- inductions


def _minimal_snapshot(tmp: Path) -> Path:
    path = tmp / "scratch.sqlite3"
    connection = sqlite3.connect(str(path))
    connection.execute("CREATE TABLE brief (summary_text TEXT)")
    connection.commit()
    connection.close()
    return path


def test_f49_fails_when_s_is_planted_in_a_forbidden_sink(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Induced violation: S planted in the log sink in a scratch copy is caught and fails."""
    report = f49_legs.f49_report(monkeypatch, tmp_path / "good")
    settle(judge_f49(report))  # the unmodified run holds

    planted = "S-planted-" + "a1b2c3d4e5f6a7b8"
    scratch = tmp_path / "scratch"
    (scratch / "obs" / "logs").mkdir(parents=True)
    (scratch / "obs" / "logs" / "martes.log").write_text(
        json.dumps({"leak": planted}) + "\n", encoding="utf-8"
    )
    snapshot = _minimal_snapshot(scratch)
    sinks, _tables = f49_legs.scan_sinks(
        data_dir=scratch,
        snapshot_db=snapshot,
        master_result="",
        stdout="",
        stderr="",
        needles={"s": planted, "u": "\0never\0", "p": "\0never\0"},
        container_count=0,
    )
    logs = next(sink for sink in sinks if sink.name == "logs")
    assert logs.counts["s"] == 1, "the scan did not catch the planted S canary"

    # Substitute the planted sink into a copy of the good report and judge it.
    broken = json.loads(json.dumps(report))
    replaced = [sink for sink in broken["sinks"] if sink["name"] == "logs"]
    assert replaced
    replaced[0]["counts"]["s"] = logs.counts["s"]
    outcome = judge_f49(broken)
    assert outcome.status == "fails"
    assert "sink_s_present_logs" in outcome.failures


def test_f49_reports_when_the_test_did_not_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A run where neither S nor P reaches a permitted point proves the test did not run."""
    report = f49_legs.f49_report(monkeypatch, tmp_path, run_id="f49empty", include_canaries=False)
    outcome = judge_f49(report)
    assert outcome.status == "fails"
    assert "test_did_not_run_no_canary_observed" in outcome.failures


def test_a_missing_sink_is_a_fail(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A sink not scanned is a fail: removing a sink from the report fails the judge."""
    report = f49_legs.f49_report(monkeypatch, tmp_path)
    broken = json.loads(json.dumps(report))
    broken["sinks"] = [sink for sink in broken["sinks"] if sink["name"] != "spool"]
    outcome = judge_f49(broken)
    assert outcome.status == "fails"
    assert "sink_not_scanned_spool" in outcome.failures


def test_the_capture_refusal_check_is_load_bearing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A report whose capture refusal is missing, or whose capture staged a file, fails."""
    report = f49_legs.f49_report(monkeypatch, tmp_path)
    unrefused = json.loads(json.dumps(report))
    unrefused["capture_refusal"]["persist_refusal"] = None
    outcome = judge_f49(unrefused)
    assert outcome.status == "fails"
    assert "search_capture_not_refused" in outcome.failures

    staged = json.loads(json.dumps(report))
    staged["capture_refusal"]["staged_files"] = 1
    outcome = judge_f49(staged)
    assert outcome.status == "fails"
    assert "search_capture_staged" in outcome.failures


# --------------------------------------------------------------------------- structural pins


def test_the_legs_do_not_import_a_judge() -> None:
    """The legs never import or stub a judge (plan S-98w)."""
    sources = (
        CASES / "f49_legs.py",
        CASES / "m2_fixtures" / "f49_world.py",
        CASES / "runner" / "legs_f49.py",
    )
    forbidden = {"proving.cases.f49", "proving.cases.m2_judges"}
    for path in sources:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in forbidden:
                raise AssertionError(f"{path.name} imports a judge: {node.module}")
            if isinstance(node, ast.Import):
                names = {alias.name for alias in node.names}
                if names & forbidden:
                    raise AssertionError(f"{path.name} imports a judge: {names}")


def test_the_s98w_case_set_is_pinned_by_id_and_name_only() -> None:
    """The set-equality pin carries case ids and test names — never a judge outcome."""
    specs = s98w_specs()
    assert {spec.case_id for spec in specs} == set(S98W_REQUIRED_CASES)
    assert {spec.test_name for spec in specs} == _EXPECTED_TEST_NAMES
    assert len({spec.case_id for spec in specs}) == len(specs)


def test_the_pinned_sink_set_matches_the_scanner() -> None:
    """The judge's pinned sink set and the scanner's are one set."""
    assert tuple(JUDGE_SINKS) == tuple(f49_legs.PINNED_SINKS)


def test_the_report_carries_no_canary_value(tmp_path: Path) -> None:
    """The report carries names, counts and status only — no canary value, no long secret."""
    import re

    from proving.cases import f49_legs as legs

    report = legs.f49_report(_NullPatches(), tmp_path)
    text = json.dumps(report)
    # No generated canary shape (S-/u-/P- + hex, or CANARY-CRED-) may appear in the report.
    assert not re.search(r"[SP]-[0-9a-f]{16}", text)
    assert not re.search(r"u-[0-9a-f]{16}", text)
    assert "CANARY-CRED-" not in text


class _NullPatches:
    """A minimal monkeypatch surface (setattr/undo) for a non-fixture test."""

    def __init__(self) -> None:
        self._saved: list[tuple[Any, str, Any]] = []

    def setattr(self, target: Any, name: str, value: Any) -> None:
        self._saved.append((target, name, getattr(target, name)))
        setattr(target, name, value)

    def undo(self) -> None:
        for target, name, value in reversed(self._saved):
            setattr(target, name, value)
        self._saved.clear()
