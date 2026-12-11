"""S47a pins: a window retry never inflates the distinct-window count.

The S44b evidence runner records a window ordinal and a retry marker per admitted claimify
request, so distinct windows are countable and a retry is not a second window. This test loads
the runner's offline counter (the runner imports only the standard library at module level) and
feeds it scripted sequences. No model call, no network, no configuration.

The evidence tree lives under ``artifacts/`` (untracked), so the test skips rather than fails
where the runner is not present; on the run's tree it asserts the property directly.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

_RUNNER = (
    Path(__file__).resolve().parents[4]
    / "artifacts"
    / "runs"
    / "2026-12-05_martes-m3-paper-graph"
    / "evidence"
    / "s44b"
    / "run_stage2_pipeline.py"
)

pytestmark = pytest.mark.skipif(
    not _RUNNER.is_file(),
    reason="the S44b evidence runner is not present in this checkout (artifacts/ is untracked)",
)


def _load_runner() -> ModuleType:
    spec = importlib.util.spec_from_file_location("s44b_runner", _RUNNER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_a_retry_does_not_inflate_the_distinct_window_count() -> None:
    runner = _load_runner()
    recorder = runner._WindowRecorder()
    recorder.record(runner.SELECT_PROMPT_ID, 2)  # one window, two admitted attempts (a retry)
    readout = runner._window_readout(recorder.attempts, [], 60)
    assert readout["select_windows"] == 1
    assert readout["select_requests"] == 2
    assert readout["windows_total"] == 1
    assert readout["requests_total"] == 2
    assert readout["expected_windows"] == 1
    assert [(a["window"], a["attempt"]) for a in readout["attempts"]] == [(1, 1), (1, 2)]


def test_distinct_windows_are_counted_by_ordinal_across_three_windows() -> None:
    runner = _load_runner()
    recorder = runner._WindowRecorder()
    recorder.record(runner.SELECT_PROMPT_ID, 1)
    recorder.record(runner.SELECT_PROMPT_ID, 2)  # a retry on window 2
    recorder.record(runner.SELECT_PROMPT_ID, 1)
    readout = runner._window_readout(recorder.attempts, [], 180)
    assert readout["select_windows"] == 3
    assert readout["select_requests"] == 4
    assert readout["expected_windows"] == 3


def test_expected_windows_comes_from_the_run_candidate_total() -> None:
    runner = _load_runner()
    assert runner._window_readout([], [], 2412)["expected_windows"] == 41  # ceil(2412 / 60)
    assert runner._window_readout([], [], 60)["expected_windows"] == 1
    assert runner._window_readout([], [], 61)["expected_windows"] == 2
    assert runner._window_readout([], [], None)["expected_windows"] is None


def test_a_non_claimify_request_is_not_recorded() -> None:
    runner = _load_runner()
    recorder = runner._WindowRecorder()
    recorder.record("martes.prompt.extraction", 3)
    recorder.record(None, 1)
    assert recorder.attempts == []


def test_durations_come_from_the_ledger_rows() -> None:
    runner = _load_runner()
    rows = [{"duration_ms": 301_000.0}, {"duration_ms": 5.0}, {"duration_ms": None}]
    readout = runner._window_readout([], rows, 60)
    assert readout["max_request_duration_ms"] == 301_000.0
    assert readout["requests_over_300s"] == 1


def test_the_selfcheck_asserts_the_property() -> None:
    runner = _load_runner()
    result = runner._selfcheck()
    assert result["select_windows"] == 1 and result["select_requests"] == 2
