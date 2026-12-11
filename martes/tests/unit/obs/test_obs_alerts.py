"""C-23 alert evaluation (plan step S-49; G1 card DoD 8): every M1 row, offline.

The traffic in these tests is the real counters the product increments (``martes.obs.counters``),
turned into a run observation by ``observation_from_counters``, stored, evaluated and emitted
through ``AlertMonitor``. Nothing is faked: the forced crossing is the one S-31 pinned (the
row's key set to 0, its domain minimum, then a real evaluation), and each emitted line is
formatted by the product's own formatter and validated as ``martes.log/1``.
"""

from __future__ import annotations

import json
import logging
import os
import stat
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

from martes.obs import alerts as alerts_module
from martes.obs import counter, run_scope
from martes.obs.alerts import (
    AlertMonitor,
    AlertResult,
    AlertStoreError,
    AlertThresholds,
    RunObservation,
    WindowStore,
    absent_alerts,
    alert_rules,
    alert_summary_rows,
    evaluate_window,
    observation_from_counters,
)
from martes.obs.counters import (
    counters_delta,
    counters_snapshot,
    m1_counter,
    m1_vocabulary,
    series_total,
)
from martes.obs.handlers import MartesFormatter
from martes.obs.records import ALERT_REASON_CODES, m1_event_issues
from martes.obs.schema import validate_log_line

RULE_IDS = [rule.id for rule in alert_rules()]


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.lines: list[str] = []
        self._formatter = MartesFormatter()

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self._formatter.format(record))

    def records(self) -> list[dict[str, object]]:
        parsed = [json.loads(line) for line in self.lines]
        for line in self.lines:
            assert validate_log_line(line) == [], line
        return parsed


@pytest.fixture
def capture() -> Iterator[_Capture]:
    handler = _Capture()
    logger = logging.getLogger("martes.obs.alerts")
    previous = logger.level
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    try:
        yield handler
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous)


def _run_id() -> str:
    return "r" + uuid.uuid4().hex[:12]


def _healthy_traffic() -> None:
    """A clean run: typed calls that all passed, five requests classified allow, no incident."""
    ledger = counter("llm_ledger_rows_count")
    ledger.add(6, role="interpret", status="ok", output_mode="tool")
    ledger.add(4, role="write_up", status="ok", output_mode="prompted")
    ledger.add(3, role="embedding", status="ok", output_mode="embedding")  # not a typed call
    m1_counter("policy_classified_count").add(
        5, outcome="admit", category="allow", disagreement="agree_allow"
    )
    counter("engine_lock_wait_ms").add(100)


def _incident_traffic() -> None:
    """One of every incident an M1 alert counts, through the counters the product increments."""
    counter("llm_typed_output_failed_count").add(reason_code="typed_output_failed")
    counter("llm_output_attempt_failed_count").add(
        role="interpret", reason_code="validation_error", admitted=True
    )
    m1_counter("policy_refused_count").add(category="dual_use")
    m1_counter("policy_classified_count").add(
        outcome="refuse", category="dual_use", disagreement="agree_refuse"
    )
    # The raw counter, without the cause label: an unattributed count. It is carried in the
    # catch-all bucket, so the stored total is never a silent undercount (S-86).
    counter("classifier_unavailable_count").add()
    counter("egress_denied_count").add(zone="daemon", reason_code="refused_address")
    counter("model_identity_changed_count").add(role="classifier", reason_code="digest_changed")
    counter("engine_lock_wait_ms").add(45_000)
    counter("export_failures_count").add(reason_code="export_unreachable")


def _run(
    data_dir: Path,
    thresholds: AlertThresholds,
    traffic: tuple[str, ...],
    *,
    spend: float | None = 0.1,
    run_id: str | None = None,
) -> tuple[AlertMonitor, tuple[AlertResult, ...], str]:
    monitor = AlertMonitor(WindowStore(data_dir), thresholds)
    monitor.start()
    for name in traffic:
        {"healthy": _healthy_traffic, "incident": _incident_traffic}[name]()
    rid = run_id or _run_id()
    with run_scope(rid):
        results = monitor.finish(rid, spend_fraction=spend)
    return monitor, results, rid


def _by_id(results: tuple[AlertResult, ...]) -> dict[str, AlertResult]:
    return {r.rule_id: r for r in results}


# --- the rows are S-31's data ---------------------------------------------------------------


def test_the_evaluated_rows_are_the_nine_s31_rows_and_the_absent_ones_are_listed() -> None:
    assert RULE_IDS == [
        "validator_failure_rate",
        "retry_rate",
        "refusal_rate",
        "classifier_unavailable",
        "egress_denials",
        "spend_fraction",
        "model_identity_changes",
        "lock_wait_seconds",
        "export_failures",
    ]
    assert [a[0] for a in absent_alerts()] == ["quarantined_jobs", "review_depth", "quota_paused"]
    assert all(reason for _, _, reason in absent_alerts())
    assert {r.key for r in alert_rules()}.isdisjoint({k for _, k, _ in absent_alerts()})


def test_thresholds_default_from_the_data_and_are_checked_against_each_domain() -> None:
    defaults = AlertThresholds.defaults()
    assert defaults.window_runs == 20
    assert defaults.values["alerts.validator_failure_rate"] == 0.05
    assert defaults.values["alerts.lock_wait_seconds"] == 30
    read = {"alerts.window_runs": 7, **defaults.values}
    assert AlertThresholds.from_reader(read.__getitem__).window_runs == 7
    assert AlertThresholds.from_reader(read.__getitem__).values == defaults.values
    with pytest.raises(ValueError, match="domain"):
        defaults.with_value("alerts.refusal_rate", 1.5)
    with pytest.raises(ValueError, match="integer"):
        defaults.with_value("alerts.egress_denials", 1.5)
    with pytest.raises(ValueError, match="finite"):
        defaults.with_value("alerts.spend_fraction", float("nan"))
    with pytest.raises(ValueError, match="window_runs"):
        AlertThresholds(0, dict(defaults.values))
    with pytest.raises(ValueError, match="exactly the nine"):
        AlertThresholds(20, {"alerts.retry_rate": 0.1})


# --- the observation is closed ---------------------------------------------------------------


def _observation(**changes: object) -> RunObservation:
    base: dict[str, object] = {
        "run_id": "r1",
        "typed_calls": {"interpret": 4},
        "validator_failures": 0,
        "retries": {},
        "classified": 2,
        "refusals": {},
        "classifier_unavailable": {},
        "egress_denials": {},
        "spend_fraction": 0.1,
        "model_identity_changes": 0,
        "lock_wait_seconds": 0.0,
        "export_failures": {},
    }
    base.update(changes)
    return RunObservation(**base)  # type: ignore[arg-type]


def test_an_observation_round_trips_and_refuses_anything_outside_its_closed_shape() -> None:
    observation = _observation(refusals={"dual_use": 1}, export_failures={"export_timeout": 2})
    assert (
        RunObservation.from_record(json.loads(json.dumps(observation.to_record()))) == observation
    )
    bad: list[dict[str, object]] = [
        {"run_id": "Not A Run"},
        {"refusals": {"made_up": 1}},  # a category outside the closed eight
        {"refusals": {"allow": 1}},  # allow is never a refusal
        {"export_failures": {"free text": 1}},
        {"typed_calls": {"Request Text": 1}},  # a name that is not a short snake_case step
        {"typed_calls": {"a" * 65: 1}},
        {"typed_calls": {"interpret": -1}},
        {"validator_failures": True},
        {"spend_fraction": float("inf")},
        {"lock_wait_seconds": -0.1},
    ]
    for changes in bad:
        with pytest.raises(ValueError):
            _observation(**changes)
    record = observation.to_record()
    extra = {**record, "extra_field": "x"}
    missing = {k: v for k, v in record.items() if k != "classified"}
    other_schema = {**record, "schema": "other/1"}
    for broken in (extra, missing, other_schema):
        with pytest.raises(ValueError, match="closed keys"):
            RunObservation.from_record(broken)
    with pytest.raises(ValueError, match="object"):
        RunObservation.from_record(["not", "an", "object"])


def test_the_record_holds_no_text_field() -> None:
    forbidden = set(json.loads(_registry_text())["forbidden_field_names"])
    assert not forbidden & set(_observation().to_record())


def _registry_text() -> str:
    from importlib.resources import files

    return files("martes.obs.schema").joinpath("m1_events.json").read_text(encoding="utf-8")


def test_an_observation_is_built_from_the_run_s_counter_deltas_only() -> None:
    before = counters_snapshot()
    _healthy_traffic()
    _incident_traffic()
    observation = observation_from_counters(
        "r1", counters_delta(before, counters_snapshot()), spend_fraction=0.4
    )
    assert observation.typed_calls == {"interpret": 6, "write_up": 4}  # embed rows are not typed
    assert observation.validator_failures == 2  # the final failure plus the attempt failure
    assert observation.retries == {"interpret": 1}  # admitted attempts only
    assert observation.classified == 6
    assert observation.refusals == {"dual_use": 1}
    # S-86: the count is carried per cause; the raw add above carried no cause, so it lands in
    # the catch-all bucket and the total is exact.
    assert observation.classifier_unavailable == {"other": 1}
    assert observation.egress_denials == {"daemon": 1}
    assert observation.model_identity_changes == 1
    assert observation.lock_wait_seconds == pytest.approx(45.1)
    assert observation.export_failures == {"export_unreachable": 1}
    assert observation.spend_fraction == 0.4
    # Counters from before the run are never read as this run's.
    again = observation_from_counters(
        "r2", counters_delta(counters_snapshot(), counters_snapshot())
    )
    assert again.typed_calls == {} and again.validator_failures == 0 and again.classified == 0


# --- the window store ------------------------------------------------------------------------


def test_the_store_is_private_bounded_and_ordered(data_dir: Path) -> None:
    store = WindowStore(data_dir, max_runs=3)
    for n in range(5):
        store.append(_observation(run_id=f"r{n}"))
    assert [o.run_id for o in store.recent(10)] == ["r2", "r3", "r4"]
    assert [o.run_id for o in store.recent(2)] == ["r3", "r4"]
    assert store.recent(0) == []
    directory = store.path.parent
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(directory.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert not [p for p in directory.iterdir() if p.name.startswith(".window-")]
    assert store.path.read_bytes().isascii()


def test_the_store_refuses_a_symbolic_link_and_a_bad_record_and_repairs_nothing(
    data_dir: Path, tmp_path: Path
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (data_dir / "obs").symlink_to(elsewhere)
    with pytest.raises(AlertStoreError) as linked:
        WindowStore(data_dir).append(_observation())
    assert linked.value.reason_code == "store_path_is_symlink"
    assert list(elsewhere.iterdir()) == []

    (data_dir / "obs").unlink()
    store = WindowStore(data_dir)
    store.append(_observation())
    original = store.path.read_bytes()
    store.path.write_bytes(original + b'{"run_id": "free text"}\n')
    with pytest.raises(AlertStoreError) as bad:
        store.recent(5)
    assert bad.value.reason_code == "record_invalid"
    assert store.path.read_bytes() == original + b'{"run_id": "free text"}\n'

    store.path.unlink()
    store.path.symlink_to(tmp_path / "target")
    with pytest.raises(AlertStoreError):
        store.recent(1)
    with pytest.raises(AlertStoreError):
        store.append(_observation())
    assert not (tmp_path / "target").exists()


def test_a_missing_data_directory_is_a_named_error(tmp_path: Path) -> None:
    with pytest.raises(AlertStoreError) as missing:
        WindowStore(tmp_path / "absent").append(_observation())
    assert missing.value.reason_code == "data_dir_missing"
    assert WindowStore(tmp_path / "absent").recent(3) == []


# --- evaluation ------------------------------------------------------------------------------


def test_a_healthy_window_crosses_nothing_at_the_defaults(
    data_dir: Path, capture: _Capture
) -> None:
    _, results, _ = _run(data_dir, AlertThresholds.defaults(), ("healthy",))
    assert [r.status for r in results] == ["ok"] * 9
    by_id = _by_id(results)
    assert by_id["validator_failure_rate"].observed == 0.0
    assert by_id["spend_fraction"].observed == 0.1
    assert capture.lines == []


def test_a_rate_with_a_zero_denominator_is_not_evaluated_and_never_crosses(
    data_dir: Path, capture: _Capture
) -> None:
    thresholds = AlertThresholds.defaults()
    zero = {k: 0 for k in thresholds.values}
    forced = AlertThresholds(thresholds.window_runs, zero)
    _, results, _ = _run(data_dir, forced, (), spend=None)  # a run with no typed call, no request
    by_id = _by_id(results)
    for rule_id in ("validator_failure_rate", "retry_rate", "refusal_rate", "spend_fraction"):
        assert by_id[rule_id].status == "not_evaluated", rule_id
        assert by_id[rule_id].observed is None
    emitted = {r["reason_code"] for r in capture.records()}
    assert not {"validator_failure_rate", "retry_rate"} & emitted
    assert not any(str(code).startswith("refusal_rate") for code in emitted)


def test_the_comparison_is_at_least_the_threshold() -> None:
    observations = [_observation(validator_failures=1, typed_calls={"interpret": 20})]
    at = AlertThresholds.defaults().with_value("alerts.validator_failure_rate", 0.05)
    over = AlertThresholds.defaults().with_value("alerts.validator_failure_rate", 0.0501)
    assert _by_id(evaluate_window(observations, at))["validator_failure_rate"].status == "crossed"
    assert _by_id(evaluate_window(observations, over))["validator_failure_rate"].status == "ok"


def test_an_empty_window_evaluates_nothing() -> None:
    assert {r.status for r in evaluate_window([], AlertThresholds.defaults())} == {"not_evaluated"}


def test_the_window_is_the_last_window_runs_runs() -> None:
    thresholds = AlertThresholds(2, dict(AlertThresholds.defaults().values))
    old = _observation(run_id="old", classifier_unavailable={"other": 5})
    quiet = [_observation(run_id=f"q{n}") for n in range(2)]
    results = _by_id(evaluate_window([old, *quiet], thresholds))
    assert results["classifier_unavailable"].status == "ok"
    assert results["classifier_unavailable"].window_observed == 2
    assert _by_id(evaluate_window([old, quiet[0]], thresholds))[
        "classifier_unavailable"
    ].status == ("crossed")


def test_aggregations_follow_the_s31_rows() -> None:
    thresholds = AlertThresholds.defaults()
    runs = [
        _observation(
            run_id="a",
            typed_calls={"interpret": 10, "write_up": 10},
            retries={"interpret": 1},
            validator_failures=1,
            lock_wait_seconds=12.0,
            spend_fraction=0.9,
            classified=10,
            refusals={"private_data": 1},
        ),
        _observation(
            run_id="b",
            typed_calls={"interpret": 10, "write_up": 10},
            retries={"interpret": 1},
            validator_failures=1,
            lock_wait_seconds=3.0,
            spend_fraction=0.2,
            classified=10,
            refusals={"private_data": 1},
        ),
    ]
    results = _by_id(evaluate_window(runs, thresholds))
    assert results["validator_failure_rate"].observed == pytest.approx(2 / 40)  # sum over sum
    assert results["retry_rate"].observed == pytest.approx(2 / 20)  # per step: interpret
    assert results["retry_rate"].crossed == ("interpret",)  # any step crosses; write_up is 0
    assert results["refusal_rate"].observed == pytest.approx(2 / 20)
    assert results["refusal_rate"].crossed == ("private_data",)  # the category is named
    assert results["lock_wait_seconds"].observed == 12.0  # the maximum, not an average
    assert results["spend_fraction"].observed == 0.2  # the latest run, not summed


# --- DoD 8: a forced crossing of each M1 alert, offline --------------------------------------


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_forced_crossing_of_each_alert_emits_the_event_and_reaches_the_summary(
    rule_id: str, data_dir: Path, capture: _Capture
) -> None:
    rule = next(r for r in alert_rules() if r.id == rule_id)
    thresholds = AlertThresholds.defaults().with_value(rule.key, 0)  # the S-31 method: key = 0
    crossings = counter("alert_threshold_crossed_count")
    before = crossings.value(alert_key=rule.key)
    monitor, results, rid = _run(data_dir, thresholds, ("healthy",))

    result = _by_id(results)[rule_id]
    assert result.status == "crossed", result
    assert result.threshold == 0
    lines = capture.records()
    named = [r for r in lines if r["event"] == "alert_threshold_crossed"]
    assert named, "the crossing emitted no alert_threshold_crossed line"
    for line in named:
        assert line["level"] == "warning"
        assert line["run_id"] == rid
        assert set(line) == {"ts", "level", "component", "event", "schema", "run_id", "reason_code"}
        assert line["reason_code"] in ALERT_REASON_CODES
        assert m1_event_issues(line) == []
    expected = (
        {f"refusal_rate_{c}" for c in m1_vocabulary("refusing_category")}
        if rule_id == "refusal_rate"
        else {rule.key.removeprefix("alerts.")}
    )
    assert {line["reason_code"] for line in named} == expected
    assert crossings.value(alert_key=rule.key) - before == len(named)
    # Every other row stayed at its default and did not cross on healthy traffic.
    assert {r.rule_id for r in results if r.status == "crossed"} == {rule_id}

    # The doctor summary carries the crossing and every absent row.
    rows = monitor.summary()[1]
    crossed_rows = [row for row in rows if row["status"] in ("crossed", "failing")]
    assert [row["alert_key"] for row in crossed_rows] == [rule.key]
    assert {row["alert_key"] for row in rows if row["status"] == "absent"} == {
        k for _, k, _ in absent_alerts()
    }
    assert len(rows) == 9 + 3


def test_every_alert_is_evaluated_on_real_incident_traffic_at_the_defaults(
    data_dir: Path, capture: _Capture
) -> None:
    _, results, rid = _run(data_dir, AlertThresholds.defaults(), ("healthy", "incident"), spend=0.9)
    crossed = {r.rule_id for r in results if r.status == "crossed"}
    assert crossed == set(RULE_IDS)  # all nine, at the defaults
    lines = capture.records()
    codes = {r["reason_code"] for r in lines if r["event"] == "alert_threshold_crossed"}
    assert codes == {
        "validator_failure_rate",
        "retry_rate",
        "refusal_rate_dual_use",
        "classifier_unavailable",
        "egress_denials",
        "spend_fraction",
        "model_identity_changes",
        "lock_wait_seconds",
        "export_failures",
    }
    assert all(r["run_id"] == rid for r in lines)


def test_a_failing_export_raises_export_failing_and_the_doctor_reads_failing(
    data_dir: Path, capture: _Capture
) -> None:
    before = series_total(counters_snapshot(), "export_failing_count")
    monitor, results, _ = _run(data_dir, AlertThresholds.defaults(), ("healthy", "incident"))
    assert _by_id(results)["export_failures"].crossed == ("export_unreachable",)
    failing = [r for r in capture.records() if r["event"] == "export_failing"]
    assert [(r["level"], r["reason_code"]) for r in failing] == [("warning", "export_unreachable")]
    assert series_total(counters_snapshot(), "export_failing_count") - before == 1
    row = next(r for r in monitor.summary()[1] if r["alert_key"] == "alerts.export_failures")
    assert row["status"] == "failing"
    assert row["crossed"] == "export_unreachable"


def test_a_forced_export_crossing_with_no_failed_export_raises_no_export_failing(
    data_dir: Path, capture: _Capture
) -> None:
    thresholds = AlertThresholds.defaults().with_value("alerts.export_failures", 0)
    monitor, _, _ = _run(data_dir, thresholds, ("healthy",))
    events = [r["event"] for r in capture.records()]
    assert events == ["alert_threshold_crossed"]
    row = next(r for r in monitor.summary()[1] if r["alert_key"] == "alerts.export_failures")
    assert row["status"] == "crossed"  # forced; no failure to call "failing"


def test_the_window_spans_runs_through_the_store(data_dir: Path, capture: _Capture) -> None:
    thresholds = AlertThresholds(3, dict(AlertThresholds.defaults().values))
    _run(data_dir, thresholds, ("healthy", "incident"))  # run 1 has the incidents
    capture.lines.clear()
    _, results, _ = _run(data_dir, thresholds, ("healthy",))  # run 2 is clean but in the window
    assert _by_id(results)["classifier_unavailable"].status == "crossed"
    assert {r["reason_code"] for r in capture.records()} >= {"classifier_unavailable"}
    for _ in range(3):
        _run(data_dir, thresholds, ("healthy",))  # run 1 leaves a window of 3
    capture.lines.clear()
    _, results, _ = _run(data_dir, thresholds, ("healthy",))
    assert all(r.status == "ok" for r in results)
    assert capture.lines == []


# --- evaluation never fails a run -------------------------------------------------------------


def test_a_store_fault_is_named_once_and_never_raised(
    data_dir: Path, capture: _Capture, tmp_path: Path
) -> None:
    store = WindowStore(data_dir)
    store.append(_observation())
    store.path.write_bytes(b"not json\n")
    monitor = AlertMonitor(store, AlertThresholds.defaults())
    monitor.start()
    with run_scope(_run_id()):
        results = monitor.finish("r9")
    assert results == ()
    (line,) = capture.records()
    assert line["event"] == "alert_evaluation_failed"
    assert line["level"] == "error"
    assert line["reason_code"] == "record_invalid"
    assert line["error_type"] == "AlertStoreError"
    assert store.path.read_bytes() == b"not json\n"  # nothing repaired


def test_a_bad_run_id_is_named_not_raised(data_dir: Path, capture: _Capture) -> None:
    monitor = AlertMonitor(WindowStore(data_dir), AlertThresholds.defaults())
    monitor.start()
    assert monitor.finish("Not A Run Id") == ()
    (line,) = capture.records()
    assert (line["event"], line["reason_code"]) == (
        "alert_evaluation_failed",
        "observation_invalid",
    )


# --- the summary is flat and closed -----------------------------------------------------------


def test_summary_rows_are_flat_scalars_with_snake_case_keys(data_dir: Path) -> None:
    monitor, results, _ = _run(data_dir, AlertThresholds.defaults(), ("healthy",))
    rows = alert_summary_rows(results, AlertThresholds.defaults())
    assert len(rows) == 12
    for row in rows:
        assert all(
            k == k.lower() and " " not in k and isinstance(v, str | int | float | bool | type(None))
            for k, v in row.items()
        )
        assert "\n" not in "".join(str(v) for v in row.values())
    assert monitor.summary()[0][0].window_observed == 1
    assert os.path.isfile(WindowStore(data_dir).path)


def test_the_export_row_names_the_most_frequent_reason_and_the_specific_one_on_a_tie() -> None:
    thresholds = AlertThresholds.defaults()
    assert set(
        alerts_module._EXPORT_REASON_SPECIFICITY
    ) == set(  # the tie-break covers every reason
        m1_vocabulary("export_failure_reason")
    )
    tie = [_observation(export_failures={"export_unreachable": 1, "export_rejected": 1})]
    (result,) = [r for r in evaluate_window(tie, thresholds) if r.rule_id == "export_failures"]
    assert result.crossed == ("export_rejected",)
    assert result.observed == 2.0
    many = [_observation(export_failures={"export_unreachable": 3, "export_rejected": 1})]
    (result,) = [r for r in evaluate_window(many, thresholds) if r.rule_id == "export_failures"]
    assert result.crossed == ("export_unreachable",)
