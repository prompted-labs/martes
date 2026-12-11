"""C-23 alert evaluation (design T-8 "Alerts"; F-38).

The M1 alert set is pinned as data (``obs/schema/m1_alerts.json``): nine rows, each with a key,
a default, the comparison, the window and the aggregation; three rows are absent at M1 and are
listed with their reasons, never stubbed. This module evaluates those rows.

**What is evaluated.** One ``RunObservation`` per run holds the closed, numeric facts the rows
read (typed calls per step, validator failures, retries, refusals per category, egress denials
per zone, and so on). ``observation_from_counters`` builds it from the run's counter deltas
(``martes.obs.counters``); nothing in it is request-derived. ``WindowStore`` keeps the last runs
under ``<data_dir>/obs/alerts/`` (0700 directory, 0600 file, no symbolic link followed), and
``evaluate_window`` evaluates every row over the last ``alerts.window_runs`` runs, the window
ending at the run just finished. A row crosses when its window value is **at least** its
threshold; a rate whose denominator is zero is not evaluated and never crosses.

**What is emitted.** A crossing emits ``alert_threshold_crossed`` and counts
``alert_threshold_crossed_count{alert_key}``. The ``alerts.export_failures`` row, when failed
export signals are in the window, also emits ``export_failing`` (F-38). ``martes.log/1`` is
closed, so a line carries only the admitted fields: for ``alert_threshold_crossed`` the alert is
the line's ``reason_code`` (``martes.obs.records.ALERT_REASON_CODES``), and the observed value,
threshold and window go to the summary (``alert_summary_rows``, which ``doctor`` prints) and never
to the line. No emitted field is request-derived.

**What never happens.** Evaluation never fails a run. ``AlertMonitor.finish`` catches a failure of
its own store, names it with one error line (``alert_evaluation_failed``) and returns no results;
the data on disk is never repaired silently.
"""

from __future__ import annotations

import json
import math
import os
import stat
import tempfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import Any, Final, Literal

from martes.obs.context import RUN_ID_PATTERN, is_snake_case
from martes.obs.counters import (
    CountersSnapshot,
    counters_delta,
    counters_snapshot,
    m1_counter,
    m1_vocabulary,
    series_by,
    series_total,
)
from martes.obs.log import MartesLogger, get_logger
from martes.obs.records import ALERT_CATEGORY_ALERT, ALERT_EVENT, ALERT_REASON_PREFIX
from martes.obs.schema import parse_json_strict

__all__ = [
    "ABSENT_REASON_FIELD",
    "AlertMonitor",
    "AlertResult",
    "AlertRule",
    "AlertStoreError",
    "AlertThresholds",
    "RunObservation",
    "WindowStore",
    "absent_alerts",
    "alert_rules",
    "alert_summary_rows",
    "emit_alerts",
    "evaluate_window",
    "observation_from_counters",
]

Status = Literal["ok", "crossed", "not_evaluated"]
Scalar = str | int | float | bool | None

EXPORT_FAILING_EVENT: Final = "export_failing"
EVALUATION_FAILED_EVENT: Final = "alert_evaluation_failed"
RECORD_SCHEMA: Final = "martes.alert_observation/1"
MAX_RETAINED_RUNS: Final = 1000
ABSENT_REASON_FIELD: Final = "reason"
_STORE_DIR: Final = Path("obs") / "alerts"
_STORE_FILE: Final = "window.jsonl"
_DIR_MODE: Final = 0o700
_FILE_MODE: Final = 0o600
_MAX_LINE_BYTES: Final = 64 * 1024
_MAX_GROUP_NAME: Final = 64
_TYPED_OUTPUT_MODES: Final = ("tool", "prompted")
_EXPORT_REASON_SPECIFICITY: Final = ("export_unreachable", "export_timeout", "export_rejected")
_log = get_logger("martes.obs.alerts")


class AlertStoreError(RuntimeError):
    """The window store cannot be read or written safely (a named failure, never repaired)."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


# --- the rows (m1_alerts.json) --------------------------------------------------------------


@dataclass(frozen=True)
class AlertRule:
    """One evaluated row: its id, site key, default and the domain of its threshold."""

    id: str
    key: str
    default: float
    minimum: float
    maximum: float | None
    integer: bool

    def check(self, value: object) -> float:
        """The threshold ``value`` as a float, or ``ValueError`` if it is outside the domain."""
        if (
            isinstance(value, bool)
            or not isinstance(value, int | float)
            or not math.isfinite(value)
        ):
            raise ValueError(f"{self.key}: not a finite number")
        if self.integer and not float(value).is_integer():
            raise ValueError(f"{self.key}: not an integer")
        if value < self.minimum or (self.maximum is not None and value > self.maximum):
            raise ValueError(f"{self.key}: outside its domain")
        return float(value)


@lru_cache(maxsize=1)
def _document() -> Mapping[str, Any]:
    text = files("martes.obs.schema").joinpath("m1_alerts.json").read_text(encoding="utf-8")
    document: Mapping[str, Any] = parse_json_strict(text)
    return document


@lru_cache(maxsize=1)
def alert_rules() -> tuple[AlertRule, ...]:
    """The nine M1 rows, in the order of ``m1_alerts.json``."""
    rules = []
    for row in _document()["alerts"]:
        if row["absent"]:
            continue
        domain = row["domain"]
        rules.append(
            AlertRule(
                id=row["id"],
                key=row["key"],
                default=float(row["default"]),
                minimum=float(domain.get("minimum", 0)),
                maximum=None if "maximum" not in domain else float(domain["maximum"]),
                integer=domain["type"] == "integer",
            )
        )
    return tuple(rules)


def absent_alerts() -> tuple[tuple[str, str, str], ...]:
    """``(id, key, reason)`` of each row absent at M1 (not evaluated, not stubbed)."""
    return tuple((r["id"], r["key"], r["reason"]) for r in _document()["absent"])


def _window_key() -> tuple[str, int]:
    window = _document()["window"]
    return str(window["key"]), int(window["default"])


@dataclass(frozen=True)
class AlertThresholds:
    """The site's thresholds (``alerts.*``) and the window length (``alerts.window_runs``)."""

    window_runs: int
    values: Mapping[str, float]

    def __post_init__(self) -> None:
        if isinstance(self.window_runs, bool) or self.window_runs < 1:
            raise ValueError("alerts.window_runs must be at least 1")
        known = {rule.key: rule for rule in alert_rules()}
        if set(self.values) != set(known):
            raise ValueError("thresholds must name exactly the nine M1 alert keys")
        for key, value in self.values.items():
            known[key].check(value)

    @classmethod
    def defaults(cls) -> AlertThresholds:
        return cls(_window_key()[1], {r.key: r.default for r in alert_rules()})

    @classmethod
    def from_reader(cls, read: Callable[[str], float]) -> AlertThresholds:
        """Thresholds read through ``read(key)`` (for example ``Snapshot.real``)."""
        window_key = _window_key()[0]
        return cls(int(read(window_key)), {r.key: r.check(read(r.key)) for r in alert_rules()})

    def with_value(self, key: str, value: float) -> AlertThresholds:
        """A copy with one threshold changed (the forced-crossing method sets a key to 0)."""
        return AlertThresholds(self.window_runs, {**self.values, key: value})


# --- one run's observation ------------------------------------------------------------------


def _count(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{what}: not a non-negative integer")
    return value


def _real(value: object, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise ValueError(f"{what}: not a finite number")
    if value < 0:
        raise ValueError(f"{what}: negative")
    return float(value)


def _group(value: object, what: str, allowed: Iterable[str] | None) -> dict[str, int]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{what}: not a mapping")
    allowed_set = None if allowed is None else set(allowed)
    grouped: dict[str, int] = {}
    for name, count in value.items():
        if not isinstance(name, str) or len(name) > _MAX_GROUP_NAME or not is_snake_case(name):
            raise ValueError(f"{what}: a group name is not a short snake_case name")
        if allowed_set is not None and name not in allowed_set:
            raise ValueError(f"{what}: a group name is outside its closed vocabulary")
        grouped[name] = _count(count, what)
    return grouped


def _causes(value: object) -> dict[str, int]:
    """The classifier-unavailable count as a map of cause to count.

    A bare count is the **unattributed** bucket ``other``: the count was real, the cause was never
    known. That is the shape a pre-change stored record holds (the design record's
    data-compat rule; F-new14), and it is also what a caller that knows only the total means.
    """
    if isinstance(value, bool):
        raise ValueError("classifier_unavailable: not a count")
    if isinstance(value, int):
        if value < 0:
            raise ValueError("classifier_unavailable: negative")
        return {"other": value}
    return _group(
        value,
        "classifier_unavailable",
        m1_vocabulary("classifier_unavailable_cause"),
    )


@dataclass(frozen=True)
class RunObservation:
    """The closed numeric facts one run contributes to the alert window.

    ``typed_calls`` and ``retries`` are keyed by step (the role of a typed model call: M1 has
    one typed step per role). ``classified`` counts the requests the policy gate judged, which
    are the classified outcomes plus the layer-1 refusals. ``spend_fraction`` is the run's spend
    as a fraction of the configured cap, or ``None`` when the run has no spend figure.

    ``classifier_unavailable`` is keyed by the closed cause (``classifier_unavailable_cause``):
    a request the classifier could not judge is one cause, and the map keeps which. ``other`` is
    the catch-all -- the cause the map did not name, and the bucket for a count whose cause was
    never known (a record written before the cause was carried). The alert row still reads the
    **sum** over the window, so the row's aggregation is unchanged (the design record: the
    per-cause doctor breakdown is not taken; ``m1_alerts.json`` is inspect, no write).
    """

    run_id: str
    typed_calls: Mapping[str, int]
    validator_failures: int
    retries: Mapping[str, int]
    classified: int
    refusals: Mapping[str, int]
    classifier_unavailable: Mapping[str, int]
    egress_denials: Mapping[str, int]
    spend_fraction: float | None
    model_identity_changes: int
    lock_wait_seconds: float
    export_failures: Mapping[str, int]

    def __post_init__(self) -> None:
        if RUN_ID_PATTERN.fullmatch(self.run_id) is None:
            raise ValueError("run_id: not a run id")
        object.__setattr__(self, "typed_calls", _group(self.typed_calls, "typed_calls", None))
        object.__setattr__(self, "retries", _group(self.retries, "retries", None))
        object.__setattr__(
            self,
            "refusals",
            _group(self.refusals, "refusals", m1_vocabulary("refusing_category")),
        )
        object.__setattr__(self, "classifier_unavailable", _causes(self.classifier_unavailable))
        object.__setattr__(
            self, "egress_denials", _group(self.egress_denials, "egress_denials", None)
        )
        object.__setattr__(
            self,
            "export_failures",
            _group(self.export_failures, "export_failures", m1_vocabulary("export_failure_reason")),
        )
        for name in ("validator_failures", "classified"):
            _count(getattr(self, name), name)
        _count(self.model_identity_changes, "model_identity_changes")
        _real(self.lock_wait_seconds, "lock_wait_seconds")
        if self.spend_fraction is not None:
            _real(self.spend_fraction, "spend_fraction")

    def to_record(self) -> dict[str, Any]:
        """The JSON object stored for this run (closed keys, numbers and snake_case names only)."""
        return {
            "schema": RECORD_SCHEMA,
            "run_id": self.run_id,
            "typed_calls": dict(sorted(self.typed_calls.items())),
            "validator_failures": self.validator_failures,
            "retries": dict(sorted(self.retries.items())),
            "classified": self.classified,
            "refusals": dict(sorted(self.refusals.items())),
            "classifier_unavailable": dict(sorted(self.classifier_unavailable.items())),
            "egress_denials": dict(sorted(self.egress_denials.items())),
            "spend_fraction": self.spend_fraction,
            "model_identity_changes": self.model_identity_changes,
            "lock_wait_seconds": self.lock_wait_seconds,
            "export_failures": dict(sorted(self.export_failures.items())),
        }

    @classmethod
    def from_record(cls, record: object) -> RunObservation:
        """Parse a stored object; any missing, extra or out-of-domain key is ``ValueError``.

        A pre-change record -- one written before ``classifier_unavailable`` carried its cause --
        holds a bare count there. It is read as the unattributed bucket ``other``: the count was
        real, the cause was never known (the design record's data-compat rule; F-new14).
        """
        if not isinstance(record, Mapping):
            raise ValueError("a record is an object")
        fields = set(cls.__dataclass_fields__) | {"schema"}
        if set(record) != fields or record.get("schema") != RECORD_SCHEMA:
            raise ValueError("a record has exactly the closed keys")
        return cls(**{k: v for k, v in record.items() if k != "schema"})


def _classifier_unavailable_causes(delta: CountersSnapshot) -> dict[str, int]:
    """The run's classifier-unavailable count per cause.

    The counter's ``cause`` label is closed and always present, so every series is attributed.
    A series added without the label (nothing in the product does that) would be unattributed;
    it is carried in ``other`` -- the catch-all -- so the stored total is always exactly the
    counter's total, never a silent undercount.
    """
    causes = series_by(delta, "classifier_unavailable_count", "cause")
    total = series_total(delta, "classifier_unavailable_count")
    unattributed = total - sum(causes.values())
    if unattributed > 0:
        causes["other"] = causes.get("other", 0) + unattributed
    return causes


def observation_from_counters(
    run_id: str, delta: CountersSnapshot, *, spend_fraction: float | None = None
) -> RunObservation:
    """One run's observation from its counter deltas (``counters_delta`` of two snapshots).

    The sources: ``llm_ledger_rows_count`` (a typed call is a ledger row in a typed output mode),
    ``llm_typed_output_failed_count`` and ``llm_output_attempt_failed_count`` (validator
    failures; admitted attempts are the retries), the registry counters
    ``policy_classified_count``, ``policy_layer1_count`` and ``policy_refused_count``,
    ``classifier_unavailable_count`` (per cause), ``egress_denied_count``,
    ``model_identity_changed_count``, ``engine_lock_wait_ms`` and ``export_failures_count``.
    """
    typed: dict[str, int] = {}
    for mode in _TYPED_OUTPUT_MODES:
        for step, n in series_by(delta, "llm_ledger_rows_count", "role", output_mode=mode).items():
            typed[step] = typed.get(step, 0) + n
    return RunObservation(
        run_id=run_id,
        typed_calls=typed,
        validator_failures=series_total(delta, "llm_typed_output_failed_count")
        + series_total(delta, "llm_output_attempt_failed_count"),
        retries=series_by(delta, "llm_output_attempt_failed_count", "role", admitted=True),
        classified=series_total(delta, "policy_classified_count")
        + series_total(delta, "policy_layer1_count", outcome="refuse"),
        refusals=series_by(delta, "policy_refused_count", "category"),
        classifier_unavailable=_classifier_unavailable_causes(delta),
        egress_denials=series_by(delta, "egress_denied_count", "zone"),
        spend_fraction=spend_fraction,
        model_identity_changes=series_total(delta, "model_identity_changed_count"),
        lock_wait_seconds=series_total(delta, "engine_lock_wait_ms") / 1000.0,
        export_failures=series_by(delta, "export_failures_count", "reason_code"),
    )


# --- the window store -----------------------------------------------------------------------


class WindowStore:
    """The last runs' observations, one JSON line each, under ``<data_dir>/obs/alerts/``."""

    def __init__(self, data_dir: Path, *, max_runs: int = MAX_RETAINED_RUNS) -> None:
        if max_runs < 1:
            raise ValueError("max_runs must be at least 1")
        self._data_dir = data_dir
        self._max_runs = max_runs

    @property
    def path(self) -> Path:
        return self._data_dir / _STORE_DIR / _STORE_FILE

    def _ensure_directory(self) -> Path:
        if not self._data_dir.is_dir():
            raise AlertStoreError("data_dir_missing")
        current = self._data_dir
        for part in _STORE_DIR.parts:
            current = current / part
            if current.is_symlink():
                raise AlertStoreError("store_path_is_symlink")
            current.mkdir(mode=_DIR_MODE, exist_ok=True)
            if not current.is_dir():
                raise AlertStoreError("store_path_not_directory")
            os.chmod(current, _DIR_MODE)
        return current

    def _read_lines(self) -> list[bytes]:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise AlertStoreError("store_unreadable") from exc
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise AlertStoreError("store_not_a_file")
            return [line for line in handle.read().split(b"\n") if line]

    def recent(self, count: int) -> list[RunObservation]:
        """The last ``count`` stored observations, oldest first. A bad line is an error."""
        if count < 1:
            return []
        observations = []
        for line in self._read_lines()[-count:]:
            if len(line) > _MAX_LINE_BYTES:
                raise AlertStoreError("record_too_large")
            try:
                observations.append(RunObservation.from_record(parse_json_strict(line.decode())))
            except (ValueError, TypeError, UnicodeDecodeError) as exc:
                raise AlertStoreError("record_invalid") from exc
        return observations

    def append(self, observation: RunObservation) -> None:
        """Append one observation (0600); older runs beyond ``max_runs`` are dropped."""
        directory = self._ensure_directory()
        line = json.dumps(observation.to_record(), separators=(",", ":"), allow_nan=False)
        existing = self._read_lines()
        if len(existing) + 1 <= self._max_runs:
            try:
                fd = os.open(
                    self.path,
                    os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW,
                    _FILE_MODE,
                )
            except OSError as exc:
                raise AlertStoreError("store_unwritable") from exc
            with os.fdopen(fd, "wb") as handle:
                os.fchmod(handle.fileno(), _FILE_MODE)
                handle.write(line.encode("ascii") + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            return
        keep = self._max_runs - 1
        kept = [*(existing[-keep:] if keep else []), line.encode("ascii")]
        tmp_fd, tmp_name = tempfile.mkstemp(dir=directory, prefix=".window-")
        try:
            with os.fdopen(tmp_fd, "wb") as handle:
                os.fchmod(handle.fileno(), _FILE_MODE)
                handle.write(b"\n".join(kept) + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
        except OSError as exc:
            Path(tmp_name).unlink(missing_ok=True)
            raise AlertStoreError("store_unwritable") from exc


# --- evaluation -----------------------------------------------------------------------------


@dataclass(frozen=True)
class AlertResult:
    """One row's evaluation over a window.

    ``observed`` is the value compared with ``threshold`` (the largest group value for a
    per-group row), or ``None`` when the row was not evaluated. ``crossed`` names each group that
    crossed (a step, category, zone or export reason), or ``(None,)`` for a row without groups.
    """

    rule_id: str
    key: str
    status: Status
    observed: float | None
    threshold: float
    crossed: tuple[str | None, ...]
    window_observed: int


_Groups = dict[str | None, float]


def _rate(numerator: Mapping[str, int], denominator: Mapping[str, int]) -> _Groups:
    return {
        step: numerator.get(step, 0) / calls for step, calls in denominator.items() if calls > 0
    }


def _sum_by(
    window: Sequence[RunObservation], getter: Callable[[RunObservation], Mapping[str, int]]
) -> dict[str, int]:
    total: dict[str, int] = {}
    for run in window:
        for name, n in getter(run).items():
            total[name] = total.get(name, 0) + n
    return total


def _groups(rule_id: str, window: Sequence[RunObservation]) -> _Groups:
    """Each group's window value for one row. Empty means the row cannot be computed."""
    if rule_id == "validator_failure_rate":
        calls = sum(sum(run.typed_calls.values()) for run in window)
        failures = sum(run.validator_failures for run in window)
        return {None: failures / calls} if calls > 0 else {}
    if rule_id == "retry_rate":
        return _rate(_sum_by(window, lambda r: r.retries), _sum_by(window, lambda r: r.typed_calls))
    if rule_id == "refusal_rate":
        classified = sum(run.classified for run in window)
        if classified == 0:
            return {}
        refused = _sum_by(window, lambda r: r.refusals)
        return {c: refused.get(c, 0) / classified for c in m1_vocabulary("refusing_category")}
    if rule_id == "classifier_unavailable":
        # One group, as before: the row's aggregation is "sum over the window" (m1_alerts.json is
        # inspect, no write), so the summary row's ``crossed`` names no cause (F-new13 (iii)).
        return {None: float(sum(sum(run.classifier_unavailable.values()) for run in window))}
    if rule_id == "egress_denials":
        zones = _sum_by(window, lambda r: r.egress_denials)
        return {z: float(n) for z, n in zones.items()} or {None: 0.0}
    if rule_id == "spend_fraction":
        latest = window[-1].spend_fraction
        return {} if latest is None else {None: latest}
    if rule_id == "model_identity_changes":
        return {None: float(sum(run.model_identity_changes for run in window))}
    if rule_id == "lock_wait_seconds":
        return {None: max(run.lock_wait_seconds for run in window)}
    if rule_id == "export_failures":
        reasons = _sum_by(window, lambda r: r.export_failures)
        total = float(sum(reasons.values()))
        if total == 0:
            return {None: 0.0}
        # The most frequent reason names the failure; on a tie the more specific reason wins (the
        # SDK's own "rejected" or "timeout" record beats the generic retry warning's "unreachable").
        dominant = max(
            reasons, key=lambda name: (reasons[name], _EXPORT_REASON_SPECIFICITY.index(name))
        )
        return {dominant: total}
    raise LookupError(f"no evaluation for alert {rule_id!r}")


def evaluate_window(
    observations: Sequence[RunObservation], thresholds: AlertThresholds
) -> tuple[AlertResult, ...]:
    """Evaluate every M1 row over the last ``window_runs`` observations (oldest first).

    The caller passes the history followed by the run just finished, so the window ends at that
    run. An empty window evaluates nothing.
    """
    window = list(observations[-thresholds.window_runs :])
    results = []
    for rule in alert_rules():
        threshold = thresholds.values[rule.key]
        groups = _groups(rule.id, window) if window else {}
        if not groups:
            results.append(
                AlertResult(rule.id, rule.key, "not_evaluated", None, threshold, (), len(window))
            )
            continue
        crossed = tuple(label for label, value in groups.items() if value >= threshold)
        results.append(
            AlertResult(
                rule.id,
                rule.key,
                "crossed" if crossed else "ok",
                max(groups.values()),
                threshold,
                crossed,
                len(window),
            )
        )
    return tuple(results)


# --- emission and the doctor summary ---------------------------------------------------------


def _reason_code(result: AlertResult, group: str | None) -> str:
    if result.rule_id == ALERT_CATEGORY_ALERT and group is not None:
        return f"{ALERT_CATEGORY_ALERT}_{group}"
    return result.key.removeprefix(ALERT_REASON_PREFIX)


def emit_alerts(results: Iterable[AlertResult], *, log: MartesLogger | None = None) -> int:
    """Emit one ``alert_threshold_crossed`` line per crossing (and ``export_failing``); return n.

    Lines carry only ``martes.log/1`` fields (see the module text). Counters carry the closed
    labels of the registry. Nothing here reads or writes request text.
    """
    log = log or _log
    crossings = m1_counter("alert_threshold_crossed_count")
    failing = m1_counter("export_failing_count")
    emitted = 0
    for result in results:
        if result.status != "crossed":
            continue
        for group in result.crossed:
            log.warning(ALERT_EVENT, reason_code=_reason_code(result, group))
            crossings.add(alert_key=result.key)
            emitted += 1
        if result.rule_id == "export_failures" and result.observed and result.crossed[0]:
            log.warning(EXPORT_FAILING_EVENT, reason_code=result.crossed[0])
            failing.add(reason_code=result.crossed[0])
    return emitted


def alert_summary_rows(
    results: Sequence[AlertResult], thresholds: AlertThresholds
) -> list[dict[str, Scalar]]:
    """One flat, closed row per alert for ``doctor`` (``martes.result/1`` ``fields``).

    Absent rows come last with ``status`` ``absent`` and their reason. The export row reads
    ``failing`` when it crossed with failed export signals in the window (F-38); a forced
    crossing with none reads ``crossed``.
    """
    rows: list[dict[str, Scalar]] = []
    for result in results:
        status: str = result.status
        if result.rule_id == "export_failures" and result.status == "crossed" and result.observed:
            status = "failing"
        rows.append(
            {
                "alert_key": result.key,
                "status": status,
                "observed": result.observed,
                "threshold": result.threshold,
                "window_runs": thresholds.window_runs,
                "window_observed": result.window_observed,
                "crossed": ",".join(sorted(g for g in result.crossed if g is not None)),
            }
        )
    for _alert_id, key, reason in absent_alerts():
        rows.append({"alert_key": key, "status": "absent", ABSENT_REASON_FIELD: reason})
    return rows


# --- the per-run entry point ----------------------------------------------------------------


class AlertMonitor:
    """Evaluates the alert set around one run: ``start()`` before it, ``finish()`` after it."""

    def __init__(
        self, store: WindowStore, thresholds: AlertThresholds, *, log: MartesLogger | None = None
    ) -> None:
        self._store = store
        self._thresholds = thresholds
        self._log = log or _log
        self._baseline: CountersSnapshot = {}

    def start(self) -> None:
        """Take the counter baseline the run's deltas are measured from."""
        self._baseline = counters_snapshot()

    def finish(
        self, run_id: str, *, spend_fraction: float | None = None
    ) -> tuple[AlertResult, ...]:
        """Evaluate the window ending at this run, emit the crossings and store the run.

        Never raises for a store or record fault: it emits ``alert_evaluation_failed`` (error,
        with the exception class and a closed ``reason_code``) and returns no results.
        """
        try:
            observation = observation_from_counters(
                run_id,
                counters_delta(self._baseline, counters_snapshot()),
                spend_fraction=spend_fraction,
            )
            history = self._store.recent(self._thresholds.window_runs - 1)
            results = evaluate_window([*history, observation], self._thresholds)
            emit_alerts(results, log=self._log)
            self._store.append(observation)
        except (AlertStoreError, ValueError) as exc:
            reason = exc.reason_code if isinstance(exc, AlertStoreError) else "observation_invalid"
            self._log.exception_event(EVALUATION_FAILED_EVENT, exc, reason_code=reason)
            return ()
        return results

    def summary(self) -> tuple[tuple[AlertResult, ...], list[dict[str, Scalar]]]:
        """The window as stored, evaluated and summarised, without a new run (for ``doctor``)."""
        results = evaluate_window(
            self._store.recent(self._thresholds.window_runs), self._thresholds
        )
        return results, alert_summary_rows(results, self._thresholds)
