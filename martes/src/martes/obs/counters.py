"""The martes counter helper (C-23; design T-8 "Cost signals" and the alert keys).

Counters are in-process, monotonic and labelled; run records, ``doctor`` and alert evaluation
read them through ``snapshot``. They are deliberately not OpenTelemetry instruments: the
export allowlist covers span attributes only, so a metric export would be an export channel
the allowlist does not fence (telemetry configure passes ``metrics=False``).

M1 additions, all built on the closed M1 registry ``obs/schema/m1_events.json``:

* ``m1_counter(name)`` -- one of the registry's counters. Its label names are exactly the
  registry's, and a label value outside a closed vocabulary is refused, so no counter can
  carry a request-derived value;
* ``alert_input_counter(name)`` -- the two inputs the alert set reads that no registry counter
  holds (a classifier-unavailable count and failed export signals); same closed rules;
* ``series_total`` / ``series_by`` / ``counters_delta`` -- how run records and alert
  evaluation read a snapshot (one run's deltas, never a live total).

M3 additions, built on the closed M3 registry ``obs/schema/m3_events.json``:

* ``m3_counter(name)`` -- one of the M3 registry's counters. Its label names are exactly the
  row's, and a label outside the row's closed shape is refused;
* ``m3_events()`` -- the M3 event rows, by ``log_event``. Empty at S-05: no M3 event is emitted
  yet, so the M3 emitter's step adds its rows and the admission set grows with them;
* ``m3_event_issues(record)`` -- the sink-side check of a record of an M3 event, beside
  ``m1_event_issues`` in ``martes.obs.records``;
* ``event_addenda_events()`` -- the event names the event-contract addenda registers;
* ``m3_counters()`` / ``m3_failure_rows()`` -- the M3 counter registry and its seventeen
  failure rows (``M3-F-1``..``M3-F-17``), the rows the admin guide tabulates;
* ``report_only_signals`` and its three signal readers -- the report-only signals of
  ``martes.ingest_result/2``, computed from the run's counter delta.

M4 additions, built on the closed M4 registry ``obs/schema/m4_events.json``:

* ``m4_counter(name)`` -- one of the six M4 counters, keyed by its counter name
  (``<name>_count``). A label value outside its closed set, or a missing label, is counted
  under ``other``; a label name outside the row's set raises ``LookupError``;
* ``m4_events()`` / ``m4_event_issues(record)`` -- the M4 log-event rows, and the sink-side
  check of a record of one (its own forbidden-name list and its own context fields);
* ``m4_counters()`` / ``m4_error_type_for_reason(reason_code)`` -- the M4 counter registry and
  the exception class each failure reason carries.

The registry readers (``m1_events``, ``M1Event``, ``FieldRule``) live here because both the
counters and ``martes.obs.records`` (the sink-side check) need them.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache, lru_cache
from importlib.resources import files
from typing import Any, Final

from martes.obs.context import is_snake_case
from martes.obs.schema import log_record_schema, parse_json_strict

__all__ = [
    "ALERT_INPUT_COUNTERS",
    "ClosedCounter",
    "Counter",
    "CountersSnapshot",
    "FieldRule",
    "LabelValue",
    "M1Event",
    "M3Counter",
    "M4Counter",
    "M4CounterSpec",
    "ReportOnlySignals",
    "alert_input_counter",
    "counter",
    "counters_delta",
    "counters_snapshot",
    "event_addenda_events",
    "m1_counter",
    "m1_events",
    "m1_forbidden_field_names",
    "m1_vocabulary",
    "m2_events",
    "m3_counter",
    "m3_counters",
    "m3_event_issues",
    "m3_events",
    "m3_failure_rows",
    "m4_counter",
    "m4_counters",
    "m4_error_type_for_reason",
    "m4_event_issues",
    "m4_events",
    "provenance_drop_fraction",
    "publish_abandoned_count",
    "publish_uncommitted_age_seconds",
    "report_only_signals",
    "series_by",
    "series_total",
]

LabelValue = str | int | bool
_Labels = tuple[tuple[str, LabelValue], ...]
CountersSnapshot = dict[str, dict[_Labels, int]]
_MAX_LABEL_TEXT: Final = 256


def _labels_key(labels: Mapping[str, LabelValue]) -> _Labels:
    items: list[tuple[str, LabelValue]] = []
    for key in sorted(labels):
        value = labels[key]
        if not is_snake_case(key):
            raise ValueError("counter label names must be snake_case")
        if not isinstance(value, str | int | bool):
            raise TypeError("counter label values must be str, int or bool")
        if isinstance(value, str) and len(value) > _MAX_LABEL_TEXT:
            raise ValueError("counter label values are short identifiers")
        items.append((key, value))
    return tuple(items)


class Counter:
    """A monotonic counter with labelled series."""

    def __init__(self, name: str) -> None:
        if not is_snake_case(name):
            raise ValueError("counter names must be snake_case")
        self._name = name
        self._lock = threading.Lock()
        self._series: dict[_Labels, int] = {}

    @property
    def name(self) -> str:
        return self._name

    def add(self, amount: int = 1, **labels: LabelValue) -> None:
        """Add a non-negative integer amount to the series named by ``labels``."""
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise ValueError("a counter only increases, by a non-negative integer")
        key = _labels_key(labels)
        with self._lock:
            self._series[key] = self._series.get(key, 0) + amount

    def value(self, **labels: LabelValue) -> int:
        """The current total of one series (0 if it was never incremented)."""
        key = _labels_key(labels)
        with self._lock:
            return self._series.get(key, 0)

    def total(self) -> int:
        """The sum over every series."""
        with self._lock:
            return sum(self._series.values())

    def snapshot(self) -> dict[_Labels, int]:
        with self._lock:
            return dict(self._series)


_registry_lock = threading.Lock()
_registry: dict[str, Counter] = {}


def counter(name: str) -> Counter:
    """The process-wide counter called ``name`` (created on first use)."""
    with _registry_lock:
        existing = _registry.get(name)
        if existing is None:
            existing = Counter(name)
            _registry[name] = existing
        return existing


def counters_snapshot() -> CountersSnapshot:
    """Every counter's series, by counter name."""
    with _registry_lock:
        items = list(_registry.items())
    return {name: c.snapshot() for name, c in items}


# --- reading a snapshot (run records, doctor and alert evaluation) -----------------------------


def counters_delta(before: CountersSnapshot, after: CountersSnapshot) -> CountersSnapshot:
    """What each series gained between two snapshots (a series that did not grow is absent)."""
    delta: CountersSnapshot = {}
    for name, series in after.items():
        old = before.get(name, {})
        grown = {key: value - old.get(key, 0) for key, value in series.items()}
        grown = {key: value for key, value in grown.items() if value > 0}
        if grown:
            delta[name] = grown
    return delta


def _matches(labels: _Labels, where: Mapping[str, LabelValue]) -> bool:
    present = dict(labels)
    return all(key in present and present[key] == value for key, value in where.items())


def series_total(snapshot: CountersSnapshot, name: str, **where: LabelValue) -> int:
    """The sum of the series of ``name`` whose labels include every ``where`` pair."""
    return sum(v for labels, v in snapshot.get(name, {}).items() if _matches(labels, where))


def series_by(
    snapshot: CountersSnapshot, name: str, label: str, **where: LabelValue
) -> dict[str, int]:
    """The matching series of ``name`` summed by the value of ``label`` (series without it skip)."""
    grouped: dict[str, int] = {}
    for labels, value in snapshot.get(name, {}).items():
        if not _matches(labels, where):
            continue
        present = dict(labels)
        if label in present:
            key = str(present[label])
            grouped[key] = grouped.get(key, 0) + value
    return grouped


# --- the closed M1 registry (obs/schema/m1_events.json, S-31) ---------------------------------


@dataclass(frozen=True)
class FieldRule:
    """One registry field: its type and closed values (or bound), and when it is required."""

    name: str
    kind: str
    values: frozenset[str | int | float | bool] | None
    always: bool
    minimum: float | None
    pattern: re.Pattern[str] | None
    max_length: int | None

    def issue(self, value: object) -> str | None:
        """Why ``value`` is outside this field's closed domain, or ``None`` if it is inside."""
        if self.kind in ("enum", "const"):
            # ``True == 1`` in Python: a bool never matches a closed numeric value.
            listed = self.values or frozenset()
            if isinstance(value, str | int | float | bool) and any(
                type(value) is type(item) and value == item for item in listed
            ):
                return None
            return f"{self.name}: not in the closed vocabulary"
        if self.kind == "pattern":
            if (
                isinstance(value, str)
                and self.pattern is not None
                and self.pattern.fullmatch(value) is not None
                and (self.max_length is None or len(value) <= self.max_length)
            ):
                return None
            return f"{self.name}: does not match its pattern"
        if self.kind in ("number", "integer"):
            if isinstance(value, bool) or not isinstance(value, int | float):
                return f"{self.name}: not a number"
            if self.kind == "integer" and not isinstance(value, int):
                return f"{self.name}: not an integer"
            if value != value or value in (float("inf"), float("-inf")):
                return f"{self.name}: not finite"
            if self.minimum is not None and value < self.minimum:
                return f"{self.name}: below its minimum"
            return None
        return f"{self.name}: unknown field kind"


@dataclass(frozen=True)
class M1Event:
    """One registry event: its log form, fields, levels and counter."""

    name: str
    log_event: str
    fields: Mapping[str, FieldRule]
    levels: frozenset[str]
    counter: str | None
    counter_labels: tuple[str, ...]


def _vocabulary(document: Mapping[str, Any], name: str) -> list[Any]:
    entry = document["vocabularies"][name]
    if "values" in entry:
        return list(entry["values"])
    return _vocabulary(document, str(entry["values_from"]))


def _field_rule(document: Mapping[str, Any], name: str, spec: Mapping[str, Any]) -> FieldRule:
    kind = str(spec["type"])
    values: frozenset[str | int | float | bool] | None = None
    if kind == "enum":
        listed = spec["values"] if "values" in spec else _vocabulary(document, spec["values_from"])
        values = frozenset(listed)
    elif kind == "const":
        values = frozenset([spec["value"]])
    pattern = re.compile(spec["pattern"]) if "pattern" in spec else None
    return FieldRule(
        name=name,
        kind=kind,
        values=values,
        always=str(spec.get("required", "")).startswith("always"),
        minimum=spec.get("minimum"),
        pattern=pattern,
        max_length=spec.get("maxLength"),
    )


def _levels(spec: Mapping[str, Any]) -> frozenset[str]:
    if "value" in spec:
        return frozenset([str(spec["value"])])
    return frozenset(str(v) for v in spec["value_by_outcome"].values())


@cache
def _registry_document(name: str = "m1_events.json") -> Mapping[str, Any]:
    text = files("martes.obs.schema").joinpath(name).read_text(encoding="utf-8")
    document: Mapping[str, Any] = parse_json_strict(text)
    return document


def _registry_events(document: Mapping[str, Any]) -> Mapping[str, M1Event]:
    """The registry's events, by ``log_event`` (the name that appears on a log line)."""
    events: dict[str, M1Event] = {}
    for row in document["events"]:
        fields = {n: _field_rule(document, n, spec) for n, spec in row["fields"].items()}
        counter_spec = row.get("counter")
        events[row["log_event"]] = M1Event(
            name=row["name"],
            log_event=row["log_event"],
            fields=fields,
            levels=_levels(row["level"]),
            counter=None if counter_spec is None else counter_spec["name"],
            counter_labels=() if counter_spec is None else tuple(counter_spec["labels"]),
        )
    return events


@lru_cache(maxsize=1)
def m1_events() -> Mapping[str, M1Event]:
    """The M1 registry's events, by ``log_event`` (the name that appears on a log line)."""
    return _registry_events(_registry_document())


@lru_cache(maxsize=1)
def m2_events() -> Mapping[str, M1Event]:
    """The M2 registry's events, by ``log_event`` (the name that appears on a log line).

    The second registry of the admission set: without it, the ten shipped M2 events would
    fall through ``_unknown_event`` and be re-emitted as ``log_record_invalid``.
    """
    return _registry_events(_registry_document("m2_events.json"))


def m1_forbidden_field_names() -> frozenset[str]:
    """Field names no M1 event may carry (request-derived or free text)."""
    return frozenset(_registry_document()["forbidden_field_names"])


def m1_vocabulary(name: str) -> tuple[str, ...]:
    """A closed vocabulary of the registry, by name."""
    return tuple(str(v) for v in _vocabulary(_registry_document(), name))


class ClosedCounter:
    """A ``Counter`` whose label names and values are closed (no request-derived label)."""

    def __init__(self, name: str, labels: Mapping[str, FieldRule]) -> None:
        self._counter = counter(name)
        self._labels = dict(labels)

    @property
    def name(self) -> str:
        return self._counter.name

    @property
    def label_names(self) -> tuple[str, ...]:
        return tuple(self._labels)

    def _check(self, labels: Mapping[str, LabelValue]) -> None:
        for key, value in labels.items():
            rule = self._labels.get(key)
            if rule is None:
                raise ValueError(f"{self.name}: label {key!r} is not one of {sorted(self._labels)}")
            problem = rule.issue(value)
            if problem is not None:
                raise ValueError(f"{self.name}: {problem}")
        for key, rule in self._labels.items():
            if rule.always and key not in labels:
                raise ValueError(f"{self.name}: label {key!r} is required")

    def add(self, amount: int = 1, **labels: LabelValue) -> None:
        self._check(labels)
        self._counter.add(amount, **labels)

    def value(self, **labels: LabelValue) -> int:
        return self._counter.value(**labels)

    def total(self) -> int:
        return self._counter.total()


def m1_counter(name: str) -> ClosedCounter:
    """A registry counter (``<log_event>_count``); labels are exactly the registry's."""
    for event in m1_events().values():
        if event.counter == name:
            return ClosedCounter(name, {key: event.fields[key] for key in event.counter_labels})
    raise LookupError(f"{name!r} is not a counter of the M1 event registry")


def _alert_inputs() -> dict[str, dict[str, FieldRule]]:
    reasons = FieldRule(
        name="reason_code",
        kind="enum",
        values=frozenset(m1_vocabulary("export_failure_reason")),
        always=True,
        minimum=None,
        pattern=None,
        max_length=None,
    )
    # The closed cause of a request the classifier could not judge (the registry's
    # classifier_unavailable_cause vocabulary, and the line's reason_code on
    # policy_classifier_unavailable). Required: the add in policy/gate.py::_unavailable names the
    # cause, and without this rule the add raised inside the containment and the alert input read
    # zero forever while looking healthy (S-86).
    cause = FieldRule(
        name="cause",
        kind="enum",
        values=frozenset(m1_vocabulary("classifier_unavailable_cause")),
        always=True,
        minimum=None,
        pattern=None,
        max_length=None,
    )
    return {
        # The classifier-unavailable refusals the alerts.classifier_unavailable row counts. The
        # registry's policy counters hold classified and refused requests only; a request the
        # classifier could not judge is neither (exit 3, no remote call).
        "classifier_unavailable_count": {"cause": cause},
        # Export-failure signals seen by the telemetry watch (martes.obs.telemetry).
        "export_failures_count": {"reason_code": reasons},
    }


ALERT_INPUT_COUNTERS: Final = ("classifier_unavailable_count", "export_failures_count")


def alert_input_counter(name: str) -> ClosedCounter:
    """One of ``ALERT_INPUT_COUNTERS``: a counter the alert set reads that the registry lacks."""
    inputs = _alert_inputs()
    if name not in inputs:
        raise LookupError(f"{name!r} is not an alert input counter; known: {sorted(inputs)}")
    return ClosedCounter(name, inputs[name])


# --- the closed M3 registry (obs/schema/m3_events.json, S-05) ---------------------------------

M3_KINDS: Final = ("failure", "observability")

# The fields every line may carry beside an event's own fields: the log base fields (the
# schema's own required list, so this set cannot drift from it) and the run context.
_M3_CONTEXT_FIELDS: Final = (
    frozenset(str(name) for name in log_record_schema()["required"])
    | {"run_id", "stage", "job_id"}
)

# The label names an M3 counter row may carry, and the closed vocabulary each one's values
# come from. A label name with no vocabulary here fails the registry load rather than being
# accepted with an open value set. ``kind`` is the generated-term kind of a vocabulary counter
# (D-1): the vocabulary spells its five values as a pattern + maxLength, the shape
# ``_m3_label_rule`` reads.
_M3_LABEL_VOCABULARIES: Final = {
    "reason": "counter_reason_label",
    "kind": "vocabulary_term_kind",
}


@dataclass(frozen=True)
class M3Counter:
    """One registered M3 counter: its name, the row that registers it and its labels."""

    name: str
    row: str
    kind: str
    labels: tuple[str, ...]
    label_rules: Mapping[str, FieldRule]


@dataclass(frozen=True)
class M3Event:
    """One M3 registry event: its log form, its fields, its levels and its counter."""

    name: str
    log_event: str
    fields: Mapping[str, FieldRule]
    log_fields: frozenset[str]
    levels: frozenset[str]
    counter: str | None
    counter_labels: tuple[str, ...]


@lru_cache(maxsize=1)
def _m3_document() -> Mapping[str, Any]:
    return _registry_document("m3_events.json")


def _m3_label_rule(document: Mapping[str, Any], name: str) -> FieldRule:
    vocabulary = _M3_LABEL_VOCABULARIES.get(name)
    if vocabulary is None:
        raise ValueError(f"the M3 registry has no closed label vocabulary for {name!r}")
    entry = document["vocabularies"][vocabulary]
    return FieldRule(
        name=name,
        kind="pattern",
        values=None,
        always=True,
        minimum=None,
        pattern=re.compile(str(entry["pattern"])),
        max_length=int(entry["maxLength"]),
    )


def _m3_kind(row: Mapping[str, Any]) -> str:
    kind = row.get("kind")
    if kind is None:
        raise ValueError(f"the M3 registry row {row.get('name')!r} has no kind")
    if kind not in M3_KINDS:
        raise ValueError(f"the M3 registry row {row.get('name')!r} has an unknown kind {kind!r}")
    return str(kind)


@lru_cache(maxsize=1)
def m3_counters() -> Mapping[str, M3Counter]:
    """The M3 registry's counters, by counter name.

    A row that registers an existing counter of another registry (the ``M3-F-13`` row) is
    not served here: ``m3_counter`` reads M3's own counters only.
    """
    document = _m3_document()
    counters: dict[str, M3Counter] = {}
    for row in document["counters"]:
        kind = _m3_kind(row)
        spec = row["counter"]
        if str(spec.get("registry", "m3")) != "m3":
            continue
        labels = tuple(str(n) for n in spec.get("labels", []))
        counters[str(spec["name"])] = M3Counter(
            name=str(spec["name"]),
            row=str(row["name"]),
            kind=kind,
            labels=labels,
            label_rules={n: _m3_label_rule(document, n) for n in labels},
        )
    return counters


@lru_cache(maxsize=1)
def m3_failure_rows() -> Mapping[str, Mapping[str, Any]]:
    """The M3 registry's failure rows, by their ``M3-F-`` id (the admin guide's rows)."""
    document = _m3_document()
    rows: dict[str, Mapping[str, Any]] = {}
    for row in document["counters"]:
        if _m3_kind(row) == "failure":
            rows[str(row["name"])] = row
    return rows


def _log_event_rows(document: Mapping[str, Any]) -> dict[str, M3Event]:
    """The log-event rows of one registry document, by ``log_event``.

    A row whose ``log_event`` is null is a counter row: it counts a value and writes no line,
    so it is not an event and is left out.
    """
    events: dict[str, M3Event] = {}
    for row in document["events"]:
        if row.get("log_event") is None:
            continue
        fields = {n: _field_rule(document, n, spec) for n, spec in row.get("fields", {}).items()}
        counter_spec = row.get("counter")
        events[str(row["log_event"])] = M3Event(
            name=str(row["name"]),
            log_event=str(row["log_event"]),
            fields=fields,
            log_fields=frozenset(str(n) for n in row.get("log_fields", [])),
            levels=_levels(row["level"]),
            counter=None if counter_spec is None else str(counter_spec["name"]),
            counter_labels=() if counter_spec is None else tuple(counter_spec.get("labels", [])),
        )
    return events


@lru_cache(maxsize=1)
def m3_events() -> Mapping[str, M3Event]:
    """The M3 registry's events, by ``log_event`` (the name that appears on a log line).

    The admission set (``martes.obs.records``) admits these names, so a row added here is
    admitted without a change to the sink.
    """
    return _log_event_rows(_m3_document())


def m3_counter(name: str) -> ClosedCounter:
    """A registered M3 counter; its labels are exactly the registry row's."""
    spec = m3_counters().get(name)
    if spec is None:
        raise LookupError(f"{name!r} is not a counter of the M3 event registry")
    return ClosedCounter(spec.name, spec.label_rules)


def _event_issues(
    record: Mapping[str, Any],
    events: Mapping[str, M3Event],
    document: Mapping[str, Any],
    context_fields: frozenset[str],
) -> list[str]:
    """The field and vocabulary issues of one record of a registry event, or ``[]`` (not one).

    Field *names* and vocabulary violations only; the names are static, never record values.
    A registry field that is not in the event's ``log_fields`` is refused on the line, whatever
    its value, and so is a forbidden (request-derived or free-text) name.
    """
    event = events.get(str(record.get("event")))
    if event is None:
        return []
    issues: list[str] = []
    level = record.get("level")
    if level not in event.levels:
        issues.append("level: not a level of this event")
    forbidden = frozenset(str(n) for n in document["forbidden_field_names"])
    for key, value in record.items():
        if key in context_fields:
            continue
        if key in forbidden:
            issues.append(f"{key}: forbidden field name")
        elif key not in event.log_fields:
            issues.append(f"{key}: not a field of this line")
        else:
            problem = event.fields[key].issue(value)
            if problem is not None:
                issues.append(problem)
    for key in sorted(event.log_fields):
        rule = event.fields.get(key)
        if rule is not None and rule.always and key not in record:
            issues.append(f"{key}: required on this line")
    if "error_type" in record:
        mapping = document["error_type_for_reason"]["map"]
        if level != "error":
            issues.append("error_type: only on an error-level line")
        elif mapping.get(str(record.get("reason_code"))) != record["error_type"]:
            issues.append("error_type: not the class of this reason_code")
    return issues


def m3_event_issues(record: Mapping[str, Any]) -> list[str]:
    """Why a record of an M3 registry event may not be written, or ``[]`` (not an M3 event)."""
    return _event_issues(record, m3_events(), _m3_document(), _M3_CONTEXT_FIELDS)


# --- the closed M4 registry (obs/schema/m4_events.json) ---------------------------------------

# The label names an M4 counter row may carry: the registry's own closed list. A row naming any
# other label is a defect in the registry, and it is refused when the registry is read.
_M4_LABEL_NAMES: Final = frozenset(
    {"mode", "stage", "state", "reason_code", "source", "store", "reason"}
)

# What a counter records for a label value outside its closed set, or for a missing label.
_OTHER_LABEL: Final = "other"

# The fields every M4 line may carry beside its own: the schema's required base fields and the
# run context. ``origin_run_id`` is in this set and not in M3's, because a nested ingest line
# carries it.
_M4_REQUIRED_BASE: Final = frozenset(str(name) for name in log_record_schema()["required"])
_M4_CONTEXT_FIELDS: Final = _M4_REQUIRED_BASE | {"run_id", "stage", "job_id", "origin_run_id"}


@dataclass(frozen=True)
class _OpenArm:
    """The open arm of a closed reason label: under one gate value, any value its rule admits."""

    gate_label: str
    gate_value: str
    reason_label: str
    rule: FieldRule


@dataclass(frozen=True)
class M4CounterSpec:
    """One registered M4 counter: its name, the row that registers it and its labels' rules."""

    name: str
    row: str
    labels: tuple[str, ...]
    label_rules: Mapping[str, FieldRule]
    open_arm: _OpenArm | None


@lru_cache(maxsize=1)
def _m4_document() -> Mapping[str, Any]:
    return _registry_document("m4_events.json")


def _referenced_rule(label: str, document: Mapping[str, Any], reference: str) -> FieldRule:
    """The rule a label takes from a vocabulary another registry owns, resolved in that registry."""
    pointer = document["references"][reference]
    source = _registry_document(str(pointer["file"]).rsplit("/", 1)[-1])
    entry = source["vocabularies"][str(pointer["vocabulary"])]
    return FieldRule(
        name=label,
        kind="pattern",
        values=None,
        always=True,
        minimum=None,
        pattern=re.compile(str(entry["pattern"])),
        max_length=int(entry["maxLength"]),
    )


def _m4_label_rule(label: str, vocabulary: str) -> FieldRule:
    document = _m4_document()
    entry = document["vocabularies"][vocabulary]
    if "reference" in entry:
        return _referenced_rule(label, document, str(entry["reference"]))
    return FieldRule(
        name=label,
        kind="enum",
        values=frozenset(_vocabulary(document, vocabulary)),
        always=True,
        minimum=None,
        pattern=None,
        max_length=None,
    )


def _m4_open_arm(
    document: Mapping[str, Any], labels: tuple[str, ...], vocabularies: Mapping[str, str]
) -> _OpenArm | None:
    for label in labels:
        arm = document["vocabularies"][vocabularies[label]].get("open_arm")
        if arm is None:
            continue
        gates = [other for other in labels if other != label]
        if len(gates) != 1:
            raise ValueError(f"an M4 open arm needs exactly one gate label beside {label!r}")
        return _OpenArm(
            gate_label=gates[0],
            gate_value=str(arm["state"]),
            reason_label=label,
            rule=_referenced_rule(label, document, str(arm["reference"])),
        )
    return None


@lru_cache(maxsize=1)
def m4_counters() -> Mapping[str, M4CounterSpec]:
    """The M4 registry's counters, by counter name (``<name>_count``)."""
    document = _m4_document()
    counters: dict[str, M4CounterSpec] = {}
    for row in document["counters"]:
        spec = row["counter"]
        labels = tuple(str(n) for n in spec["labels"])
        unknown = sorted(set(labels) - _M4_LABEL_NAMES)
        if unknown:
            raise ValueError(
                f"the M4 registry row {row['name']!r} has labels outside the set: {unknown}"
            )
        vocabularies = {n: str(row["label_vocabularies"][n]) for n in labels}
        counters[str(spec["name"])] = M4CounterSpec(
            name=str(spec["name"]),
            row=str(row["name"]),
            labels=labels,
            label_rules={n: _m4_label_rule(n, vocabularies[n]) for n in labels},
            open_arm=_m4_open_arm(document, labels, vocabularies),
        )
    return counters


class M4Counter:
    """A registered M4 counter, bound to the process-wide counter of the same name.

    A label name outside the row's set raises ``LookupError``. A label value outside its closed
    set, or a missing label, is recorded as ``other`` and the add still counts, so the counter
    never raises for label content and an unexpected value shows up in the counter.
    """

    def __init__(self, spec: M4CounterSpec) -> None:
        self._spec = spec
        self._counter = counter(spec.name)

    @property
    def name(self) -> str:
        return self._spec.name

    @property
    def label_names(self) -> tuple[str, ...]:
        return self._spec.labels

    def _closed(self, labels: Mapping[str, LabelValue]) -> dict[str, LabelValue]:
        unknown = sorted(set(labels) - set(self._spec.labels))
        if unknown:
            raise LookupError(
                f"{self.name}: label {unknown[0]!r} is not one of {list(self._spec.labels)}"
            )
        closed: dict[str, LabelValue] = {}
        for key, rule in self._spec.label_rules.items():
            value = labels.get(key)
            closed[key] = _OTHER_LABEL if value is None or rule.issue(value) is not None else value
        arm = self._spec.open_arm
        if arm is not None and closed.get(arm.gate_label) == arm.gate_value:
            reason = labels.get(arm.reason_label)
            if reason is not None and arm.rule.issue(reason) is None:
                closed[arm.reason_label] = reason
        return closed

    def add(self, amount: int = 1, **labels: LabelValue) -> None:
        self._counter.add(amount, **self._closed(labels))

    def value(self, **labels: LabelValue) -> int:
        return self._counter.value(**self._closed(labels))

    def total(self) -> int:
        return self._counter.total()


def m4_counter(name: str) -> M4Counter:
    """A registered M4 counter, by its counter name (``<name>_count``)."""
    spec = m4_counters().get(name)
    if spec is None:
        raise LookupError(f"{name!r} is not a counter of the M4 event registry")
    return M4Counter(spec)


@lru_cache(maxsize=1)
def m4_events() -> Mapping[str, M3Event]:
    """The M4 registry's log events, by ``log_event``; the six counter rows write no line.

    The rows take the same shape M3's do, and the admission set in ``martes.obs.records``
    admits their names.
    """
    return _log_event_rows(_m4_document())


def m4_error_type_for_reason(reason_code: str) -> str | None:
    """The one exception class an M4 failure reason carries, or ``None`` if it has none."""
    mapping: Mapping[str, str] = _m4_document()["error_type_for_reason"]["map"]
    return mapping.get(reason_code)


def m4_event_issues(record: Mapping[str, Any]) -> list[str]:
    """Why a record of an M4 registry event may not be written, or ``[]`` (not an M4 event)."""
    return _event_issues(record, m4_events(), _m4_document(), _M4_CONTEXT_FIELDS)


@lru_cache(maxsize=1)
def event_addenda_events() -> frozenset[str]:
    """The event names the event-contract addenda register (``events[].event``)."""
    text = files("martes.obs.schema").joinpath("event_addenda.json").read_text(encoding="utf-8")
    document: Mapping[str, Any] = parse_json_strict(text)
    return frozenset(str(row["event"]) for row in document["events"])


# --- the three report-only signals (martes.ingest_result/2 signals; design B.10.5) -------------


@dataclass(frozen=True)
class ReportOnlySignals:
    """The three report-only signals of one run; no alert evaluates them in M3."""

    provenance_drop_fraction: float | None
    publish_abandoned_count: int
    publish_uncommitted_age_seconds: int


def _registered_counter(name: str) -> M3Counter:
    spec = m3_counters().get(name)
    if spec is None:
        raise LookupError(f"{name!r} is not a registered M3 counter")
    return spec


def provenance_drop_fraction(
    delta: CountersSnapshot,
    *,
    drop: str = "provenance_drop_count",
    claimed: str = "claimed_items",
    atomic: str = "claimify_atomic_count",
) -> float | None:
    """The run's provenance drop fraction: drops over the items that were claimed.

    ``None`` when nothing was claimed (the denominator is zero, so the fraction is
    undefined). Every term is resolved through the closed registry first, so an
    unregistered term raises instead of silently reading zero.
    """
    for term in (drop, claimed, atomic):
        _registered_counter(term)
    denominator = series_total(delta, claimed) + series_total(delta, atomic)
    if denominator == 0:
        return None
    return series_total(delta, drop) / denominator


def publish_abandoned_count(
    delta: CountersSnapshot, *, counter: str = "publish_abandoned_count"
) -> int:
    """How many publications this run abandoned (the counter's total over the delta)."""
    _registered_counter(counter)
    return series_total(delta, counter)


def publish_uncommitted_age_seconds(staged_at: Iterable[datetime], now: datetime) -> int:
    """The age, in seconds, of the oldest staged-but-uncommitted row of this run.

    Zero when the run staged nothing. The value is clamped at zero: a clock that moves
    backwards reports zero, never a negative age.
    """
    oldest = min(staged_at, default=None)
    if oldest is None:
        return 0
    moment = now if now.tzinfo is not None else now.replace(tzinfo=UTC)
    staged = oldest if oldest.tzinfo is not None else oldest.replace(tzinfo=UTC)
    return max(0, int((moment - staged).total_seconds()))


def report_only_signals(
    delta: CountersSnapshot,
    *,
    staged_at: Iterable[datetime] = (),
    now: datetime | None = None,
) -> ReportOnlySignals:
    """The three report-only signals of one run, read from its counter delta."""
    moment = now if now is not None else datetime.now(UTC)
    return ReportOnlySignals(
        provenance_drop_fraction=provenance_drop_fraction(delta),
        publish_abandoned_count=publish_abandoned_count(delta),
        publish_uncommitted_age_seconds=publish_uncommitted_age_seconds(staged_at, moment),
    )
