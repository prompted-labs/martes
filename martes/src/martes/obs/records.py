"""Building, redacting and validating ``martes.log/1`` records (design T-8 "Log record schema").

Every line any C-23 sink writes goes through ``finalize``: string fields are redacted, the
record is validated against the shipped schema, and a record that does not validate is
replaced by a fixed ``log_record_invalid`` line built from constants only. No path writes a
line that fails ``martes.log/1`` (F-30), and no path writes free text: the schema has no
message field, so a third-party log record is reduced to its logger name, level and a stable
event name (``library_log_record``), and its message is dropped.

M1: a record whose event is one of the M1 registry events
(``obs/schema/m1_events.json``) is also checked by ``m1_event_issues`` before it is written. A
registry event's ``log_fields`` are the only fields its line may carry; each is admitted by
``martes.log/1``. Every other registry field (a counter label, a doctor-summary value or a ledger
value) is refused on a line, and so is a forbidden (request-derived or free-text) name, a value
outside its closed vocabulary, a level the event does not use, or a missing required field. The
check never widens ``martes.log/1``. An alert crossing names the alert in ``reason_code``
(``ALERT_REASON_CODES``); its observed value, threshold and window go to the alert summary and the
counters. ``error_type`` is admitted on error-level lines only, and must be the class that
``error_type_for_reason`` gives the line's ``reason_code``. Decision: ``S-31g_decision.md``.

M3: the event set is closed. ``BASE_EVENTS`` is the frozen set of base and
lifecycle events the repo emits that belong to no milestone registry; ``_KNOWN_EVENTS`` is the
admission set over five registries (M1, M2, M3, M4 and the event-contract addenda) plus that
frozen set, and it is a separate name: ``BASE_EVENTS`` is never redefined to include a registry.
M4 lines are checked by ``m4_event_issues``, which has its own forbidden-name list and context
fields (the context set includes ``origin_run_id``). A
record whose event is in neither is refused by ``_unknown_event`` and re-emitted as
``fallback_record``, so a typo'd event is not silently accepted. The one bounded computed family
(the egress line, ``egress_{method}_{status}``) is admitted by a pinned rule, ``is_admitted_event``.
Two computed families exist by design, and their degradation differs:

* the **egress family** (``egress/transport.py``) is admitted by rule. A method outside
  ``_EGRESS_METHODS`` is refused and the line collapses to ``log_record_invalid``, losing the
  event's own fields. No status the emitter can produce reaches admission and fails it: ``101`` is
  admitted by the rule but unreachable on every shipped path (no request sends an ``upgrade``
  header), and ``_open_headers`` does not refuse one, so a future caller supplying it would make
  ``101`` reachable;
* the **triage family** (``triage_{name}``) is admitted by the M1 registry. A stage name with no
  registry row produces an unadmitted computed name, so the line is refused and re-emitted
  fieldless -- **and then the run dies**: the fieldless line is only the first of **three**
  traces. The second is a ``command_failed`` line with ``error_type=LookupError``, the only trace
  that names the cause, and it carries **no ``run_id``**, so the cause cannot be correlated to the
  run. The third is the **run row left stranded in ``running``**: no exit code, no ``finished_at``,
  no reaper, so an operator sees a never-terminated run rather than a failed one.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from functools import lru_cache
from importlib.resources import files
from typing import Any, Final, Literal

from martes.obs.context import RUN_ID_PATTERN, current_context_fields, is_snake_case
from martes.obs.counters import (
    event_addenda_events,
    m1_events,
    m1_forbidden_field_names,
    m1_vocabulary,
    m2_events,
    m3_counter,
    m3_event_issues,
    m3_events,
    m4_event_issues,
    m4_events,
)
from martes.obs.redaction import Redactor, default_redactor
from martes.obs.schema import (
    LOG_SCHEMA_NAME,
    log_record_schema,
    parse_json_strict,
    validate_log_record,
)

__all__ = [
    "ALERT_EVENT",
    "ALERT_REASON_CODES",
    "BASE_EVENTS",
    "BASE_FIELDS",
    "CALLER_FIELDS",
    "LIBRARY_EVENT",
    "LogLevel",
    "LogRecordInvalid",
    "NON_LITERAL_BASE",
    "build_record",
    "error_type_for_reason",
    "error_type_name",
    "fallback_record",
    "finalize",
    "format_ts",
    "is_admitted_event",
    "level_name",
    "library_record",
    "m1_event_issues",
    "m1_log_fields",
    "reason_code_for",
    "sanitize_component",
    "to_line",
]

LogLevel = Literal["debug", "info", "warning", "error"]

BASE_FIELDS: Final = frozenset({"ts", "level", "component", "event", "schema"})
CALLER_FIELDS: Final = frozenset(log_record_schema()["properties"]) - BASE_FIELDS

LIBRARY_EVENT: Final = "library_log_record"
LIBRARY_ERROR_REASON: Final = "library_error_logged"
LIBRARY_EXCEPTION_REASON: Final = "library_exception_logged"
# error_type of a third-party error-level record that carries no exception: the error's
# source is the log record itself.
LIBRARY_ERROR_TYPE: Final = "logging.LogRecord"

_ERROR_TYPE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*")
_COMPONENT_BAD_CHARS: Final = re.compile(r"[^A-Za-z0-9_.-]")
_COMPONENT_MAX: Final = 128
_FALLBACK_COMPONENT: Final = "martes.obs"

# Events the repo emits that belong to no milestone registry (base/lifecycle lines such as
# command_failed, config_loaded, stage_started, stage_finished, audit_row_appended, ...).
# DATA, not a derivation: a comprehension over a scan would admit any newly written literal
# and the typo guard would be vacuous. Pinned by test_known_event_set (test_m3_schema.py):
# every event literal under src/martes/ is either registered (m1/m2/m3/event_addenda) or in
# this frozen set. A typo'd event is in neither and is refused.
BASE_EVENTS: Final = frozenset({
    # 53 names, re-derived by AST scan of src/martes/ and verified against the three
    # registries: every name below is emitted today and registered nowhere.
    "acquire_content_refused", "acquire_inbox_row_written", "asyncio_loop_error",
    "asyncio_unhandled_exception",
    "audit_chain_broken", "audit_key_generated", "audit_kind_extension_registered",
    "audit_row_appended", "audit_row_refused", "audit_row_unwritten",
    "audit_verify_refused", "command_failed", "config_loaded", "config_refused",
    "daemon_listen_refused", "daemon_version_changed", "doctor_check_degraded",
    "doctor_check_failed", "doctor_finished", "doctor_started",
    "egress_denial_unrecorded", "egress_denied", "egress_dependency_unavailable",
    "egress_endpoint_refused", "embedding_invalid", "end_of_run_hook_failed",
    "engine_busy", "engine_lock_acquired", "evidence_source_failed",
    "evidence_source_unavailable", "llm_daemon_ready", "llm_pass_refused",
    "llm_request_retried", "model_identity_changed", "model_identity_unrecorded",
    "pass_content_refused", "policy_structured_input", "progress_sink_failed",
    "protected_key_violation_recorded", "python_warning", "report_not_written",
    "request_derived_refused", "result_digest_write_failed", "robots_no_rules",
    "role_class_refused",
    "run_left_running", "run_row_finish_failed", "stage_failed", "stage_finished",
    "stage_started", "state_ledger_migrated", "state_schema_applied",
    "typed_output_failed",
    # 8 names no literal scan can find: three emitted through a constant or a dict value,
    # five emitted through a helper parameter or a JSON policy value.
    "library_log_record",          # records.py, emitted via build_record(event=LIBRARY_EVENT)
    "alert_threshold_crossed",     # records.py, log.warning(ALERT_EVENT) at obs/alerts.py
    "log_record_invalid",          # the fallback record's own event
    "alert_evaluation_failed",     # obs/alerts.py, emitted as a constant
    "uncaught_exception",          # obs/handlers.py, emitted through the _emit_uncaught helper
    "thread_uncaught_exception",   # obs/handlers.py, the same helper
    "unraisable_exception",        # obs/handlers.py, the same helper
    "telemetry_export_disabled",   # obs/schema/telemetry_policy.json, emitted by obs/telemetry.py
})

# The members of ``BASE_EVENTS`` that no literal scan can find, named so the set equality in
# the event-set test can subtract them: 61 - 8 = 53 = the 53 literal names above.
NON_LITERAL_BASE: Final = frozenset({
    "library_log_record",
    "alert_threshold_crossed",
    "log_record_invalid",
    "alert_evaluation_failed",
    "uncaught_exception",
    "thread_uncaught_exception",
    "unraisable_exception",
    "telemetry_export_disabled",
})

# The admission set, over five registry members plus the frozen base set. ``BASE_EVENTS`` is
# never redefined to include a registry: this is a separate name, and the event-contract addenda
# member is load-bearing -- dropping it would refuse the event the addendum governs.
_KNOWN_EVENTS: Final = (
    BASE_EVENTS
    | frozenset(m1_events())
    | frozenset(m2_events())
    | frozenset(m3_events())
    | frozenset(m4_events())
    | event_addenda_events()
)

# The egress family is admitted by rule, over two closed constants: a six-method enum and the
# parser's three-digit status syntax (100-999). The method axis is a frozen local tuple rather
# than ``egress.rules.HTTP_METHODS`` (that import would close a cycle), and the drift between
# the two is asserted by a test. Each method is re.escape'd: the pattern's over-admission
# property depends on the characters of a member, not only on the set's membership.
_EGRESS_METHODS: Final = frozenset({"get", "head", "post", "put", "patch", "delete"})
_EGRESS_EVENT: Final = re.compile(
    r"egress_(?:"
    + "|".join(re.escape(method) for method in sorted(_EGRESS_METHODS))
    + r")_[1-9][0-9]{2}"
)


def is_admitted_event(name: str) -> bool:
    """The admission test: the frozen set, or the one bounded computed family."""
    return name in _KNOWN_EVENTS or _EGRESS_EVENT.fullmatch(name) is not None


class LogRecordInvalid(ValueError):
    """Names the error of a record that failed ``martes.log/1`` and was replaced (never raised)."""


def format_ts(created: float) -> str:
    """UTC, RFC 3339 with milliseconds and the ``Z`` designator (T-8 ``ts``)."""
    moment = datetime.fromtimestamp(created, tz=UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def level_name(levelno: int) -> LogLevel:
    """Map a stdlib level number to a T-8 level (CRITICAL maps to ``error``)."""
    if levelno >= logging.ERROR:
        return "error"
    if levelno >= logging.WARNING:
        return "warning"
    if levelno >= logging.INFO:
        return "info"
    return "debug"


def error_type_name(exc_type: type[BaseException] | None) -> str:
    """The class name of an exception, as ``martes.log/1`` admits it; never the message."""
    if exc_type is None:
        return "BaseException"
    name = getattr(exc_type, "__name__", "")
    if isinstance(name, str) and _ERROR_TYPE.fullmatch(name) and len(name) <= 128:
        return name
    return "BaseException"


def reason_code_for(exc: BaseException | None, default: str) -> str:
    """An exception's own snake_case ``reason_code`` attribute, else ``default``."""
    code = getattr(exc, "reason_code", None)
    if is_snake_case(code):
        return str(code)
    return default


def sanitize_component(name: str, redactor: Redactor | None = None) -> str:
    """A logger name reduced to the ``component`` shape; a name redaction alters is replaced."""
    redactor = redactor or default_redactor()
    if redactor.changes(name):
        return "redacted_logger"
    cleaned = _COMPONENT_BAD_CHARS.sub("_", name)[:_COMPONENT_MAX]
    if not cleaned:
        return "unnamed_logger"
    if cleaned[0] in ".-":
        cleaned = "_" + cleaned[1:]
    return cleaned


def build_record(
    *,
    created: float,
    level: LogLevel,
    component: str,
    event: str,
    fields: Mapping[str, Any],
) -> dict[str, Any]:
    """Assemble a record: base fields, then context fields, then the caller's fields."""
    record: dict[str, Any] = {
        "ts": format_ts(created),
        "level": level,
        "component": component,
        "event": event,
        "schema": LOG_SCHEMA_NAME,
    }
    for key, value in current_context_fields().items():
        record[key] = value
    for key, value in fields.items():
        if key in BASE_FIELDS:
            # A caller may not override the base fields; the record will fail validation.
            record[f"__base_override_{key}"] = value
            continue
        record[key] = value
    return record


def library_record(record: logging.LogRecord) -> dict[str, Any]:
    """Reduce a third-party ``LogRecord`` to a ``martes.log/1`` record. The message is dropped."""
    level = level_name(record.levelno)
    fields: dict[str, Any] = {}
    exc_type = record.exc_info[0] if record.exc_info else None
    if exc_type is not None:
        fields["error_type"] = error_type_name(exc_type)
        fields["reason_code"] = LIBRARY_EXCEPTION_REASON
    elif level == "error":
        fields["error_type"] = LIBRARY_ERROR_TYPE
        fields["reason_code"] = LIBRARY_ERROR_REASON
    return build_record(
        created=record.created,
        level=level,
        component=sanitize_component(record.name),
        event=LIBRARY_EVENT,
        fields=fields,
    )


def fallback_record(created: float) -> dict[str, Any]:
    """The fixed replacement for a record that failed ``martes.log/1``. Built from constants."""
    record: dict[str, Any] = {
        "ts": format_ts(created),
        "level": "error",
        "component": _FALLBACK_COMPONENT,
        "event": "log_record_invalid",
        "schema": LOG_SCHEMA_NAME,
        "error_type": LogRecordInvalid.__name__,
        "reason_code": "log_record_invalid",
    }
    run_id = current_context_fields().get("run_id")
    if run_id is not None and RUN_ID_PATTERN.fullmatch(run_id):
        record["run_id"] = run_id
    return record


# Fields every line may carry beside an event's own: the base fields and the run context.
# ``job_id`` is the third context field (the publication id of the ingest a line belongs to),
# admitted on every event and not only on the one the event-contract addendum names.
_CONTEXT_FIELDS: Final = BASE_FIELDS | {"run_id", "stage", "job_id"}

ALERT_EVENT: Final = "alert_threshold_crossed"
ALERT_REASON_PREFIX: Final = "alerts."
ALERT_CATEGORY_ALERT: Final = "refusal_rate"


# The alert ids a crossing line may name (the registry's ``alert_reason_code``): each alert id
# (``alerts.<id>`` minus the prefix), with ``refusal_rate`` as one ``refusal_rate_<category>`` each.
ALERT_REASON_CODES: Final = frozenset(m1_vocabulary("alert_reason_code"))


@lru_cache(maxsize=1)
def _m1_document() -> Mapping[str, Any]:
    text = files("martes.obs.schema").joinpath("m1_events.json").read_text(encoding="utf-8")
    document: Mapping[str, Any] = parse_json_strict(text)
    return document


def m1_log_fields(log_event: str) -> frozenset[str]:
    """The names a line of this registry event may carry (its ``log_fields``); empty if none."""
    for row in _m1_document()["events"]:
        if row["log_event"] == log_event:
            return frozenset(row["log_fields"])
    return frozenset()


def error_type_for_reason(reason_code: str) -> str | None:
    """The one class name a failure reason carries (``error_type_for_reason``), or ``None``."""
    mapping: Mapping[str, str] = _m1_document()["error_type_for_reason"]["map"]
    return mapping.get(reason_code)


def m1_event_issues(record: Mapping[str, Any]) -> list[str]:
    """Why a record of an S-31 registry event may not be written, or ``[]`` (not a registry event).

    Field *names* and vocabulary violations only; the names are static, never record values.
    A registry field that is not in the event's ``log_fields`` (a counter label, a summary value)
    is refused on the line, whatever its value.
    """
    event = m1_events().get(str(record.get("event")))
    if event is None:
        return []
    line_fields = m1_log_fields(event.log_event)
    issues: list[str] = []
    level = record.get("level")
    if level not in event.levels:
        issues.append("level: not a level of this event")
    forbidden = m1_forbidden_field_names()
    for key, value in record.items():
        if key in _CONTEXT_FIELDS:
            continue
        if key in forbidden:
            issues.append(f"{key}: forbidden field name")
        elif key not in line_fields:
            issues.append(f"{key}: not a field of this line")
        else:
            problem = event.fields[key].issue(value)
            if problem is not None:
                issues.append(problem)
    for key in sorted(line_fields):
        rule = event.fields.get(key)
        if rule is not None and rule.always and key not in record:
            issues.append(f"{key}: required on this line")
    if "error_type" in record:
        if level != "error":
            issues.append("error_type: only on an error-level line")
        elif error_type_for_reason(str(record.get("reason_code"))) != record["error_type"]:
            issues.append("error_type: not the class of this reason_code")
    return issues


def _unknown_event(record: Mapping[str, Any]) -> bool:
    """True when the record's event is in no registry and in no base member."""
    return not is_admitted_event(str(record.get("event")))


def finalize(
    record: Mapping[str, Any], created: float, redactor: Redactor | None = None
) -> dict[str, Any]:
    """Redact every string field, validate, and fall back to ``fallback_record`` if invalid.

    A record is refused when it fails ``martes.log/1``, when it breaks its registry's field
    rules (M1, M3 or M4), or when its event belongs to no registry and no base member. Every
    refusal increments ``log_record_invalid_count`` through the closed M3 registry, so
    "count == 0" is a check that can fail.
    """
    redactor = redactor or default_redactor()
    redacted = {key: redactor.value(value) for key, value in record.items()}
    if (
        validate_log_record(redacted)
        or m1_event_issues(redacted)
        or m3_event_issues(redacted)
        or m4_event_issues(redacted)
        or _unknown_event(redacted)
    ):
        m3_counter("log_record_invalid_count").add()
        return fallback_record(created)
    return redacted


def to_line(record: Mapping[str, Any]) -> str:
    """Serialise one record as one JSON line (no trailing newline), ASCII-only."""
    return json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
