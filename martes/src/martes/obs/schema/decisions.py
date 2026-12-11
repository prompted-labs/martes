"""Loaders and pure evaluators for the C-23 decision artifacts (S-03a).

Everything here reads the JSON decision files shipped beside this module and evaluates
them; nothing here configures logging, installs handlers, touches the SDK, opens a
network connection or writes a file. The C-23 runtime (S-03b) imports these.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any, Final, Literal, cast

from martes.obs.schema.validator import ValidationIssue, Validator

__all__ = [
    "DECISION_FILES",
    "LOG_SCHEMA_NAME",
    "OUTPUT_ATTEMPT_EVENT",
    "RESULT_SCHEMA_NAME",
    "DuplicateKeyError",
    "RedactionPattern",
    "TokenState",
    "admitted_line_schema",
    "advanced_options",
    "citation_issues",
    "event_contract",
    "export_attribute_allowed",
    "export_name",
    "export_resource_attributes",
    "is_refused_environment_variable",
    "iter_rules",
    "load_decision",
    "output_attempt_level",
    "log_record_schema",
    "parse_json_strict",
    "result_record_schema",
    "retry_cause_code",
    "redaction_patterns",
    "send_decision",
    "token_state",
    "validate_event_record",
    "validate_log_line",
    "validate_log_record",
    "validate_result_line",
    "validate_result_record",
]

LOG_SCHEMA_NAME: Final = "martes.log/1"
RESULT_SCHEMA_NAME: Final = "martes.result/1"

DECISION_FILES: Final[Mapping[str, str]] = {
    "log_record": "log_record.schema.json",
    "result_record": "result_record.schema.json",
    "redaction": "redaction_rules.json",
    "export_allowlist": "export_allowlist.json",
    "telemetry": "telemetry_policy.json",
    "retention": "retention.json",
    "events": "event_addenda.json",
    "log_rotation": "log_rotation.json",
}

TokenState = Literal["absent", "empty", "sentinel", "present"]

# A citation: which frozen document, which section, which line, and a verbatim quote of
# that line, so a reviewer can check every rule mechanically against the design text.
_CITATION_SCHEMA: Final[Mapping[str, Any]] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["doc", "section", "line", "quote"],
    "properties": {
        "doc": {
            "type": "string",
            "enum": ["design", "plan", "verdicts", "amendment2", "amendment6", "ruling_s15"],
        },
        "section": {"type": "string", "minLength": 2},
        "line": {"type": "integer", "minimum": 1},
        "quote": {"type": "string", "minLength": 3},
    },
}
_DESIGN_SECTIONS: Final = frozenset({"T-8", "T-5"})


class DuplicateKeyError(ValueError):
    """A JSON object repeated a key; strict parsing refuses it."""


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


def parse_json_strict(text: str) -> Any:
    """Parse JSON, refusing duplicate keys and NaN/Infinity."""
    return json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_refuse_constant)


@lru_cache(maxsize=len(DECISION_FILES))
def _load(name: str) -> Any:
    try:
        filename = DECISION_FILES[name]
    except KeyError:
        raise KeyError(f"unknown decision file {name!r}; known: {sorted(DECISION_FILES)}") from None
    text = files(__package__).joinpath(filename).read_text(encoding="utf-8")
    return parse_json_strict(text)


def load_decision(name: str) -> dict[str, Any]:
    """Return a private deep copy of one decision file, by its key in ``DECISION_FILES``."""
    return cast(dict[str, Any], copy.deepcopy(_load(name)))


def log_record_schema() -> dict[str, Any]:
    """The ``martes.log/1`` JSON Schema (design T-8, line 909)."""
    return load_decision("log_record")


def result_record_schema() -> dict[str, Any]:
    """The ``martes.result/1`` JSON Schema (a recorded change)."""
    return load_decision("result_record")


# --- martes.log/1 and martes.result/1 validation -----------------------------------------


@lru_cache(maxsize=1)
def _log_validator() -> Validator:
    return Validator(cast(Mapping[str, Any], _load("log_record")))


@lru_cache(maxsize=1)
def _result_validator() -> Validator:
    return Validator(cast(Mapping[str, Any], _load("result_record")))


def validate_log_record(record: object) -> list[ValidationIssue]:
    """Validate one parsed record against ``martes.log/1``. Empty list means valid."""
    return _log_validator().issues(record)


def validate_result_record(record: object) -> list[ValidationIssue]:
    """Validate one parsed record against ``martes.result/1``. Empty list means valid."""
    return _result_validator().issues(record)


def _parse_line(line: str | bytes) -> tuple[object, list[ValidationIssue]]:
    """UTF-8, exactly one line (one trailing ``\\n`` allowed), strict JSON."""
    if isinstance(line, bytes):
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            return None, [ValidationIssue("", "line is not valid UTF-8")]
    else:
        text = line
    if text.endswith("\n"):
        text = text[:-1]
    if "\n" in text or "\r" in text:
        return None, [ValidationIssue("", "a record must be exactly one line")]
    try:
        return parse_json_strict(text), []
    except (ValueError, RecursionError) as exc:
        return None, [ValidationIssue("", f"line is not strict JSON ({type(exc).__name__})")]


def validate_log_line(line: str | bytes) -> list[ValidationIssue]:
    """Validate one emitted line: UTF-8, exactly one line, strict JSON, ``martes.log/1``.

    One trailing ``\\n`` is accepted (the line terminator); any other line break is not.
    """
    record, issues = _parse_line(line)
    return issues or validate_log_record(record)


def validate_result_line(line: str | bytes) -> list[ValidationIssue]:
    """Validate one emitted line as ``martes.result/1`` (same line rules as log lines)."""
    record, issues = _parse_line(line)
    return issues or validate_result_record(record)


def admitted_line_schema(line: str | bytes) -> str | None:
    """The schema name a line is valid under (``martes.log/1`` or ``martes.result/1``), else None.

    This is the fd filter's admission rule (a recorded change). The filter's
    separate registered-secret drop still applies to an admitted line.
    """
    record, issues = _parse_line(line)
    if issues:
        return None
    if not validate_log_record(record):
        return LOG_SCHEMA_NAME
    if not validate_result_record(record):
        return RESULT_SCHEMA_NAME
    return None


# --- citations ----------------------------------------------------------------------------


def iter_rules(document: object) -> Iterator[Mapping[str, Any]]:
    """Yield every rule object (any JSON object carrying an ``id``) in a decision document."""
    if isinstance(document, Mapping):
        if "id" in document:
            yield document
        for value in document.values():
            yield from iter_rules(value)
    elif isinstance(document, list):
        for item in document:
            yield from iter_rules(item)


@lru_cache(maxsize=1)
def _citation_validator() -> Validator:
    return Validator(_CITATION_SCHEMA)


def citation_issues(name: str) -> list[ValidationIssue]:
    """Check that every rule in decision file ``name`` cites at least one T-8/T-5 line."""
    issues: list[ValidationIssue] = []
    validator = _citation_validator()
    for rule in iter_rules(_load(name)):
        rule_id = str(rule["id"])
        sources = rule.get("source")
        if not isinstance(sources, list) or not sources:
            issues.append(ValidationIssue(rule_id, "rule has no source citation"))
            continue
        for index, citation in enumerate(sources):
            for issue in validator.issues(citation):
                issues.append(
                    ValidationIssue(f"{rule_id}/source/{index}{issue.path}", issue.message)
                )
        cites_design = any(
            isinstance(c, Mapping)
            and c.get("doc") == "design"
            and c.get("section") in _DESIGN_SECTIONS
            for c in sources
        )
        if not cites_design:
            issues.append(ValidationIssue(rule_id, "rule cites no T-8 or T-5 design line"))
    return issues


# --- redaction ----------------------------------------------------------------------------


@dataclass(frozen=True)
class RedactionPattern:
    """A compiled credential-shaped pattern. ``group`` names the part to replace (None = all)."""

    id: str
    regex: re.Pattern[str]
    group: str | None


@lru_cache(maxsize=1)
def redaction_patterns() -> tuple[RedactionPattern, ...]:
    """The credential-shaped patterns of ``redaction_rules.json`` (T-8, line 941), compiled."""
    rules = _load("redaction")["values"]["credential_patterns"]
    compiled: list[RedactionPattern] = []
    for rule in rules:
        regex = re.compile(rule["regex"])
        group = rule["redact_group"]
        if group is not None and group not in regex.groupindex:
            raise ValueError(f"{rule['id']}: redact_group {group!r} is not a named group")
        compiled.append(RedactionPattern(rule["id"], regex, group))
    return tuple(compiled)


# --- telemetry ----------------------------------------------------------------------------


def token_state(value: str | None) -> TokenState:
    """Classify the ``LOGFIRE_TOKEN`` value per ``telemetry_policy.json`` (T-8, line 951).

    The value is only compared, never stored, logged or returned.
    """
    if value is None:
        return "absent"
    stripped = value.strip()
    if not stripped:
        return "empty"
    if stripped == _load("telemetry")["send_decision"]["sentinel"]:
        return "sentinel"
    return "present"


def send_decision(value: str | None) -> dict[str, Any]:
    """Return the send-decision row (``send_to_logfire``, ``log_once_event``, ...) for a value."""
    state = token_state(value)
    for row in _load("telemetry")["send_decision"]["states"]:
        if row["state"] == state:
            return cast(dict[str, Any], copy.deepcopy(row))
    raise LookupError(f"telemetry_policy.json has no row for state {state!r}")


def is_refused_environment_variable(name: str) -> bool:
    """True if ``name`` is a ``LOGFIRE_*`` switch refused at startup (T-5, line 702)."""
    rule = _load("telemetry")["environment"]["refused_at_startup"]
    return name.startswith(rule["prefix"]) and name not in rule["except"]


# --- export allowlist ---------------------------------------------------------------------


@dataclass(frozen=True)
class _AllowEntry:
    key: str | None
    key_pattern: re.Pattern[str] | None
    events_only: bool
    value: Validator


@lru_cache(maxsize=1)
def _allow_entries() -> tuple[_AllowEntry, ...]:
    entries: list[_AllowEntry] = []
    for rule in _load("export_allowlist")["attributes"]:
        pattern = rule.get("key_pattern")
        entries.append(
            _AllowEntry(
                key=rule.get("key"),
                key_pattern=re.compile(pattern) if pattern is not None else None,
                events_only=bool(rule.get("events_only", False)),
                value=Validator(rule["value"]),
            )
        )
    return tuple(entries)


def _key_matches(entry: _AllowEntry, key: str) -> bool:
    if entry.key is not None:
        return key == entry.key
    return entry.key_pattern is not None and entry.key_pattern.fullmatch(key) is not None


def export_attribute_allowed(key: str, value: object, *, on_event: bool = False) -> bool:
    """True if a span (or span-event, ``on_event=True``) attribute may be exported (T-8 L960).

    Both the key and the value shape must match an allowlist entry; anything else is dropped.
    Only scalar values are admitted (conservative reading: no array attribute is listed).
    """
    if isinstance(value, Sequence | Mapping) and not isinstance(value, str):
        return False
    for entry in _allow_entries():
        if entry.events_only and not on_event:
            continue
        if _key_matches(entry, key):
            return not entry.value.issues(value)
    return False


def export_resource_attributes() -> dict[str, str]:
    """The exact resource that replaces the SDK's exported resource (``resource`` rule)."""
    return dict(_load("export_allowlist")["resource"]["attributes"])


@lru_cache(maxsize=1)
def _name_rule() -> tuple[re.Pattern[str], int, Mapping[str, str]]:
    rule = _load("export_allowlist")["names"]
    return re.compile(rule["pattern"]), int(rule["max_length"]), dict(rule["fallback"])


def export_name(name: str, kind: Literal["span", "event"]) -> str:
    """The exported span or span-event name: ``name`` if snake_case, else the fallback."""
    pattern, max_length, fallback = _name_rule()
    if len(name) <= max_length and pattern.fullmatch(name) is not None:
        return name
    return fallback[kind]


def advanced_options(base_url: str) -> dict[str, Any]:
    """Keyword arguments for ``logfire.AdvancedOptions`` (telemetry policy ``advanced_options``).

    ``base_url`` is the package-coded destination for the selected ``telemetry.target``.
    """
    options: dict[str, Any] = {}
    for row in _load("telemetry")["advanced_options"]:
        if row.get("value_from") is not None:
            if row["field"] != "base_url":
                raise LookupError(f"{row['id']}: only base_url is supplied by the caller")
            options["base_url"] = base_url
        else:
            options[row["field"]] = copy.deepcopy(row["value"])
    return options


# --- event addenda (event_addenda.json) ---------------------------------------------------

OUTPUT_ATTEMPT_EVENT: Final = "llm_output_attempt_failed"


@lru_cache(maxsize=8)
def _event(name: str) -> Mapping[str, Any]:
    for row in _load("events")["events"]:
        if row["event"] == name:
            return cast(Mapping[str, Any], row)
    raise LookupError(f"no event contract for {name!r}")


def event_contract(name: str) -> dict[str, Any]:
    """A private copy of the contract for event ``name`` (``event_addenda.json``)."""
    return cast(dict[str, Any], copy.deepcopy(_event(name)))


def retry_cause_code(cause: object) -> str:
    """The ``reason_code`` for a typed ``RetryInfo.cause`` value (amendment 6 item 2(b)).

    Exact membership only: anything outside the mapped set, including a non-``str``, is
    ``other``. Never call this on message content.
    """
    rule = _event(OUTPUT_ATTEMPT_EVENT)["reason_code"]
    if type(cause) is str and cause in rule["mapping"]:
        return str(rule["mapping"][cause])
    return str(rule["otherwise"])


def output_attempt_level(*, admitted: bool) -> str:
    """``warning`` when the gate admitted the retry request, ``info`` when it refused it."""
    rule = _event(OUTPUT_ATTEMPT_EVENT)["level"]
    return str(rule["admitted"] if admitted else rule["refused"])


def validate_event_record(record: object) -> list[ValidationIssue]:
    """Validate a record against ``martes.log/1`` and, if its event has a contract, that too."""
    issues = validate_log_record(record)
    if issues or not isinstance(record, Mapping):
        return issues
    try:
        contract = _event(str(record["event"]))
    except LookupError:
        return []
    fields = contract["fields"]
    allowed = set(fields["required"]) | set(fields["context_optional"])
    for name in fields["required"]:
        if name not in record:
            issues.append(ValidationIssue("", f"event contract requires {name!r}"))
    for name in record:
        if name not in allowed:
            issues.append(ValidationIssue(f"/{name}", "field not allowed by the event contract"))
    if record.get("reason_code") not in contract["reason_code"]["enum"]:
        issues.append(ValidationIssue("/reason_code", "not in the event's reason_code enum"))
    levels = {contract["level"]["admitted"], contract["level"]["refused"]}
    if record.get("level") not in levels:
        issues.append(ValidationIssue("/level", f"must be one of {sorted(levels)!r}"))
    return issues
