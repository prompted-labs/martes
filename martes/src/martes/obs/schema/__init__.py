"""C-23 observability decisions as data, plus their validator.

Files shipped in this package (each rule cites the frozen design line it comes from):

* ``event_addenda.json`` -- event contracts added after the base design.
* ``export_allowlist.json`` -- the span export attribute allowlist (T-8, lines 958-969).
* ``log_record.schema.json`` -- the ``martes.log/1`` JSON Schema (design T-8, line 909).
* ``log_rotation.json`` -- log rotation caps per M0 compose service (T-8, lines 932-934).
* ``m1_alerts.json`` -- the nine M1 alert rows and their thresholds (T-8, lines 925-927).
* ``m1_events.json`` -- the twenty M1 events, their fields and their counters (S-31).
* ``m2_events.json`` -- the ten M2 events, their fields and their counters (S-87).
* ``m3_events.json`` -- M3's counter registry and its ``M3-F-`` failure rows (S-05).
* ``m4_alerts.json`` -- M4's two alert rows, each naming its input counter (B0B-data).
* ``m4_events.json`` -- M4's twenty-three event and counter names (B0B-data).
* ``redaction_rules.json`` -- the three-layer redaction rule set (T-8, lines 937-945).
* ``result_record.schema.json`` -- the ``martes.result/1`` CLI result schema.
* ``retention.json`` -- SDK data-directory retention (T-5, lines 768-777).
* ``telemetry_policy.json`` -- the telemetry configuration table (T-8, lines 947-956).

This list is set-equal to the ``*.json`` files this package ships, and
``tests/unit/obs/schema/test_m3_schema.py`` asserts it: a file added here without a list
entry (or the other way round) fails that test rather than passing over a stale list.

This package holds no runtime: the logger, filters, span processor and handlers are the
C-23 runtime (S-03b), which loads these artifacts through the functions below.
"""

from martes.obs.schema.decisions import (
    DECISION_FILES,
    LOG_SCHEMA_NAME,
    OUTPUT_ATTEMPT_EVENT,
    RESULT_SCHEMA_NAME,
    DuplicateKeyError,
    RedactionPattern,
    TokenState,
    admitted_line_schema,
    advanced_options,
    citation_issues,
    event_contract,
    export_attribute_allowed,
    export_name,
    export_resource_attributes,
    is_refused_environment_variable,
    iter_rules,
    load_decision,
    log_record_schema,
    output_attempt_level,
    parse_json_strict,
    redaction_patterns,
    result_record_schema,
    retry_cause_code,
    send_decision,
    token_state,
    validate_event_record,
    validate_log_line,
    validate_log_record,
    validate_result_line,
    validate_result_record,
)
from martes.obs.schema.validator import (
    UnsupportedSchemaKeyword,
    ValidationIssue,
    Validator,
    check_schema,
    validate,
)

__all__ = [
    "DECISION_FILES",
    "LOG_SCHEMA_NAME",
    "OUTPUT_ATTEMPT_EVENT",
    "RESULT_SCHEMA_NAME",
    "DuplicateKeyError",
    "RedactionPattern",
    "TokenState",
    "UnsupportedSchemaKeyword",
    "ValidationIssue",
    "Validator",
    "admitted_line_schema",
    "advanced_options",
    "check_schema",
    "citation_issues",
    "event_contract",
    "export_attribute_allowed",
    "export_name",
    "export_resource_attributes",
    "is_refused_environment_variable",
    "iter_rules",
    "load_decision",
    "log_record_schema",
    "output_attempt_level",
    "parse_json_strict",
    "redaction_patterns",
    "result_record_schema",
    "retry_cause_code",
    "send_decision",
    "token_state",
    "validate",
    "validate_event_record",
    "validate_log_line",
    "validate_log_record",
    "validate_result_line",
    "validate_result_record",
]
