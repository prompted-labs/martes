"""The F4 event contract, llm_output_attempt_failed (S-03a addendum, amendment 6 item 2(b))."""

from __future__ import annotations

import typing
from typing import Any

import pytest
from pydantic_ai.messages import RetryFeedbackCause, ToolRetryCause

from martes.obs.schema import (
    OUTPUT_ATTEMPT_EVENT,
    citation_issues,
    event_contract,
    output_attempt_level,
    retry_cause_code,
    validate_event_record,
)


def line(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "ts": "2026-11-29T03:10:00.123Z",
        "level": "warning",
        "component": "martes.llm.model",
        "event": OUTPUT_ATTEMPT_EVENT,
        "schema": "martes.log/1",
        "run_id": "01jdq3v7k2m9x8c4b6n5t0r1a2",
        "role": "ingestion",
        "model_tag": "glm-5.3-flash:cloud",
        "reason_code": "no_output",
    }
    record.update(overrides)
    return {k: v for k, v in record.items() if v is not None}


def test_contract_is_cited() -> None:
    assert citation_issues("events") == []


@pytest.mark.parametrize("cause", ["no_output", "validation_error", "unknown_tool", "other"])
def test_each_cause_validates_at_both_levels(cause: str) -> None:
    for level in ("warning", "info"):
        assert validate_event_record(line(reason_code=cause, level=level)) == []


def test_context_fields_are_allowed() -> None:
    record = line(
        stage="extract_profile", job_id="job01", origin_run_id="01jdq3v7k2m9x8c4b6n5t0r1a1"
    )
    assert validate_event_record(record) == []


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("error_type", "PassContentRefused"),
        ("path", "/v1/chat/completions"),
        ("endpoint_id", "daemon"),
        ("duration_ms", 12),
        ("payload_class", "fixture"),
    ],
)
def test_no_other_field_is_allowed(field: str, value: Any) -> None:
    assert validate_event_record(line(**{field: value}))


@pytest.mark.parametrize("field", ["run_id", "role", "model_tag", "reason_code"])
def test_required_fields(field: str) -> None:
    record = line()
    del record[field]
    assert validate_event_record(record)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("reason_code", "model_retry"),
        ("reason_code", "pass_content_user_prompt"),
        ("level", "error"),
    ],
)
def test_closed_reason_and_level(field: str, value: Any) -> None:
    assert validate_event_record(line(**{field: value}))


def test_free_text_cannot_ride_in_any_field() -> None:
    assert validate_event_record(line(role="Please include your response"))
    assert validate_event_record(line(model_tag="a reply-reported name with spaces"))


def test_other_events_are_checked_only_against_the_log_schema() -> None:
    other = line(event="stage_started", level="info")
    del other["role"]
    assert validate_event_record(other) == []


def test_cause_mapping_is_exact_membership() -> None:
    assert retry_cause_code("no_output") == "no_output"
    assert retry_cause_code("validation_error") == "validation_error"
    assert retry_cause_code("unknown_tool") == "unknown_tool"
    for value in ("model_retry", "unavailable_tool", "No_Output", " no_output", "", None, 3):
        assert retry_cause_code(value) == "other"


def test_every_installed_pydantic_ai_cause_maps_into_the_enum() -> None:
    enum = set(event_contract(OUTPUT_ATTEMPT_EVENT)["reason_code"]["enum"])
    causes = set(typing.get_args(ToolRetryCause)) | set(typing.get_args(RetryFeedbackCause))
    assert {"no_output", "validation_error", "unknown_tool"} <= causes
    assert {retry_cause_code(c) for c in causes} <= enum


def test_level_carries_the_gate_outcome() -> None:
    assert output_attempt_level(admitted=True) == "warning"
    assert output_attempt_level(admitted=False) == "info"


def test_sinks_and_count_rule() -> None:
    contract = event_contract(OUTPUT_ATTEMPT_EVENT)
    assert contract["sinks"]["ledger"].startswith("no")
    assert contract["sinks"]["audit"].startswith("no")
    assert contract["sinks"]["span"].startswith("no")
    assert "no_output" in contract["g5_count"]["count"]
    assert "warning" in contract["g5_count"]["count"]
