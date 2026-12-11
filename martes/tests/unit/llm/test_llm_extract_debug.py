"""V14j-I: the opt-in, text-free recorder for rejected typed-output attempts.

``MARTES_EXTRACT_DEBUG_PATH`` is off unless it names a file. When it does, the model seam
appends one closed JSON line per rejected output attempt beside the unchanged
``llm_output_attempt_failed`` event: the cause, retry attempt index, each validation error's
``type`` and top-level ``loc`` only, the producing call's tokens and wall time, and its
``finish_reason``. Unset, nothing is written and the event stream, counters and refusal decision
are exactly as before. The dump never carries reply text, a message, input, context or URL.

Mutation evidence (``evidence/v14j/instrument.md``): remove the ``record_rejected_attempt`` call
-> the recorder tests see no file; drop the ``path is None`` guard in ``_output_attempts`` ->
the off test crashes on ``None.open``; drop the ``try/except OSError`` in ``debug._append`` -> the
unwritable test errors; carry ``msg``/``input`` into ``ErrorClass`` -> the sentinel test reddens.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any

import pytest
from llm_support import (
    REMOTE_TAG,
    Engine,
    LoopbackDaemon,
    json_reply,
    text_reply,
    tool_reply,
)
from pydantic_ai.messages import (
    ModelRequest,
    ModelResponse,
    RetryFeedbackPart,
    RetryInfo,
    ToolCallPart,
    ToolReturnPart,
    UserPromptPart,
)

from martes.contracts.crop_check import CropCheck
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import DaemonClient, StructuredInputPass
from martes.llm.binding import ContentBinding, ErrorClass
from martes.llm.debug import EXTRACT_DEBUG_ENV, extract_debug_path
from martes.llm.errors import PassContentRefused
from martes.obs import counter
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import OUTPUT_ATTEMPT_EVENT, validate_event_record

CANARY = "canary.request_text"
PROMPT = "martes.prompt.crop_check"
BASE = "glm-5.3-flash"
GOOD = {"crop_id": "crop-1", "content": "table", "is_complete": True, "issues": []}
BAD = {"crop_id": "crop-1"}

# The closed per-attempt class set the recorder may emit; every other key is forbidden.
RECORD_KEYS = {
    "record",
    "role",
    "model_tag",
    "prompt_id",
    "prompt_version",
    "reason_code",
    "attempt",
    "errors",
    "input_tokens",
    "output_tokens",
    "wall_ms",
    "finish_reason",
}
CLOSED_FINISH = {"stop", "length", "content_filter", "tool_call", "error", "unavailable"}
# The per-client-call setup events a comparison ignores: a second run emits them again.
SETUP_EVENTS = {
    "state_schema_applied",
    "egress_get_200",
    "llm_daemon_ready",
    "policy_structured_input",
    "egress_post_200",
}


def _model_stream(events: list[str]) -> list[str]:
    """The events left once the fixed per-call setup noise is removed."""
    return [event for event in events if event not in SETUP_EVENTS]


def _lines(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    out = []
    for record in caplog.records:
        if record.name.startswith("martes"):
            out.append(json.loads(MartesFormatter().format(record)))
    return out


def _attempts(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    lines = [line for line in _lines(caplog) if line["event"] == OUTPUT_ATTEMPT_EVENT]
    for line in lines:
        assert validate_event_record(line) == [], line
    return lines


def _records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _tool_call(name: str, arguments: dict[str, Any]) -> Any:
    return json_reply(
        {
            "id": "chatcmpl-synthetic",
            "object": "chat.completion",
            "created": 0,
            "model": BASE,
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {"name": name, "arguments": json.dumps(arguments)},
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
        }
    )


def _chat(engine: Engine, replies: list[Any]) -> LoopbackDaemon:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies += replies
        granted = StructuredInputPass(package_fixture_manifest().load(CANARY))
        await client.chat("ingestion", PROMPT, granted)

    daemon: LoopbackDaemon = engine.run(scenario)
    return daemon


def _posts(daemon: LoopbackDaemon) -> int:
    return len([r for r in daemon.requests if r.path == "/v1/chat/completions"])


# ---------------------------------------------------------------- off-path inertness


def test_extract_debug_unset_writes_nothing_and_keeps_the_event(
    engine: Engine,
    run: str,
    llm_log: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset, the recorder is invisible: no file, the same one event line, the same two posts."""
    monkeypatch.delenv(EXTRACT_DEBUG_ENV, raising=False)
    before = counter("llm_output_attempt_failed_count").value(
        role="ingestion", reason_code="validation_error", admitted=True
    )
    daemon = _chat(engine, [tool_reply(BASE, BAD), tool_reply(BASE, GOOD)])
    (line,) = _attempts(llm_log)
    assert line["reason_code"] == "validation_error" and line["level"] == "warning"
    assert line["role"] == "ingestion" and line["model_tag"] == REMOTE_TAG
    assert _posts(daemon) == 2
    assert (
        counter("llm_output_attempt_failed_count").value(
            role="ingestion", reason_code="validation_error", admitted=True
        )
        == before + 1
    )
    # An empty or whitespace value is off too, and names no file.
    monkeypatch.setenv(EXTRACT_DEBUG_ENV, "   ")
    assert extract_debug_path() is None
    monkeypatch.delenv(EXTRACT_DEBUG_ENV, raising=False)
    assert extract_debug_path() is None


def test_extract_debug_adds_no_event_to_the_production_stream(
    engine: Engine,
    run: str,
    llm_log: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Turning the dump on adds one file line and not one event, counter or post to the run."""
    monkeypatch.delenv(EXTRACT_DEBUG_ENV, raising=False)
    _chat(engine, [tool_reply(BASE, BAD), tool_reply(BASE, GOOD)])
    off = _model_stream([line["event"] for line in _lines(llm_log)])
    mark = len(_lines(llm_log))
    monkeypatch.setenv(EXTRACT_DEBUG_ENV, str(tmp_path / "extract.jsonl"))
    daemon = _chat(engine, [tool_reply(BASE, BAD), tool_reply(BASE, GOOD)])
    on = _model_stream([line["event"] for line in _lines(llm_log)][mark:])
    assert on == off == [OUTPUT_ATTEMPT_EVENT]
    assert _posts(daemon) == 2
    assert len(_records(tmp_path / "extract.jsonl")) == 1


# ---------------------------------------------------------------- one line per rejected attempt


def test_extract_debug_one_line_per_rejected_attempt(
    engine: Engine,
    run: str,
    llm_log: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    path = tmp_path / "extract.jsonl"
    monkeypatch.setenv(EXTRACT_DEBUG_ENV, str(path))
    daemon = _chat(
        engine,
        [text_reply(BASE, "prose"), tool_reply(BASE, BAD), tool_reply(BASE, GOOD)],
    )
    records = _records(path)
    assert [r["reason_code"] for r in records] == ["no_output", "validation_error"]
    assert _posts(daemon) == 3
    assert [a["reason_code"] for a in _attempts(llm_log)] == ["no_output", "validation_error"]

    for record in records:
        assert set(record) == RECORD_KEYS, record
        assert record["record"] == "extract_output_rejected"
        assert record["role"] == "ingestion" and record["model_tag"] == REMOTE_TAG
        assert record["prompt_id"] == PROMPT and record["prompt_version"]
        assert record["finish_reason"] in CLOSED_FINISH
        assert isinstance(record["attempt"], int | None)
        for token_field in ("input_tokens", "output_tokens"):
            assert record[token_field] is None or type(record[token_field]) is int
        assert record["wall_ms"] is None or record["wall_ms"] >= 0

    no_output, validation = records
    # A framed no-output reply's payload is not JSON: its closed class is ``json_invalid``.
    assert no_output["errors"] == [{"type": "json_invalid", "loc": None}]
    assert (no_output["input_tokens"], no_output["output_tokens"]) == (5, 3)
    # The validation error's closed classes carry only ``type`` and top-level ``loc``.
    assert validation["errors"] == [
        {"type": "missing", "loc": "content"},
        {"type": "missing", "loc": "is_complete"},
        {"type": "missing", "loc": "issues"},
    ]
    assert (validation["input_tokens"], validation["output_tokens"]) == (11, 7)


# ---------------------------------------------------------------- the sentinel


def test_extract_debug_writes_no_reply_text(
    engine: Engine,
    run: str,
    llm_log: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A sentinel in the reply text and in a rejected payload's ``input`` reaches no record."""
    sentinel = "zqsentinel" + secrets.token_hex(6)
    path = tmp_path / "extract.jsonl"
    monkeypatch.setenv(EXTRACT_DEBUG_ENV, str(path))
    _chat(
        engine,
        [
            text_reply(BASE, "prose " + sentinel),
            tool_reply(BASE, {"crop_id": sentinel}),  # missing errors carry this dict as input
            tool_reply(BASE, GOOD),
        ],
    )
    records = _records(path)
    assert [r["reason_code"] for r in records] == ["no_output", "validation_error"]
    blob = path.read_text(encoding="utf-8")
    assert sentinel not in blob


# ---------------------------------------------------------------- best-effort write


def test_extract_debug_unwritable_path_is_swallowed(
    engine: Engine,
    run: str,
    llm_log: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A path whose parent does not exist cannot fail the request or change its event."""
    monkeypatch.setenv(EXTRACT_DEBUG_ENV, str(tmp_path / "absent" / "extract.jsonl"))
    daemon = _chat(engine, [tool_reply(BASE, BAD), tool_reply(BASE, GOOD)])
    assert [a["reason_code"] for a in _attempts(llm_log)] == ["validation_error"]
    assert _posts(daemon) == 2
    assert not (tmp_path / "absent").exists()


def test_extract_debug_unwritable_path_keeps_the_refusal(
    engine: Engine,
    run: str,
    llm_log: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """The refusal decision is unchanged when the dump path cannot be written (unknown tool)."""

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies += [_tool_call("lookup_x", GOOD), tool_reply(BASE, GOOD)]
        granted = StructuredInputPass(package_fixture_manifest().load(CANARY))
        with pytest.raises(PassContentRefused) as caught:
            await client.chat("ingestion", PROMPT, granted)
        assert caught.value.reason_code == "pass_content_retry"

    monkeypatch.setenv(EXTRACT_DEBUG_ENV, str(tmp_path / "absent" / "extract.jsonl"))
    engine.run(scenario)
    assert not (tmp_path / "absent").exists()


# ---------------------------------------------------------------- the classification, directly


def _binding() -> ContentBinding:
    return ContentBinding(prompt_text="unused", contract=CropCheck, tag=REMOTE_TAG)


def test_extract_debug_closed_class_and_attempt_index() -> None:
    binding = _binding()
    binding.record(ModelResponse(parts=[ToolCallPart("final_result", json.dumps(BAD), "call_1")]))
    part = ToolReturnPart(
        "final_result",
        [{"type": "missing", "loc": ("content",), "msg": "m"}],
        tool_call_id="call_1",
        outcome="retried",
        retry=RetryInfo(cause="validation_error", attempt=1, max_retries=2),
    )
    (attempt,) = binding.rejected_attempts([ModelRequest(parts=[part])])
    assert attempt.reason_code == "validation_error"
    assert attempt.attempt == 1
    assert binding.error_classes(attempt) == (
        ErrorClass("missing", "content"),
        ErrorClass("missing", "is_complete"),
        ErrorClass("missing", "issues"),
    )


def test_extract_debug_no_output_has_no_classes_and_no_attempt() -> None:
    binding = _binding()
    part = UserPromptPart("<system>Please include your response in a tool call.</system>")
    (attempt,) = binding.rejected_attempts([ModelRequest(parts=[part])])
    assert attempt.reason_code == "no_output"
    assert attempt.attempt is None
    assert binding.error_classes(attempt) == ()


def test_extract_debug_retry_feedback_is_text_free() -> None:
    """A prompted-mode feedback part derives its classes from the recorded payload, not its text."""
    binding = _binding()
    binding.record(ModelResponse(parts=[ToolCallPart("final_result", json.dumps(BAD), "call_1")]))
    part = RetryFeedbackPart(
        "sensitive feedback text", retry=RetryInfo(cause="validation_error", attempt=1)
    )
    (attempt,) = binding.rejected_attempts([ModelRequest(parts=[part])])
    assert attempt.reason_code == "validation_error" and attempt.attempt == 1
    classes = binding.error_classes(attempt)
    assert classes and all(item.type == "missing" for item in classes)
    assert "sensitive" not in repr(classes)
