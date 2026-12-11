"""F4 (amendment 6 item 2(b)): one closed ``llm_output_attempt_failed`` line per rejected output.

Contract: ``martes/src/martes/obs/schema/event_addenda.json`` (an operational decision, 8c8a21c). Each line
carries ``run_id``, ``role``, the configured ``model_tag`` and ``reason_code`` from the typed
``RetryInfo.cause`` (``no_output``, ``validation_error``, ``unknown_tool``, else ``other``); its
level is ``warning`` when the gate admits the retry and ``info`` when it refuses it. It is emitted
once, at the binding, on the first check of a request: never for a part replayed as history,
nor for a transient re-send. Every line here validates under ``validate_event_record``. The
``other`` cause (an output validator's ``ModelRetry``) is in ``test_llm_pass_binding.py``.
"""

from __future__ import annotations

import json
import secrets
import warnings
from typing import Any

import pydantic
import pytest
from llm_support import (
    REMOTE_TAG,
    Engine,
    LoopbackDaemon,
    error_reply,
    json_reply,
    text_reply,
    tool_reply,
)
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic_ai.messages import (
    ModelRequest,
    ModelResponse,
    RetryFeedbackPart,
    RetryInfo,
    RetryPromptPart,
    SystemPromptPart,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
    UserPromptPart,
)
from pydantic_ai.models import instrumented

from martes.contracts.crop_check import CropCheck
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import DaemonClient, StructuredInputPass
from martes.llm import binding as binding_module
from martes.llm.binding import ContentBinding
from martes.llm.errors import PassContentRefused
from martes.obs import counter
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import OUTPUT_ATTEMPT_EVENT, validate_event_record
from martes.obs.telemetry import AllowlistSpanProcessor
from martes.state import Database

CANARY = "canary.request_text"
PROMPT = "martes.prompt.crop_check"
BASE = "glm-5.3-flash"
GOOD = {"crop_id": "crop-1", "content": "table", "is_complete": True, "issues": []}
BAD = {"crop_id": "crop-1"}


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
        assert line["role"] == "ingestion" and line["model_tag"] == REMOTE_TAG
        assert set(line) <= {
            "ts",
            "level",
            "component",
            "event",
            "schema",
            "run_id",
            "role",
            "model_tag",
            "reason_code",
            "stage",
            "job_id",
            "origin_run_id",
        }
    return lines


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


def _chat(engine: Engine, replies: list[Any], refused: str | None = None) -> LoopbackDaemon:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies += replies
        granted = StructuredInputPass(package_fixture_manifest().load(CANARY))
        if refused is None:
            await client.chat("ingestion", PROMPT, granted)
            return
        with pytest.raises(PassContentRefused) as caught:
            await client.chat("ingestion", PROMPT, granted)
        assert caught.value.reason_code == refused

    daemon: LoopbackDaemon = engine.run(scenario)
    return daemon


def _posts(daemon: LoopbackDaemon) -> int:
    return len([r for r in daemon.requests if r.path == "/v1/chat/completions"])


def _series(**labels: Any) -> int:
    return counter("llm_output_attempt_failed_count").value(**labels)


# ---------------------------------------------------------------- one test per cause


def test_llm_no_output_attempt_is_one_warning_line(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    before = _series(role="ingestion", reason_code="no_output", admitted=True)
    daemon = _chat(engine, [text_reply(BASE, "prose"), tool_reply(BASE, GOOD)])
    (line,) = _attempts(llm_log)
    assert line["reason_code"] == "no_output" and line["level"] == "warning"
    assert line["run_id"] == run and _posts(daemon) == 2
    assert _series(role="ingestion", reason_code="no_output", admitted=True) == before + 1


def test_llm_validation_error_attempt_is_one_warning_line(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    before = _series(role="ingestion", reason_code="validation_error", admitted=True)
    daemon = _chat(engine, [tool_reply(BASE, BAD), tool_reply(BASE, GOOD)])
    (line,) = _attempts(llm_log)
    assert line["reason_code"] == "validation_error" and line["level"] == "warning"
    assert _posts(daemon) == 2
    assert _series(role="ingestion", reason_code="validation_error", admitted=True) == before + 1


def test_llm_unknown_tool_attempt_is_one_info_line_beside_the_refusal(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    before = _series(role="ingestion", reason_code="unknown_tool", admitted=False)
    daemon = _chat(
        engine, [_tool_call("lookup_x", GOOD), tool_reply(BASE, GOOD)], "pass_content_retry"
    )
    (line,) = _attempts(llm_log)
    assert line["reason_code"] == "unknown_tool" and line["level"] == "info"
    refusals = [r for r in _lines(llm_log) if r["event"] == "pass_content_refused"]
    assert [r["reason_code"] for r in refusals] == ["pass_content_retry"]
    assert _posts(daemon) == 1
    assert _series(role="ingestion", reason_code="unknown_tool", admitted=False) == before + 1


def test_llm_first_attempt_emits_no_line(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    _chat(engine, [tool_reply(BASE, GOOD)])
    assert _attempts(llm_log) == []


# ---------------------------------------------------------------- cardinality


def test_llm_a_replayed_retry_part_is_not_counted_again(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    """Three requests: no_output, then validation_error; the replayed no_output is not repeated."""
    daemon = _chat(
        engine, [text_reply(BASE, "prose"), tool_reply(BASE, BAD), tool_reply(BASE, GOOD)]
    )
    assert [line["reason_code"] for line in _attempts(llm_log)] == [
        "no_output",
        "validation_error",
    ]
    assert _posts(daemon) == 3


def test_llm_a_transient_re_send_emits_no_second_line(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    daemon = _chat(engine, [text_reply(BASE, "prose"), error_reply(503), tool_reply(BASE, GOOD)])
    assert [line["reason_code"] for line in _attempts(llm_log)] == ["no_output"]
    assert [r["event"] for r in _lines(llm_log)].count("llm_request_retried") == 1
    assert _posts(daemon) == 3


# ---------------------------------------------------------------- the sentinel


def _cells(database: Database) -> list[object]:
    cells: list[object] = []
    with database.transaction() as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for table in tables:
            for row in conn.execute(f'SELECT * FROM "{table}"'):  # noqa: S608 - sqlite_master names
                cells.extend(row)
    return cells


def test_llm_reply_and_tool_name_text_reach_no_record(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sentinel in the reply text and in a tool name: in no log line, ledger row or span."""
    sentinel = "zqsentinel" + secrets.token_hex(6)
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(AllowlistSpanProcessor())
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(instrumented, "get_tracer_provider", lambda: provider)
    try:
        _chat(engine, [text_reply(BASE, "prose " + sentinel), tool_reply(BASE, GOOD)])
        _chat(
            engine,
            [_tool_call("lookup_" + sentinel, GOOD), tool_reply(BASE, GOOD)],
            "pass_content_retry",
        )
        spans = exporter.get_finished_spans()
    finally:
        provider.shutdown()
    attempts = _attempts(llm_log)
    assert [(a["reason_code"], a["level"]) for a in attempts] == [
        ("no_output", "warning"),
        ("unknown_tool", "info"),
    ]
    for line in _lines(llm_log):
        assert sentinel not in json.dumps(line), line["event"]
    for cell in _cells(engine.database):
        assert not (isinstance(cell, str | bytes) and sentinel in str(cell))
    assert spans
    for span in spans:
        events = [(e.name, dict(e.attributes or {})) for e in span.events]
        assert sentinel not in json.dumps([span.name, dict(span.attributes or {}), events])


# ---------------------------------------------------------------- the classification, directly

FRAMED = "<system>Please include your response in a tool call.</system>"


def _binding() -> ContentBinding:
    return ContentBinding(prompt_text="unused", contract=CropCheck, tag=REMOTE_TAG)


def _retried(retry: Any) -> ToolReturnPart:
    part = ToolReturnPart("final_result", [{"type": "missing", "loc": ("x",), "msg": "m"}])
    part.outcome = "retried"
    part.retry = retry
    return part


@pytest.mark.parametrize(
    ("part", "code"),
    [
        pytest.param(
            _retried(RetryInfo(cause="validation_error")), "validation_error", id="tool-v"
        ),
        pytest.param(_retried(RetryInfo(cause="unknown_tool")), "unknown_tool", id="tool-unknown"),
        pytest.param(_retried(RetryInfo(cause="model_retry")), "other", id="tool-model-retry"),
        pytest.param(_retried(RetryInfo(cause="unavailable_tool")), "other", id="tool-unavailable"),
        pytest.param(_retried(None), "other", id="tool-untyped"),
        pytest.param(
            RetryFeedbackPart("Please call a tool.", retry=RetryInfo(cause="no_output")),
            "no_output",
            id="feedback-no-output",
        ),
        pytest.param(
            RetryFeedbackPart("x", retry=RetryInfo(cause="model_retry")),
            "other",
            id="feedback-model-retry",
        ),
        pytest.param(UserPromptPart(FRAMED), "no_output", id="framed-no-output"),
        pytest.param(
            UserPromptPart("<system verified>Please call a tool.</system>"),
            "no_output",
            id="framed-sealed",
        ),
    ],
)
def test_llm_retry_cause_comes_from_the_typed_field_or_the_f1_set(part: Any, code: str) -> None:
    assert _binding().retry_causes([ModelRequest(parts=[part])]) == [code]


@pytest.mark.parametrize(
    "part",
    [
        pytest.param(ToolReturnPart("final_result", "Final result processed."), id="tool-success"),
        pytest.param(UserPromptPart(FRAMED + " "), id="framed-near-miss"),
        pytest.param(UserPromptPart("include your response in a tool call"), id="content-words"),
        pytest.param(UserPromptPart("<system>validation_error</system>"), id="content-code"),
        pytest.param(UserPromptPart([FRAMED]), id="framed-in-list"),
        pytest.param(UserPromptPart(""), id="empty"),
        pytest.param(SystemPromptPart(FRAMED), id="system-part"),
    ],
)
def test_llm_parts_without_a_typed_cause_are_not_read_for_one(part: Any) -> None:
    assert _binding().retry_causes([ModelRequest(parts=[part])]) == []


def test_llm_retry_prompt_part_is_other() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        part = RetryPromptPart("x")
    assert _binding().retry_causes([ModelRequest(parts=[part])]) == ["other"]


def test_llm_only_the_newest_request_is_read() -> None:
    old = ModelRequest(parts=[UserPromptPart(FRAMED)])
    newest = ModelRequest(parts=[_retried(RetryInfo(cause="validation_error"))])
    reply = ModelResponse(parts=[TextPart("x")])
    binding = _binding()
    assert binding.retry_causes([old, reply, newest]) == ["validation_error"]
    assert binding.retry_causes([old, reply]) == []
    assert binding.retry_causes([]) == []
    two = ModelRequest(
        parts=[
            _retried(RetryInfo(cause="validation_error")),
            _retried(RetryInfo(cause="unknown_tool")),
        ]
    )
    assert binding.retry_causes([two]) == ["validation_error", "unknown_tool"]


def test_llm_a_cause_like_object_that_is_not_retry_info_is_other() -> None:
    class Lookalike:
        cause = "validation_error"

    assert _binding().retry_causes([ModelRequest(parts=[_retried(Lookalike())])]) == ["other"]


def test_llm_prompted_validation_feedback_is_other() -> None:
    """The prompted-mode fenced feedback has no typed cause once prepared: ``other``."""
    binding = _binding()
    binding.record(ModelResponse(parts=[TextPart('{"crop_id": "crop-1"}')]))
    (errors,) = binding._derived_errors(include_input=True)  # the framework's own prompt text
    feedback = binding_module._rendered_feedback(errors)
    assert isinstance(feedback, str)
    assert binding.retry_causes([ModelRequest(parts=[UserPromptPart(feedback)])]) == ["other"]
    assert binding.retry_causes([ModelRequest(parts=[UserPromptPart(feedback + " ")])]) == []


# ---------------------------------------------------------------- S-62a F-03 and F-07


def test_llm_derived_validation_errors_never_carry_the_input() -> None:
    """S-62a F-03 (FU-M1-20): ``errors()`` is read with ``include_input=False`` on the shape side.

    The input a payload failed on never enters the dumped list, so no future sink can write it.
    The one side that keeps it is the rendered feedback (F-07): pydantic-ai keeps the input in
    the prompt it shows the model, so the derived rendering must come from the same details.
    """
    binding = _binding()
    binding.record(ModelResponse(parts=[ToolCallPart("final_result", json.dumps(BAD), "call_1")]))

    (errors,) = binding._derived_errors()
    assert errors and all("input" not in e for e in errors)
    (feedback_errors,) = binding._derived_errors(include_input=True)
    assert any("input" in e for e in feedback_errors)
    feedback = binding_module._rendered_feedback(feedback_errors)
    assert isinstance(feedback, str)
    assert binding._is_feedback(feedback) is True  # the rendered text round-trips


def test_llm_a_legitimate_retried_tool_return_is_still_admitted() -> None:
    """S-62a F-07: the content side keeps its input (pydantic-ai does), and the match still holds.

    The content is built exactly the way pydantic-ai's retry does it (``_dump_error_details`` of
    ``errors(include_url=False, include_context=False)``), input kept; the comparison is over the
    safe fields only, so hiding the input on the derived side changes no admission.
    """
    binding = _binding()
    binding.record(ModelResponse(parts=[ToolCallPart("final_result", json.dumps(BAD), "call_1")]))
    try:
        CropCheck.model_validate_json(json.dumps(BAD))
        raise AssertionError("the payload is meant to fail validation")
    except pydantic.ValidationError as invalid:
        content = binding_module.ai_messages._dump_error_details(
            invalid.errors(include_url=False, include_context=False)
        )
    part = ToolReturnPart(
        tool_name="final_result",
        content=content,
        tool_call_id="call_1",
        outcome="retried",
        retry=RetryInfo(cause="validation_error", attempt=1, max_retries=2),
    )
    assert binding._check_tool_return(part) is None


# ---------------------------------------------------------------- FU-M0-45: O02 and O03


class _CauseStr(str):
    """A ``str`` subclass that equals a mapped cause (O02)."""


class _CauseLike:
    """A non-``str`` whose ``str()`` equals a mapped cause (O03)."""

    def __init__(self, text: str) -> None:
        self._text = text

    def __str__(self) -> str:
        return self._text

    def __eq__(self, other: object) -> bool:
        return other == self._text

    __hash__ = None  # type: ignore[assignment]


@pytest.mark.parametrize("cause", ["validation_error", "unknown_tool", "no_output"])
def test_llm_o02_a_str_subclass_cause_is_other(cause: str) -> None:
    """``retry_cause_code`` reads exact ``str`` membership: a subclass equal to a mapped name is
    ``other``, and so is the same value on a ``RetryInfo`` read by the binding."""
    from martes.obs.schema import retry_cause_code

    assert retry_cause_code(cause) == cause  # the control: the plain str maps
    assert retry_cause_code(_CauseStr(cause)) == "other"
    for part in (
        _retried(RetryInfo(cause=_CauseStr(cause))),  # type: ignore[arg-type]
        RetryFeedbackPart("x", retry=RetryInfo(cause=_CauseStr(cause))),  # type: ignore[arg-type]
    ):
        assert _binding().retry_causes([ModelRequest(parts=[part])]) == ["other"]


@pytest.mark.parametrize("cause", ["validation_error", "unknown_tool", "no_output"])
def test_llm_o03_a_non_str_whose_text_equals_a_cause_is_other(cause: str) -> None:
    from martes.obs.schema import retry_cause_code

    lookalike = _CauseLike(cause)
    assert str(lookalike) == cause and lookalike == cause
    assert retry_cause_code(lookalike) == "other"
    for value in (None, 0, b"validation_error", ("validation_error",), object()):
        assert retry_cause_code(value) == "other"
    for part in (
        _retried(RetryInfo(cause=lookalike)),  # type: ignore[arg-type]
        RetryFeedbackPart("x", retry=RetryInfo(cause=lookalike)),  # type: ignore[arg-type]
    ):
        assert _binding().retry_causes([ModelRequest(parts=[part])]) == ["other"]
