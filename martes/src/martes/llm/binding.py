"""Binding a remote-role request to its pass's content (S28-01; design T-4 "Passes").

A ``StructuredInputPass`` names shipped fixtures. Checking only that *a* pass is bound would let
any text ride it. So every outbound request is checked at the one choke point,
``LedgeredModel.request``, before the provider is invoked. The check is **default-deny**: it
walks every field of every object the request is made of, at the pinned pydantic-ai version
(``MODEL_REQUEST_PARAMETER_FIELDS``, ``REQUEST_FIELDS``, ``PART_FIELDS`` ...), and a field, part
type, content type or setting it does not explicitly understand is refused, not passed.

What is admitted, element by element:

* **user prompt** -- each item equal to a pass part (text equal to ``part.text()``; binary content
  with byte-identical data, the same media type and no identifier or vendor metadata of its own),
  or pydantic-ai's rendered validation feedback for errors re-derived from a response this model
  returned (below);
* **instructions and system prompts** -- equal to the bound prompt's text (as written, or exactly
  as pydantic-ai sends it: ``text.strip()``; nothing looser) or to a pass part's text; and
  pydantic-ai's fixed framing announcement (its per-lookalike frame notes are refused);
* **history** -- a model response this same ``LedgeredModel`` returned: a SHA-256 over its whole
  serialized form, except the three fields pydantic-ai sets after the return (``model_id``,
  ``run_id``, ``conversation_id``), which are checked for shape. When the inner model serves the
  configured tag, the response's reply-reported model name must **equal** one of
  ``reply_model_names(tag)`` -- the tag itself and, for a ``:cloud`` tag only, its base name
  (``cloud_base``; S-19 option B) -- fixed from configuration before any request; any other name
  is ``pass_content_history_reply_model``. The reply name is never logged or recorded;
* **tool returns** -- answering a call one of those responses made, with the same tool name: a
  bool, ``None``, an integer with ``|n| <= 2**53``, a finite float, pydantic-ai's fixed
  output-tool acknowledgement, or -- for a tool whose shipped return shape rides the pass as a
  ``contracts.research.tool_return.*`` fixture -- a bounded JSON value of that closed shape (its
  body kind, item cap and ``name:type`` fields, within the byte cap); a retried return only with
  the validation-error list re-derived from that call's arguments;
* **retry feedback** -- only the validation-error list re-derived from a recorded response
  (a ``ModelRetry(str)`` is free text: refused); and pydantic-ai's fixed ``no_output`` feedback
  (S-15 F1): a plain ``UserPromptPart`` whose ``str`` content **equals** one of the framed texts
  fixed at import (``NO_OUTPUT_FRAMED``), alone in the request that immediately follows a
  recorded response with no tool call -- the only place pydantic-ai sends it;
* **output tools and output schema** -- identical to what ``output_spec`` derives for the bound
  prompt's contract, captured through the same inner model's request preparation (or no output
  schema at all: plain text output);
* **function tools** -- only as **shipped definitions**: ``canonical_tool_definition(tool)`` must
  equal a pass part's text parsed as JSON and re-serialized canonically, and every other field of
  the definition holds its fixed plain value (no metadata, kind ``function``, toolset ``<agent>``
  ...). Every string in a definition -- the tool name, its description,
  every parameter name, description, ``enum``/``const``/``default``/``examples``/``title``/
  ``pattern`` value, nested schema, return schema -- is therefore shipped content; a free
  identifier has no other route;
* **native tools** -- none;
* **settings** -- the keys in ``ALLOWED_SETTINGS`` only, each a bool, ``None``, an integer with
  ``|n| <= 2**53`` or a finite float; ``seed`` an integer with ``0 <= seed < 2**32``. Extra
  headers, extra body, stop sequences, tool choice, logit bias and every provider-specific key are
  refused.

**The pass itself (S28-14).** The pass must be exactly a ``StructuredInputPass``, its parts a
tuple, and every part must verify against the **package** fixture manifest at this moment
(``martes.fixtures.loader.package_content``): texts and binaries are taken from those verified
bytes, never from a part's own methods. Anything else is ``pass_content_pass_part``.

Every refusal is a ``pass_content_*`` reason code, counted and logged by code only.

Known residual: bounded numbers in tool returns and settings across
many ledgered requests remain a low-bandwidth numeric channel; it needs deliberate encoding.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib
import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any, Final

import pydantic
from pydantic_ai import Agent
from pydantic_ai import messages as ai_messages
from pydantic_ai import models as ai_models
from pydantic_ai.messages import (
    BaseToolCallPart,
    BinaryContent,
    InstructionPart,
    ModelMessage,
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
from pydantic_ai.models import Model, ModelRequestParameters
from pydantic_ai.models.wrapper import WrapperModel
from pydantic_ai.settings import ModelSettings
from pydantic_ai.tools import ToolDefinition

from martes.contracts import ContractModel, RequestDerived
from martes.fixtures.loader import TEXT_MEDIA_TYPES, package_content
from martes.llm.gate import (
    DocumentPass,
    GatePass,
    RenderPass,
    document_pass_minted,
    gate_pass_minted,
    render_pass_minted,
)
from martes.llm.passes import StructuredInputPass
from martes.obs.schema import retry_cause_code

__all__ = [
    "ALLOWED_SETTINGS",
    "CLOUD_SUFFIX",
    "NO_OUTPUT_FRAMED",
    "NO_OUTPUT_TEXTS",
    "INT_LIMIT",
    "SEED_LIMIT",
    "ContentBinding",
    "ErrorClass",
    "OutputReference",
    "RejectedOutput",
    "canonical_tool_definition",
    "cloud_base",
    "derive_reference",
    "reply_model_names",
]

CLOUD_SUFFIX: Final = ":cloud"
_MODEL_NAME: Final = re.compile(r"[A-Za-z0-9._:/-]{1,128}")
_SOURCE_SUFFIXES: Final = frozenset({"cloud", "local"})
INT_LIMIT: Final = 2**53
SEED_LIMIT: Final = 2**32
RETURN_SHAPE: Final = "tool-return/1"
# A backstop, not the primary bound: a return is bounded by its shape's item cap and, for a
# fetched page, the config's page-text bound.
MAX_TOOL_RETURN_BYTES: Final = 1_048_576
_RETURN_KEYS: Final = frozenset({"fields", "kind", "max_items", "shape", "tool"})
_RETURN_BODIES: Final = frozenset({"object", "list"})
_RETURN_FIELD_TYPES: Final = frozenset({"str", "int"})
_RETURN_TOOL_NAME: Final = re.compile(r"[a-z][a-z0-9_]{0,63}")
_RETURN_MAX_ITEMS: Final = 20
ALLOWED_SETTINGS: Final = frozenset(
    {
        "max_retries",
        "max_tokens",
        "temperature",
        "top_p",
        "top_k",
        "seed",
        "timeout",
        "parallel_tool_calls",
        "presence_penalty",
        "frequency_penalty",
        # Admitted only for a prompt pinned in ``PROMPT_PINNED_SETTINGS`` and only at its
        # pinned value; an unpinned prompt's value is refused as pinned-away.
        "openai_reasoning_effort",
    }
)
# The effort levels the Z.AI GLM-5.3 profile accepts (``profiles/zai.py``); a closed vocabulary,
# never a free string, so the key cannot smuggle an arbitrary wire value through the guard.
REASONING_EFFORT_LEVELS: Final = frozenset({"low", "high", "max"})
_ACKNOWLEDGEMENTS: Final = frozenset(
    {
        "Final result processed.",
        "Output tool not used - a final result was already processed.",
        "Tool not executed - a final result was already processed.",
    }
)
_UUID: Final = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_REFERENCE_PROMPT: Final = "martes-output-reference"
_RESPONSE_ADAPTER: Final = pydantic.TypeAdapter(ModelResponse)
_LATE_RESPONSE_FIELDS: Final = frozenset({"model_id", "run_id", "conversation_id"})

# ---------------------------------------------------------------- the understood field sets
# Each set is every dataclass field the type has at the pinned pydantic-ai version. A field
# outside its set means the type changed under us: the request is refused (default-deny).

MODEL_REQUEST_PARAMETER_FIELDS: Final = frozenset(
    {
        "function_tools",
        "native_tools",
        "_telemetry_mcp_url_ids",
        "_telemetry_mcp_url_toolset_ids",
        "_telemetry_mcp_url_tool_names",
        "_framing_announcement",
        "tool_visibility",
        "revealed_tool_names",
        "introduced_tool_names",
        "deferred_capability_ids",
        "output_mode",
        "output_object",
        "output_tools",
        "prompted_output_template",
        "allow_text_output",
        "allow_image_output",
        "instruction_parts",
        "instruction_visibility",
        "thinking",
        "cache",
    }
)
# Parameter fields that must be empty (``None`` or an empty collection) on every request.
_EMPTY_PARAMETERS: Final = (
    "native_tools",
    "_telemetry_mcp_url_ids",
    "_telemetry_mcp_url_toolset_ids",
    "_telemetry_mcp_url_tool_names",
    "_framing_announcement",
    "tool_visibility",
    "revealed_tool_names",
    "introduced_tool_names",
    "deferred_capability_ids",
    "instruction_visibility",
    "thinking",
    "cache",
)
REQUEST_FIELDS: Final = frozenset(
    {"parts", "timestamp", "instructions", "kind", "run_id", "conversation_id", "metadata", "state"}
)
PART_FIELDS: Final[Mapping[type, frozenset[str]]] = {
    UserPromptPart: frozenset({"content", "timestamp", "part_kind"}),
    SystemPromptPart: frozenset(
        {"content", "timestamp", "dynamic_ref", "context_id", "scope", "metadata", "part_kind"}
    ),
    ToolReturnPart: frozenset(
        {
            "tool_name",
            "content",
            "tool_call_id",
            "tool_kind",
            "metadata",
            "timestamp",
            "outcome",
            "retry",
            "part_kind",
        }
    ),
    RetryFeedbackPart: frozenset({"content", "retry", "timestamp", "part_kind"}),
    RetryPromptPart: frozenset({"content", "tool_name", "tool_call_id", "timestamp", "part_kind"}),
}
INSTRUCTION_PART_FIELDS: Final = frozenset(
    {"content", "dynamic", "on_change", "name", "id", "part_kind"}
)
TOOL_DEFINITION_FIELDS: Final = frozenset(
    {
        "name",
        "parameters_json_schema",
        "description",
        "outer_typed_dict_key",
        "strict",
        "sequential",
        "kind",
        "metadata",
        "timeout",
        "defer_loading",
        "unless_native",
        "with_native",
        "tool_kind",
        "unless_tool_kind",
        "return_schema",
        "include_return_schema",
        "toolset_id",
        "capability_id",
    }
)
_DEFINITION_KEYS: Final = frozenset(
    {"name", "description", "parameters_json_schema", "return_schema"}
)
BINARY_FIELDS: Final = frozenset({"data", "media_type", "vendor_metadata", "_identifier", "kind"})
RETRY_INFO_FIELDS: Final = frozenset({"cause", "attempt", "max_retries"})
_FRAMEWORK_ADDED: Final = getattr(ai_models, "_FrameworkAdded", None)


def _fields(value: object) -> frozenset[str]:
    return frozenset(f.name for f in dataclasses.fields(value))  # type: ignore[arg-type]


def _empty(value: object) -> bool:
    if value is None:
        return True
    if isinstance(value, str | bytes):
        return False
    try:
        return len(value) == 0  # type: ignore[arg-type]
    except TypeError:
        return False


def _announcements() -> frozenset[str]:
    """pydantic-ai's fixed framing announcements, every variant it can produce."""
    try:
        framing = importlib.import_module("pydantic_ai._framing")
    except ImportError:
        return frozenset()
    announce = getattr(framing, "lookalike_note_announcement", None)
    if announce is None:
        return frozenset()
    return frozenset(
        announce(system_role=role, sealed=sealed)
        for role in (False, True)
        for sealed in (False, True)
    )


_ANNOUNCEMENTS: Final = _announcements()


# ---------------------------------------------------------------- no_output feedback (S-15 F1)

_NO_OUTPUT_TEXT: Final = re.compile(r"Please( [a-z]+)*\.|Please \.")
_NO_OUTPUT_LIMIT: Final = 16
_NONE: Final[tuple[frozenset[str], frozenset[str]]] = (frozenset(), frozenset())


def _no_output_feedback() -> tuple[frozenset[str], frozenset[str]]:
    """pydantic-ai's fixed ``no_output`` texts and their ``<system>`` framings, fixed at import.

    Built only from pydantic-ai's own helpers (``messages._no_output_feedback_texts`` and
    ``_framing.system_frame``, sealed and not), never from a message. Fail closed: a missing or
    raising helper, a non-``str`` result, a text outside ``Please( [a-z]+)*.`` / ``Please .`` or
    more than 16 texts gives two empty sets, so every ``no_output`` retry is refused as before.
    """
    try:
        framing = importlib.import_module("pydantic_ai._framing")
        texts_of = getattr(ai_messages, "_no_output_feedback_texts", None)
        frame = getattr(framing, "system_frame", None)
        if not callable(texts_of) or not callable(frame):
            return _NONE
        texts = frozenset(texts_of())
        if not texts or len(texts) > _NO_OUTPUT_LIMIT:
            return _NONE
        if not all(type(t) is str and _NO_OUTPUT_TEXT.fullmatch(t) for t in texts):
            return _NONE
        framed = frozenset(frame(t, sealed=sealed) for t in texts for sealed in (False, True))
        if not all(type(f) is str for f in framed):
            return _NONE
    except Exception:  # noqa: BLE001 - any helper failure fails closed
        return _NONE
    return texts, framed


NO_OUTPUT_TEXTS, NO_OUTPUT_FRAMED = _no_output_feedback()


def _is_no_output_part(part: object, framed: frozenset[str]) -> bool:
    """Exactly a ``UserPromptPart`` whose ``str`` content equals a framed text (no other form)."""
    if type(part) is not UserPromptPart:
        return False
    content = part.content
    return type(content) is str and content in framed


# ---------------------------------------------------------------- shipped tool definitions


def canonical_tool_definition(tool: ToolDefinition) -> str:
    """The canonical text of a function tool's shipped definition.

    The four content fields of the definition as the inner model prepared it (what
    ``LedgeredModel.request`` sees) -- ``name``, ``description``, ``parameters_json_schema`` and
    ``return_schema`` -- as one JSON object with sorted keys, ``(",", ":")`` separators and
    non-ASCII kept. A pass part whose text parses to the same object (re-serialized the same way)
    is that tool's shipped definition; every other field of the definition must hold its fixed
    plain value (``_plain_tool_fields``).
    """
    return _canonical_json(
        {
            "name": tool.name,
            "description": tool.description,
            "parameters_json_schema": tool.parameters_json_schema,
            "return_schema": tool.return_schema,
        }
    )


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _shipped_definitions(texts: Iterable[str]) -> frozenset[str]:
    """The canonical form of every pass text that is a tool definition object."""
    out: set[str] = set()
    for text in texts:
        try:
            parsed = json.loads(text)
        except ValueError:
            continue
        if isinstance(parsed, dict) and set(parsed) == _DEFINITION_KEYS:
            out.add(_canonical_json(parsed))
    return frozenset(out)


def _plain_tool_fields(tool: ToolDefinition) -> bool:
    """Every non-content field of a function tool definition holds a fixed plain value."""
    return (
        _fields(tool) == TOOL_DEFINITION_FIELDS
        and tool.kind == "function"
        and tool.outer_typed_dict_key is None
        and tool.strict in (None, True, False)
        and type(tool.sequential) is bool
        and tool.metadata is None
        and (tool.timeout is None or (_bounded_number(tool.timeout) and tool.timeout > 0))
        and tool.defer_loading is False
        and tool.unless_native is None
        and tool.with_native is None
        and tool.tool_kind is None
        and tool.unless_tool_kind is None
        and tool.include_return_schema in (None, True, False)
        and tool.toolset_id in (None, "<agent>")
        and tool.capability_id is None
    )


# ---------------------------------------------------------------- shipped tool return shapes


@dataclass(frozen=True)
class _ReturnShape:
    """One shipped return shape: body kind, item cap, and closed (name, type, optional) fields."""

    body: str
    max_items: int
    fields: tuple[tuple[str, str, bool], ...]


_NO_RETURN_SHAPES: Final[Mapping[str, _ReturnShape]] = MappingProxyType({})


def _shipped_return_shapes(texts: Iterable[str]) -> Mapping[str, _ReturnShape]:
    """Every pass text that is a return-shape descriptor, keyed by tool name.

    Recognised only by the exact key set ``_RETURN_KEYS`` and ``shape == RETURN_SHAPE`` -- the
    same discriminator discipline as ``_shipped_definitions``. A malformed or duplicate
    descriptor contributes **no** shape for its tool (fail closed); the fixture-pin test, not
    this function, is what fails loudly on a bad fixture.
    """
    shapes: dict[str, _ReturnShape] = {}
    duplicates: set[str] = set()
    for text in texts:
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            continue
        if not isinstance(parsed, dict):
            continue
        parsed_shape = _parse_return_shape(parsed)
        if parsed_shape is None:
            continue
        tool, shape = parsed_shape
        if tool in shapes:
            duplicates.add(tool)
        shapes[tool] = shape
    for tool in duplicates:
        del shapes[tool]
    return shapes


def _parse_return_shape(parsed: Mapping[str, Any]) -> tuple[str, _ReturnShape] | None:
    """``(tool, shape)`` for a well-formed descriptor, else ``None`` (fail closed)."""
    if set(parsed) != _RETURN_KEYS or parsed.get("shape") != RETURN_SHAPE:
        return None
    tool = parsed.get("tool")
    body = parsed.get("kind")
    max_items = parsed.get("max_items")
    tokens = parsed.get("fields")
    if not isinstance(tool, str) or _RETURN_TOOL_NAME.fullmatch(tool) is None:
        return None
    if not isinstance(body, str) or body not in _RETURN_BODIES:
        return None
    if type(max_items) is not int or not 1 <= max_items <= _RETURN_MAX_ITEMS:
        return None
    if body == "object" and max_items != 1:
        return None
    if not isinstance(tokens, list):
        return None
    fields: list[tuple[str, str, bool]] = []
    for token in tokens:
        if type(token) is not str:
            return None
        name, colon, declared = token.partition(":")
        if not colon or not name:
            return None
        optional = declared.endswith("?")
        field_type = declared[:-1] if optional else declared
        if field_type not in _RETURN_FIELD_TYPES:
            return None
        fields.append((name, field_type, optional))
    names = [name for name, _field_type, _optional in fields]
    if names != sorted(names) or len(set(names)) != len(names):
        return None
    return tool, _ReturnShape(body=body, max_items=max_items, fields=tuple(fields))


def _admitted_tool_return(content: str, shape: _ReturnShape) -> bool:
    """Whether ``content`` is a bounded JSON value of ``shape``.

    Bytes cap first (cheap), then ``json.loads``; body kind; item count; every item a dict whose
    key set is **exactly** the shape's names; each value a JSON ``str``/``int`` (``type`` is, so
    a JSON ``true`` is not an ``int``), or ``None`` only for an optional field. No nesting. Any
    parse failure -- deep nesting raises ``RecursionError``, not ``ValueError`` -- refuses
    (security C1), so a bad return is the promised ``pass_content_tool_return``, never a crash.
    """
    if len(content.encode("utf-8")) > MAX_TOOL_RETURN_BYTES:
        return False
    try:
        parsed = json.loads(content)
    except (ValueError, RecursionError):
        return False
    if shape.body == "object":
        if not isinstance(parsed, dict):
            return False
        items: list[Any] = [parsed]
    else:
        if not isinstance(parsed, list):
            return False
        items = parsed
    if len(items) > shape.max_items:
        return False
    names = {name for name, _field_type, _optional in shape.fields}
    for item in items:
        if not isinstance(item, dict) or set(item) != names:
            return False
        for name, field_type, optional in shape.fields:
            value = item[name]
            if value is None:
                if not optional:
                    return False
            elif field_type == "int" and type(value) is not int:
                return False
            elif field_type == "str" and type(value) is not str:
                return False
    return True


# ---------------------------------------------------------------- retry feedback helpers


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


_SAFE_ERROR_FIELDS: Final = ("type", "loc", "msg")


def _error_shape(errors: Any) -> str:
    """The canonical form of the fields two error-detail lists may be compared on."""
    shaped = [{k: e[k] for k in _SAFE_ERROR_FIELDS if k in e} for e in errors]
    return _canonical(shaped)


def _dump_errors(errors: Any) -> list[dict[str, Any]] | None:
    """Error details as pydantic-ai shows them to a model, or ``None`` if not a details list."""
    dump = getattr(ai_messages, "_dump_error_details", None)
    if dump is None or not isinstance(errors, list) or not errors:
        return None
    if not all(isinstance(e, dict) and isinstance(e.get("type"), str) for e in errors):
        return None
    shaped = [
        {**e, "loc": tuple(e["loc"])} if isinstance(e.get("loc"), list) else e for e in errors
    ]
    dumped = json.loads(json.dumps(dump(shaped), default=str))
    return dumped if isinstance(dumped, list) else None


def _rendered_feedback(errors: list[dict[str, Any]]) -> str | None:
    """The user-voice validation feedback pydantic-ai renders for ``errors``."""
    fence = getattr(ai_messages, "_fenced_retry_feedback", None)
    adapter = getattr(ai_messages, "tool_return_ta", None)
    tag = getattr(ai_messages, "VALIDATION_ERRORS_TAG", None)
    if fence is None or adapter is None or tag is None:
        return None
    rendered = fence(adapter.dump_json(errors, by_alias=True).decode(), tag=tag)
    return rendered if isinstance(rendered, str) else None


# ---------------------------------------------------------------- numbers and settings


def _bounded_number(value: object) -> bool:
    if value is None or isinstance(value, bool):
        return True
    if isinstance(value, int):
        return -INT_LIMIT <= value <= INT_LIMIT
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def _check_settings(
    settings: ModelSettings | None,
    pins: Mapping[str, int | float | str] | None = None,
) -> str | None:
    if settings is None:
        return None
    if not isinstance(settings, dict):
        return "pass_content_settings"
    for key, value in settings.items():
        if key not in ALLOWED_SETTINGS:
            return "pass_content_settings"
        if key == "openai_reasoning_effort":
            # A closed vocabulary, and only where a prompt pin already names it: this setting is
            # never a caller's choice.
            if not isinstance(value, str) or value not in REASONING_EFFORT_LEVELS:
                return "pass_content_settings"
            if key not in (pins or {}):
                return "pass_content_setting_pinned"
            continue
        if not _bounded_number(value):
            return "pass_content_settings"
        if key == "seed" and value is not None:
            if isinstance(value, bool) or not isinstance(value, int):
                return "pass_content_settings"
            if not 0 <= value < SEED_LIMIT:
                return "pass_content_settings"
    # FU-M0-24: a role's pinned settings keep their fixed values (a bool is never a number here).
    values: Mapping[str, Any] = settings
    for key, fixed in (pins or {}).items():
        if key in values and (isinstance(values[key], bool) or values[key] != fixed):
            return "pass_content_setting_pinned"
    return None


# ---------------------------------------------------------------- the output reference


class _Captured(Exception):
    def __init__(self, parameters: ModelRequestParameters) -> None:
        super().__init__("reference captured")
        self.parameters = parameters


class _CaptureModel(WrapperModel):
    """Prepares a request with the inner model's own preparation; captures it, never sends."""

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        raise _Captured(model_request_parameters)


@dataclass(frozen=True)
class OutputReference:
    """The output-related request parameters ``output_spec`` yields for one contract and mode."""

    output_mode: str
    output_object: Any
    output_tools: tuple[ToolDefinition, ...]
    prompted_output_template: Any
    allow_text_output: bool
    allow_image_output: bool

    @classmethod
    def of(cls, parameters: ModelRequestParameters) -> OutputReference:
        return cls(
            output_mode=parameters.output_mode,
            output_object=parameters.output_object,
            output_tools=tuple(parameters.output_tools),
            prompted_output_template=parameters.prompted_output_template,
            allow_text_output=parameters.allow_text_output,
            allow_image_output=parameters.allow_image_output,
        )

    @property
    def is_plain_text(self) -> bool:
        return (
            self.output_mode == "text"
            and self.output_object is None
            and not self.output_tools
            and self.prompted_output_template is None
            and self.allow_text_output is True
            and self.allow_image_output is False
        )


async def derive_reference(wrapped: Model, spec: Any, instructions: str) -> OutputReference:
    """Run a throwaway agent whose model captures the first prepared request (no send)."""
    agent: Agent[None, Any] = Agent(
        _CaptureModel(wrapped), output_type=spec, instructions=instructions
    )
    try:
        await agent.run(_REFERENCE_PROMPT)
    except _Captured as captured:
        return OutputReference.of(captured.parameters)
    raise RuntimeError("the output reference was not captured")


# ---------------------------------------------------------------- reply model names (S-19)


def cloud_base(tag: object) -> str | None:
    """The base name the daemon asks ollama.com for, for a configured ``:cloud`` tag; else ``None``.

    The daemon's rule at v0.40.19 (``internal/modelref``, ``parseSourceSuffix``; interop
    ``research/interop_cloud_reply_model.md`` "0.40.19 tag"): split at the last colon, and a
    ``cloud`` suffix is the source and is removed. Only the form the site uses is implemented
    (a security restriction): the tag must end in exactly ``:cloud``. Every other
    form gives ``None`` (no base, so nothing is widened): a legacy ``-cloud`` suffix with or
    without a colon, another case (``:CLOUD``), an empty base or one with an empty
    colon-separated segment (``x::cloud`` would give ``x:``), a nested source suffix
    (``x:local:cloud``, ``x:8b-cloud:cloud``), and any tag or base outside the model-name form
    ``[A-Za-z0-9._:/-]{1,128}`` (a non-empty base cut from a tag of that form is of that form
    too). It reads the configured tag only, never a reply.
    """
    if type(tag) is not str or _MODEL_NAME.fullmatch(tag) is None:
        return None
    base, colon, suffix = tag.rpartition(":")
    if not colon or suffix != CLOUD_SUFFIX[1:] or "" in base.split(":"):
        # No base, or a base with an empty segment (``x::cloud``, ``:x:cloud``, ``a::b:cloud``).
        return None
    nested = base.rpartition(":")[2] if ":" in base else None
    if nested is not None and (
        nested.lower() in _SOURCE_SUFFIXES or nested.lower().endswith("-cloud")
    ):
        return None
    return base


def reply_model_names(tag: object) -> frozenset[str]:
    """The exact reply-reported model names accepted for ``tag``, fixed before any request.

    ``{tag}``, plus ``cloud_base(tag)`` when there is one. A tag that is not a non-empty string
    accepts nothing (fail closed). Compared by exact equality only: no prefix, suffix, pattern,
    case-folding or normalisation.
    """
    if type(tag) is not str or not tag:
        return frozenset()
    base = cloud_base(tag)
    return frozenset({tag} if base is None else {tag, base})


# ---------------------------------------------------------------- the binding


def _response_digest(response: ModelResponse) -> str:
    dumped = _RESPONSE_ADAPTER.dump_python(response, mode="json")
    stable = {k: v for k, v in dumped.items() if k not in _LATE_RESPONSE_FIELDS}
    return hashlib.sha256(_canonical(stable).encode()).hexdigest()


def _id_or_none(value: object) -> bool:
    return value is None or (isinstance(value, str) and _UUID.fullmatch(value) is not None)


@dataclass(frozen=True)
class RejectedOutput:
    """One retry part in the newest request: its closed cause, retry attempt and payload call id.

    ``call_id`` names the recorded payload the errors are re-derived from (``None`` for a text
    payload or a part with no tool call). ``attempt`` is pydantic-ai's ``RetryInfo.attempt`` or
    ``None`` for a part without a typed cause.
    """

    reason_code: str
    attempt: int | None
    call_id: str | None


@dataclass(frozen=True)
class ErrorClass:
    """A closed validation-error class: the pydantic error ``type`` and top-level ``loc`` only.

    The message, input, context and URL are deliberately absent — a future sink may write this
    object and can carry no reply or source text from it (FU-M1-20).
    """

    type: str
    loc: str | int | None


@dataclass
class ContentBinding:
    """Per-``LedgeredModel`` state and the content check (see the module docstring)."""

    prompt_text: str
    contract: type[ContractModel]
    reference: OutputReference | None = None
    tag: str | None = None
    pins: Mapping[str, int | float | str] = field(default_factory=dict)
    _reply_names: frozenset[str] = field(init=False, default=frozenset())
    _responses: set[str] = field(default_factory=set)
    _calls: dict[str, ToolCallPart] = field(default_factory=dict)
    _payloads: list[tuple[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        # Fixed here, from configuration, before any request (S-19 invariant 1).
        self._reply_names = reply_model_names(self.tag)

    @property
    def reply_names(self) -> frozenset[str]:
        """The accepted reply-reported model names (empty when no tag is served)."""
        return self._reply_names

    # ---------------------------------------------------------------- recording

    def record(self, response: ModelResponse) -> None:
        """Remember a response this model returned, its tool calls and its output payloads."""
        self._responses.add(_response_digest(response))
        texts: list[str] = []
        for part in response.parts:
            if isinstance(part, ToolCallPart):
                self._calls[part.tool_call_id] = part
                self._payloads.append((part.tool_call_id, part.args))
            elif isinstance(part, TextPart):
                texts.append(part.content)
        if texts:
            self._payloads.append(("", "".join(texts)))

    def _derived_errors(
        self, call_id: str | None = None, *, include_input: bool = False
    ) -> list[list[dict[str, Any]]]:
        """The errors each recorded payload would raise, re-derived locally.

        ``errors()`` is read with ``include_input=False`` (FU-M1-20): the input a
        payload failed on never enters the dumped list, so no future sink can write it. The one
        exception is ``include_input=True``, for rendering the framework's own retry feedback:
        pydantic-ai keeps the input in what it shows the model (``_dump_error_details``), so the
        rendered text must be built from the same details to stay equal to the framework's.
        """
        derived: list[list[dict[str, Any]]] = []
        for payload_id, payload in self._payloads:
            if call_id is not None and payload_id != call_id:
                continue
            try:
                if isinstance(payload, str):
                    self.contract.model_validate_json(payload)
                else:
                    self.contract.model_validate(payload)
            except pydantic.ValidationError as invalid:
                dumped = _dump_errors(
                    list(
                        invalid.errors(
                            include_url=False, include_context=False, include_input=include_input
                        )
                    )
                )
                if dumped is not None:
                    derived.append(dumped)
        return derived

    def _known_errors(self, content: Any, call_id: str | None = None) -> bool:
        """Whether ``content`` is the error details of a payload recorded for ``call_id``."""
        dumped = _dump_errors(content)
        if dumped is None:
            return False
        # The two sides read input differently (the framework keeps it in what it shows the model;
        # the derived side hides it), so the comparison is over the fields that are safe to
        # compare: the error's type, location and message, never its input.
        wanted = _error_shape(dumped)
        return any(_error_shape(d) == wanted for d in self._derived_errors(call_id))

    def _is_feedback(self, text: str) -> bool:
        return any(
            _rendered_feedback(errors) == text
            for errors in self._derived_errors(include_input=True)
        )

    # ---------------------------------------------------------------- output attempts (F4)

    def retry_causes(self, messages: Sequence[ModelMessage]) -> list[str]:
        """The ``reason_code`` of each retry part in the newest request.

        One per model reply pydantic-ai rejected as output: only the newest ``ModelRequest`` is
        read, so a retry part replayed as history is never counted again. The code comes from the
        typed ``RetryInfo.cause`` (``retry_cause_code``); the framed ``no_output`` part, which has
        no typed field once prepared, is ``no_output`` exactly when F1's set classifies it; any
        other retry part without a typed cause is ``other``. Content is never read for a code.
        """
        return [attempt.reason_code for attempt in self.rejected_attempts(messages)]

    def rejected_attempts(self, messages: Sequence[ModelMessage]) -> list[RejectedOutput]:
        """Each retry part in the newest request, with its closed cause and payload call id.

        The same enumeration ``retry_causes`` reads, one entry per rejected output and no content
        read for the code. ``call_id`` lets a text-free sink re-derive that payload's closed error
        classes with :meth:`error_classes`; it is never a message, input or URL.
        """
        if not messages or type(messages[-1]) is not ModelRequest:
            return []
        attempts: list[RejectedOutput] = []
        for part in messages[-1].parts:
            attempt = self._retry_detail(part)
            if attempt is not None:
                attempts.append(attempt)
        return attempts

    def error_classes(self, attempt: RejectedOutput) -> tuple[ErrorClass, ...]:
        """The closed classes of ``attempt``'s validation errors, sorted and de-duplicated.

        Re-derived locally from the recorded payload (``_derived_errors``), with the input hidden,
        so the error message, input, context and URL never enter the result. Only the ``type`` and
        the top-level ``loc`` element survive (V14j-I).
        """
        derived = self._derived_errors(attempt.call_id)
        if not derived:
            return ()
        classes = {
            ErrorClass(error["type"], _top_loc(error.get("loc")))
            for error in derived[-1]
            if type(error.get("type")) is str
        }
        return tuple(sorted(classes, key=lambda item: (item.type, str(item.loc))))

    def _retry_detail(self, part: object) -> RejectedOutput | None:
        if isinstance(part, ToolReturnPart):
            if part.outcome != "retried":
                return None
            return RejectedOutput(
                _typed_cause(part.retry), _retry_attempt(part.retry), _tool_call_id(part)
            )
        if isinstance(part, RetryFeedbackPart):
            return RejectedOutput(_typed_cause(part.retry), _retry_attempt(part.retry), None)
        if isinstance(part, RetryPromptPart):
            return RejectedOutput("other", None, _tool_call_id(part))
        if _is_no_output_part(part, NO_OUTPUT_FRAMED):
            return RejectedOutput("no_output", None, None)
        if isinstance(part, UserPromptPart):
            content = part.content
            if type(content) is str and content and self._is_feedback(content):
                return RejectedOutput("other", None, None)
        return None

    # ---------------------------------------------------------------- the check

    def check(
        self,
        granted: StructuredInputPass | GatePass | RenderPass | DocumentPass,
        messages: Sequence[ModelMessage],
        settings: ModelSettings | None,
        parameters: ModelRequestParameters,
    ) -> str | None:
        """The first ``pass_content_*`` reason the request is refused for, or ``None``."""
        shipped = _shipped_content(granted)
        if shipped is None:
            return "pass_content_pass_part"
        fixture_texts, user_texts, binaries = shipped
        instruction_texts = _with_stripped({self.prompt_text, *fixture_texts})
        return_shapes = _shipped_return_shapes(fixture_texts)
        return (
            _check_settings(settings, self.pins)
            or self._check_parameters(parameters, fixture_texts, instruction_texts)
            or self._check_messages(
                messages, user_texts, binaries, instruction_texts, return_shapes=return_shapes
            )
        )

    def _check_parameters(
        self,
        parameters: ModelRequestParameters,
        texts: frozenset[str],
        instruction_texts: frozenset[str],
    ) -> str | None:
        if not isinstance(parameters, ModelRequestParameters) or not (
            _fields(parameters) <= MODEL_REQUEST_PARAMETER_FIELDS
        ):
            return "pass_content_field_unknown"
        if not _empty(parameters.native_tools):
            return "pass_content_native_tool"
        for name in _EMPTY_PARAMETERS:
            if not _empty(getattr(parameters, name)):
                return "pass_content_field_unknown"
        shipped = _shipped_definitions(texts) if parameters.function_tools else frozenset()
        for tool in parameters.function_tools:
            if type(tool) is not ToolDefinition or not _plain_tool_fields(tool):
                return "pass_content_tool_definition"
            if not _shipped_definition(tool, shipped):
                return "pass_content_tool_definition"
        for part in parameters.instruction_parts or ():
            reason = _check_instruction_part(part, instruction_texts)
            if reason is not None:
                return reason
        seen = OutputReference.of(parameters)
        if self.reference is None or (seen != self.reference and not seen.is_plain_text):
            return "pass_content_output_schema"
        return None

    def _check_messages(
        self,
        messages: Sequence[ModelMessage],
        texts: frozenset[str],
        binaries: frozenset[tuple[bytes, str]],
        instruction_texts: frozenset[str],
        *,
        return_shapes: Mapping[str, _ReturnShape],
    ) -> str | None:
        previous: ModelMessage | None = None
        for message in messages:
            if type(message) is ModelResponse:
                reason = self._check_response(message)
            elif type(message) is ModelRequest:
                reason = self._check_request(
                    message,
                    texts,
                    binaries,
                    instruction_texts,
                    no_output_allowed=self._follows_plain_response(previous),
                    return_shapes=return_shapes,
                )
            else:
                reason = "pass_content_part_unknown"
            if reason is not None:
                return reason
            previous = message
        return None

    def _follows_plain_response(self, previous: object) -> bool:
        """Whether ``previous`` is a recorded response of this model with no tool call at all.

        That is when pydantic-ai raises ``no_output`` (its ``if tool_calls`` branch): a response
        that passes the history check (recorded digest, ids, option B reply name) and holds no
        ``ToolCallPart`` and no native tool call.
        """
        if type(previous) is not ModelResponse or self._check_response(previous) is not None:
            return False
        return not any(isinstance(part, BaseToolCallPart) for part in previous.parts)

    def _check_response(self, message: ModelResponse) -> str | None:
        if _response_digest(message) not in self._responses:
            return "pass_content_history"
        if not (_id_or_none(message.run_id) and _id_or_none(message.conversation_id)):
            return "pass_content_history"
        model_id = message.model_id
        name = message.model_name
        tag = self.tag
        if tag is not None:
            # The inner model serves the configured tag (S-19 option B): the reply-reported name
            # must equal an accepted name exactly; pydantic-ai's model id names the requested
            # tag, behind a provider prefix of at most 32 characters.
            if type(name) is not str or name not in self._reply_names:
                return "pass_content_history_reply_model"
            if model_id is not None and not (
                type(model_id) is str
                and model_id.endswith(":" + tag)
                and len(model_id) <= len(tag) + 33
            ):
                return "pass_content_history"
            return None
        if model_id is not None and not (
            isinstance(model_id, str)
            and isinstance(name, str)
            and model_id.endswith(":" + name)
            and len(model_id) <= len(name) + 33
        ):
            return "pass_content_history"
        return None

    def _check_request(
        self,
        message: ModelRequest,
        texts: frozenset[str],
        binaries: frozenset[tuple[bytes, str]],
        instruction_texts: frozenset[str],
        *,
        no_output_allowed: bool = False,
        return_shapes: Mapping[str, _ReturnShape],
    ) -> str | None:
        if _fields(message) != REQUEST_FIELDS:
            return "pass_content_field_unknown"
        if not (
            message.kind == "request"
            and message.state == "complete"
            and message.metadata is None
            and (message.timestamp is None or isinstance(message.timestamp, datetime))
            and _id_or_none(message.run_id)
            and _id_or_none(message.conversation_id)
        ):
            return "pass_content_field_unknown"
        if message.instructions is not None and message.instructions not in instruction_texts:
            return "pass_content_instructions"
        refused, admitted = self._no_output_part(message, no_output_allowed)
        if refused:
            return "pass_content_user_prompt"
        for part in message.parts:
            if part is admitted:
                reason = _check_plain_fields(part)
            else:
                reason = self._check_request_part(
                    part, texts, binaries, instruction_texts, return_shapes=return_shapes
                )
            if reason is not None:
                return reason
        return None

    @staticmethod
    def _no_output_part(message: ModelRequest, allowed: bool) -> tuple[bool, object | None]:
        """``(refused, part)``: the one admitted ``no_output`` part, or ``None`` if there is none.

        Admitted only where pydantic-ai sends it: alone (no other user-prompt part) in the request
        that immediately follows a recorded response with no tool call; anywhere else refused.
        """
        candidates = [p for p in message.parts if _is_no_output_part(p, NO_OUTPUT_FRAMED)]
        if not candidates:
            return False, None
        if not allowed or len(candidates) != 1:
            return True, None
        (part,) = candidates
        if any(isinstance(p, UserPromptPart) and p is not part for p in message.parts):
            return True, None
        return False, part

    def _check_request_part(
        self,
        part: Any,
        texts: frozenset[str],
        binaries: frozenset[tuple[bytes, str]],
        instruction_texts: frozenset[str],
        *,
        return_shapes: Mapping[str, _ReturnShape],
    ) -> str | None:
        framework = isinstance(_FRAMEWORK_ADDED, type) and isinstance(part, _FRAMEWORK_ADDED)
        base = next((t for t in PART_FIELDS if isinstance(part, t)), None)
        if base is None or (type(part) is not base and not framework):
            return "pass_content_part_unknown"
        if _fields(part) != PART_FIELDS[base]:
            return "pass_content_field_unknown"
        if not isinstance(getattr(part, "timestamp", None), datetime | None):
            return "pass_content_field_unknown"
        if framework:
            if base is not SystemPromptPart or not _plain_system_part(part):
                return "pass_content_framework_note"
            return None if part.content in _ANNOUNCEMENTS else "pass_content_framework_note"
        if base is UserPromptPart:
            return self._check_user_prompt(part, texts, binaries)
        if base is SystemPromptPart:
            if not _plain_system_part(part):
                return "pass_content_field_unknown"
            return None if part.content in instruction_texts else "pass_content_instructions"
        if base is ToolReturnPart:
            return self._check_tool_return(part, return_shapes)
        if base is RetryFeedbackPart and not _check_retry_info(part.retry):
            return "pass_content_retry"
        if base is RetryPromptPart and not (
            part.tool_name is None or part.tool_call_id in self._calls
        ):
            return "pass_content_retry"
        return None if self._known_errors(part.content) else "pass_content_retry"

    def _check_user_prompt(
        self,
        part: UserPromptPart,
        texts: frozenset[str],
        binaries: frozenset[tuple[bytes, str]],
    ) -> str | None:
        items = [part.content] if isinstance(part.content, str) else part.content
        if not isinstance(items, list | tuple):
            return "pass_content_user_prompt"
        for item in items:
            if type(item) is str:
                if item not in texts and not self._is_feedback(item):
                    return "pass_content_user_prompt"
            elif type(item) is BinaryContent:
                if _fields(item) != BINARY_FIELDS:
                    return "pass_content_field_unknown"
                if (
                    item.vendor_metadata is not None
                    or getattr(item, "_identifier", None) is not None
                    or item.kind != "binary"
                    or (bytes(item.data), item.media_type) not in binaries
                ):
                    return "pass_content_user_prompt"
            else:
                return "pass_content_user_prompt"
        return None

    def _check_tool_return(
        self,
        part: ToolReturnPart,
        return_shapes: Mapping[str, _ReturnShape] = _NO_RETURN_SHAPES,
    ) -> str | None:
        """A successful return is a bounded scalar, a fixed acknowledgement, or -- for a tool
        whose shipped return shape rides the pass -- a bounded JSON value of that shape.

        The shape is looked up by the part's own tool name, which the recorded call must match;
        no tool name is named here. The default is the empty mapping (fail closed), for the
        direct unit probes that check the retried path.
        """
        call = self._calls.get(part.tool_call_id)
        if call is None or call.tool_name != part.tool_name:
            return "pass_content_tool_return"
        if part.metadata is not None or part.tool_kind is not None:
            return "pass_content_field_unknown"
        content = part.content
        if part.outcome == "success" and part.retry is None:
            if isinstance(content, str):
                if content in _ACKNOWLEDGEMENTS:
                    return None
                shape = return_shapes.get(part.tool_name)
                if shape is not None and _admitted_tool_return(content, shape):
                    return None
                return "pass_content_tool_return"
            return None if _bounded_number(content) else "pass_content_tool_return"
        if part.outcome != "retried" or not _check_retry_info(part.retry):
            return "pass_content_retry"
        if self._known_errors(content, call_id=part.tool_call_id):
            return None
        return "pass_content_retry"


def _typed_cause(retry: object) -> str:
    """``retry_cause_code`` of a typed ``RetryInfo.cause``; ``other`` without one."""
    if type(retry) is not RetryInfo:
        return "other"
    return retry_cause_code(retry.cause)


def _retry_attempt(retry: object) -> int | None:
    """``RetryInfo.attempt`` when it is a non-negative ``int``; ``None`` otherwise."""
    if type(retry) is not RetryInfo:
        return None
    attempt = retry.attempt
    return attempt if type(attempt) is int and attempt >= 0 else None


def _tool_call_id(part: object) -> str | None:
    """The part's ``tool_call_id`` when it is a ``str``; ``None`` otherwise."""
    call_id = getattr(part, "tool_call_id", None)
    return call_id if type(call_id) is str else None


def _top_loc(loc: object) -> str | int | None:
    """The top-level ``loc`` element of a dumped validation error, when it is a ``str``/``int``."""
    if isinstance(loc, list | tuple) and loc:
        head = loc[0]
        if type(head) is str or type(head) is int:
            return head
    return None


def _check_plain_fields(part: object) -> str | None:
    """The field-set and timestamp checks every request part gets, for the admitted feedback."""
    if _fields(part) != PART_FIELDS[UserPromptPart]:
        return "pass_content_field_unknown"
    if not isinstance(getattr(part, "timestamp", None), datetime | None):
        return "pass_content_field_unknown"
    return None


def _shipped_content(
    granted: object,
) -> tuple[frozenset[str], frozenset[str], frozenset[tuple[bytes, str]]] | None:
    """The pass's content, or ``None`` if it is not a pass this module admits.

    ``(fixture_texts, user_texts, binaries)``: the texts and binaries come from package-verified
    fixture bytes; ``fixture_texts`` are the only texts that may be a function-tool definition or
    ride the instructions (FU-M0-24). A ``StructuredInputPass`` has fixtures only, so its user
    texts are its fixture texts. A minted ``GatePass`` adds its payload to the user texts: the
    revealed ``RequestDerived`` values and the plain ``str`` values it carries, which no other
    pass admits. A minted ``RenderPass`` adds its transcription user document to the user texts
    and its one page image to the binaries: the document is the only text it admits and the image
    is the only binary (S85; F65-D). A minted ``DocumentPass`` adds its ``str`` payload to the user
    texts and nothing else: no fixtures, no binaries, so an image can never ride it (S88).
    """
    binary_values: tuple[tuple[bytes, str], ...] = ()
    if type(granted) is StructuredInputPass:
        fixtures = granted.parts
        payload: tuple[object, ...] = ()
    elif type(granted) is GatePass and gate_pass_minted(granted):
        fixtures = granted.fixtures
        payload = granted.payload
    elif type(granted) is RenderPass and render_pass_minted(granted):
        fixtures = ()
        payload = (granted.prompt_input,)
        binary_values = ((granted.image, "image/png"),)
    elif type(granted) is DocumentPass and document_pass_minted(granted):
        fixtures = ()
        payload = granted.payload
    else:
        return None
    if type(fixtures) is not tuple or (not fixtures and not payload):
        return None
    texts: set[str] = set()
    binaries: set[tuple[bytes, str]] = set()
    for data, media_type in binary_values:
        binaries.add((data, media_type))
    for part in fixtures:
        content = package_content(part)
        if content is None:
            return None
        fixture, data = content
        if fixture.media_type in TEXT_MEDIA_TYPES:
            try:
                texts.add(data.decode("utf-8"))
            except UnicodeDecodeError:
                return None
        else:
            binaries.add((data, fixture.media_type))
    user = set(texts)
    for value in payload:
        if type(value) is RequestDerived:
            user.add(value.reveal())
        elif type(value) is str:
            user.add(value)
        else:
            return None
    return frozenset(texts), frozenset(user), frozenset(binaries)


def _with_stripped(values: Iterable[str]) -> frozenset[str]:
    out: set[str] = set()
    for value in values:
        out.add(value)
        out.add(value.strip())
    out.discard("")
    return frozenset(out)


def _shipped_definition(tool: ToolDefinition, shipped: frozenset[str]) -> bool:
    try:
        return canonical_tool_definition(tool) in shipped
    except (TypeError, ValueError):
        return False


def _plain_system_part(part: SystemPromptPart) -> bool:
    return (
        part.dynamic_ref is None
        and part.context_id is None
        and part.scope == "conversation"
        and part.metadata is None
    )


def _check_instruction_part(part: object, instruction_texts: frozenset[str]) -> str | None:
    if type(part) is not InstructionPart or _fields(part) != INSTRUCTION_PART_FIELDS:
        return "pass_content_field_unknown"
    if part.name is not None or not isinstance(part.dynamic, bool):
        return "pass_content_field_unknown"
    return None if part.content in instruction_texts else "pass_content_instructions"


def _check_retry_info(info: object) -> bool:
    if type(info) is not RetryInfo or _fields(info) != RETRY_INFO_FIELDS:
        return False
    numbers = (info.attempt, info.max_retries)
    return info.cause == "validation_error" and all(
        isinstance(n, int) and not isinstance(n, bool) and 0 <= n <= 1000 for n in numbers
    )
