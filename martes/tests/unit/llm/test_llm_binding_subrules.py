"""V14-12: every default-deny sub-rule of ``ContentBinding.check`` is load-bearing.

One table row per sub-rule of ``martes.llm.binding`` (the verifier's ``D01``..``D48`` numbering in
the row ids, plus the S28-14 pass rows ``P1``..``P4``): one hostile change to an otherwise admitted
request, and the exact reason code it is refused with. The base request is a real one, captured
from pydantic-ai at the pinned version: the second request of a tool-output run whose first answer
failed validation (so it carries a recorded response, a retried tool return and its errors).
``test_llm_check_admits_the_base_requests`` is the control.

A few sub-rules are version guards: a field set that only changes if the pinned pydantic-ai type
changes (``REQUEST_FIELDS``, ``BINARY_FIELDS``, ``TOOL_DEFINITION_FIELDS``). Their rows simulate
that drift by narrowing the understood set (``monkeypatch``), which is the only way the guard can
fire against the pinned version.
"""

from __future__ import annotations

import asyncio
import math
import warnings
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from dataclasses import fields as dataclass_fields
from types import MappingProxyType
from typing import Any

import pytest
from pydantic_ai import Agent
from pydantic_ai import models as ai_models
from pydantic_ai.exceptions import PydanticAIDeprecationWarning
from pydantic_ai.messages import (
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
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.models.wrapper import WrapperModel
from pydantic_ai.native_tools import WebSearchTool
from pydantic_ai.settings import ModelSettings
from pydantic_ai.tools import ToolDefinition

from martes.contracts import RequestDerived
from martes.contracts.crop_check import CropCheck
from martes.egress import DaemonPass
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import StructuredInputPass
from martes.llm import binding as module
from martes.llm.binding import ContentBinding, OutputReference, _shipped_definitions
from martes.llm.model import output_spec
from martes.llm.prompts import package_prompt_registry

PROMPT = "martes.prompt.crop_check"
CANARY = "canary.request_text"
TOOL_DEFINITION = "contracts.pt6.tool_definition"
GOOD = {"crop_id": "crop-1", "content": "table", "is_complete": True, "issues": []}
BAD = {"crop_id": "crop-1"}
REVEALED = RequestDerived("rank oxides from my private lab notebook").reveal()
SLUG = "rank_oxides_from_my_private_lab_notebook"
TEMPLATE = package_prompt_registry().get(PROMPT).text


@dataclass
class Request:
    """One request as ``LedgeredModel.request`` sees it, plus the pass bound for it."""

    granted: Any
    messages: list[ModelMessage]
    settings: Any
    params: ModelRequestParameters
    records: list[ModelResponse] = field(default_factory=list)


class _Recorder(WrapperModel):
    """Records each prepared request; answers through the inner model."""

    def __init__(self, wrapped: FunctionModel) -> None:
        super().__init__(wrapped)
        self.seen: list[tuple[list[ModelMessage], Any, ModelRequestParameters]] = []

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        self.seen.append((list(messages), model_settings, model_request_parameters))
        return await self.wrapped.request(messages, model_settings, model_request_parameters)


def _captured() -> list[tuple[list[ModelMessage], Any, ModelRequestParameters]]:
    answers = iter((BAD, GOOD))

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, next(answers))])

    recorder = _Recorder(FunctionModel(respond))
    agent: Agent[None, Any] = Agent(
        recorder, output_type=output_spec(CropCheck, "tool"), instructions=TEMPLATE, retries=2
    )
    asyncio.run(agent.run([package_fixture_manifest().load(CANARY).text()]))
    assert len(recorder.seen) == 2
    return recorder.seen


_SEEN = _captured()
REFERENCE = OutputReference.of(_SEEN[0][2])


def _pass(*ids: str) -> StructuredInputPass:
    manifest = package_fixture_manifest()
    return StructuredInputPass(*(manifest.load(i) for i in (CANARY, *ids)))


def base() -> Request:
    """The second captured request: history, a retried tool return and its errors."""
    messages, settings, params = _SEEN[1]
    response = messages[1]
    assert isinstance(response, ModelResponse)
    return Request(_pass(TOOL_DEFINITION), list(messages), settings, params, [response])


def check(request: Request) -> str | None:
    content = ContentBinding(prompt_text=TEMPLATE, contract=CropCheck, reference=REFERENCE)
    for response in request.records:
        content.record(response)
    return content.check(request.granted, request.messages, request.settings, request.params)


# ---------------------------------------------------------------- helpers for the rows


def last(r: Request) -> ModelRequest:
    message = r.messages[-1]
    assert isinstance(message, ModelRequest)
    return message


def parts(r: Request, *new: Any) -> Request:
    return replace(r, messages=[*r.messages[:-1], replace(last(r), parts=list(new))])


def plus(r: Request, *new: Any) -> Request:
    return parts(r, *new, *last(r).parts)


def params(r: Request, **changes: Any) -> Request:
    return replace(r, params=replace(r.params, **changes))


def request_fields(r: Request, **changes: Any) -> Request:
    return replace(r, messages=[*r.messages[:-1], replace(last(r), **changes)])


def history(r: Request, **changes: Any) -> Request:
    response = r.messages[1]
    assert isinstance(response, ModelResponse)
    return replace(r, messages=[r.messages[0], replace(response, **changes), *r.messages[2:]])


def retried(r: Request) -> ToolReturnPart:
    part = last(r).parts[0]
    assert type(part) is ToolReturnPart and part.outcome == "retried"
    return part


def call_id(r: Request) -> str:
    return retried(r).tool_call_id


def errors(r: Request) -> Any:
    return retried(r).content


def info(cause: str = "validation_error") -> RetryInfo[Any]:
    return RetryInfo(cause=cause, attempt=1, max_retries=2)


def legacy_retry(content: Any, **kw: Any) -> RetryPromptPart:
    """The deprecated legacy retry part (still a request part type at the pinned version)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", PydanticAIDeprecationWarning)
        return RetryPromptPart(content=content, **kw)


def shipped_tool(**changes: Any) -> ToolDefinition:
    import json

    definition = json.loads(package_fixture_manifest().load(TOOL_DEFINITION).text())
    tool = ToolDefinition(
        name=definition["name"],
        parameters_json_schema=definition["parameters_json_schema"],
        description=definition["description"],
        return_schema=definition["return_schema"],
        toolset_id="<agent>",
    )
    return replace(tool, **changes)


def crop(r: Request, **changes: Any) -> Request:
    """A request whose user prompt is the shipped crop image (a binary pass part)."""
    manifest = package_fixture_manifest()
    crop_id = manifest.ids("vision.crop.")[0]
    image = manifest.load(crop_id)
    item = BinaryContent(data=image.data, media_type=image.media_type, **changes)
    first = r.messages[0]
    assert isinstance(first, ModelRequest)
    return Request(
        StructuredInputPass(manifest.load(CANARY), image),
        [replace(first, parts=[UserPromptPart([item])])],
        r.settings,
        r.params,
    )


@dataclass
class _WiderParameters(ModelRequestParameters):
    martes_note: str = ""


def wider_parameters(r: Request) -> Request:
    known = {f.name: getattr(r.params, f.name) for f in dataclass_fields(r.params) if f.init}
    return replace(r, params=_WiderParameters(**known, martes_note=REVEALED))


@dataclass(repr=False)
class _WiderPart(UserPromptPart):
    martes_note: str = REVEALED


@dataclass(repr=False)
class _WiderNote(ai_models._FrameworkNote):
    martes_note: str = REVEALED


@dataclass
class _WiderTool(ToolDefinition):
    martes_note: str = REVEALED


class _Text(str):
    __slots__ = ()


def look_alike() -> Any:
    cls = type("StructuredInputPass", (DaemonPass,), {"pass_kind": "StructuredInputPass"})
    granted: Any = object.__new__(cls)
    # The real passes are immutable (S-62a F-01); the look-alike hangs on its own __dict__.
    object.__setattr__(granted, "parts", _pass().parts)
    return granted


def unchecked(*parts_: Any) -> StructuredInputPass:
    granted = object.__new__(StructuredInputPass)
    object.__setattr__(granted, "_parts", parts_)
    return granted


def mutated_part() -> StructuredInputPass:
    part = package_fixture_manifest().load(CANARY)
    granted = StructuredInputPass(part)
    object.__setattr__(part, "data", REVEALED.encode())
    return granted


def announcement() -> str:
    return sorted(module._ANNOUNCEMENTS)[0]


Change = Callable[[Request], Request]

ROWS: list[Any] = [
    # ---- model request parameters
    ("D01", wider_parameters, "pass_content_field_unknown", None),
    ("D02", lambda r: params(r, native_tools=[WebSearchTool()]), "pass_content_native_tool", None),
    ("D03", lambda r: params(r, revealed_tool_names={SLUG}), "pass_content_field_unknown", None),
    (
        "D04",
        lambda r: params(r, function_tools=[_WiderTool(**vars(shipped_tool()))]),
        "pass_content_tool_definition",
        None,
    ),
    (
        "D05",
        lambda r: params(r, function_tools=[shipped_tool(description=REVEALED)]),
        "pass_content_tool_definition",
        None,
    ),
    (
        "D06",
        lambda r: params(r, instruction_parts=[InstructionPart(REVEALED)]),
        "pass_content_instructions",
        None,
    ),
    (
        "D07",
        lambda r: params(r, output_tools=[replace(r.params.output_tools[0], description=REVEALED)]),
        "pass_content_output_schema",
        None,
    ),
    (
        "D08",
        lambda r: params(r, output_tools=[replace(r.params.output_tools[0], name=SLUG)]),
        "pass_content_output_schema",
        None,
    ),
    # ---- history
    (
        "D09",
        lambda r: history(r, parts=[TextPart(REVEALED)]),
        "pass_content_history",
        None,
    ),
    ("D10a", lambda r: history(r, run_id=SLUG), "pass_content_history", None),
    ("D10b", lambda r: history(r, conversation_id=SLUG), "pass_content_history", None),
    ("D11", lambda r: history(r, model_id=REVEALED), "pass_content_history", None),
    # ---- the request message
    (
        "D12",
        lambda r: r,
        "pass_content_field_unknown",
        ("REQUEST_FIELDS", module.REQUEST_FIELDS - {"state"}),
    ),
    (
        "D13",
        lambda r: request_fields(r, metadata={"note": REVEALED}),
        "pass_content_field_unknown",
        None,
    ),
    ("D48", lambda r: request_fields(r, instructions=REVEALED), "pass_content_instructions", None),
    # ---- request parts
    (
        "D15",
        lambda r: parts(r, _WiderPart(package_fixture_manifest().load(CANARY).text())),
        "pass_content_part_unknown",
        None,
    ),
    ("D16", lambda r: plus(r, _WiderNote(announcement())), "pass_content_field_unknown", None),
    (
        "D17",
        lambda r: plus(r, ai_models._FrameworkNote(announcement(), metadata={"n": REVEALED})),
        "pass_content_framework_note",
        None,
    ),
    (
        "D17b",
        lambda r: plus(r, ai_models._FrameworkNote(REVEALED)),
        "pass_content_framework_note",
        None,
    ),
    (
        "D18",
        lambda r: plus(r, SystemPromptPart(TEMPLATE, metadata={"n": REVEALED})),
        "pass_content_field_unknown",
        None,
    ),
    (
        "D47",
        lambda r: plus(r, SystemPromptPart(TEMPLATE, scope="request")),
        "pass_content_field_unknown",
        None,
    ),
    ("D19", lambda r: plus(r, UserPromptPart(REVEALED)), "pass_content_user_prompt", None),
    (
        "D23",
        lambda r: plus(r, UserPromptPart([_Text(package_fixture_manifest().load(CANARY).text())])),
        "pass_content_user_prompt",
        None,
    ),
    # ---- binary content
    (
        "D20",
        lambda r: crop(r),
        "pass_content_field_unknown",
        ("BINARY_FIELDS", module.BINARY_FIELDS - {"kind"}),
    ),
    ("D21", lambda r: crop(r, vendor_metadata={"n": REVEALED}), "pass_content_user_prompt", None),
    ("D22", lambda r: crop(r, identifier=SLUG), "pass_content_user_prompt", None),
    # ---- tool returns
    (
        "D24",
        lambda r: parts(r, ToolReturnPart("lookup_count", 7, tool_call_id=call_id(r))),
        "pass_content_tool_return",
        None,
    ),
    (
        "D25a",
        lambda r: parts(r, replace(retried(r), metadata={"n": REVEALED})),
        "pass_content_field_unknown",
        None,
    ),
    (
        "D25b",
        lambda r: parts(r, replace(retried(r), tool_kind=SLUG)),
        "pass_content_field_unknown",
        None,
    ),
    (
        "D26",
        lambda r: parts(r, ToolReturnPart("final_result", REVEALED, tool_call_id=call_id(r))),
        "pass_content_tool_return",
        None,
    ),
    (
        "D27",
        lambda r: parts(
            r,
            ToolReturnPart(
                "final_result", int.from_bytes(REVEALED.encode()), tool_call_id=call_id(r)
            ),
        ),
        "pass_content_tool_return",
        None,
    ),
    (
        "D28a",
        lambda r: parts(r, replace(retried(r), outcome="failed")),
        "pass_content_retry",
        None,
    ),
    ("D28b", lambda r: parts(r, replace(retried(r), retry=None)), "pass_content_retry", None),
    (
        "D29",
        lambda r: parts(
            r,
            replace(
                retried(r),
                content=[{"type": "missing", "loc": ("content",), "msg": REVEALED, "input": {}}],
            ),
        ),
        "pass_content_retry",
        None,
    ),
    (
        "D45",
        lambda r: parts(r, replace(retried(r), retry=info("model_retry"))),
        "pass_content_retry",
        None,
    ),
    # ---- retry parts
    (
        "D30",
        lambda r: parts(
            r,
            RetryFeedbackPart(
                content=[{"type": "missing", "loc": ("x",), "msg": REVEALED, "input": {}}],
                retry=info(),
            ),
        ),
        "pass_content_retry",
        None,
    ),
    (
        "D31",
        lambda r: parts(r, RetryFeedbackPart(content=errors(r), retry=info("model_retry"))),
        "pass_content_retry",
        None,
    ),
    (
        "D32",
        lambda r: parts(r, legacy_retry(errors(r), tool_name="final_result", tool_call_id=SLUG)),
        "pass_content_retry",
        None,
    ),
    # ---- settings
    (
        "D33",
        lambda r: replace(r, settings={"extra_body": {"n": REVEALED}}),
        "pass_content_settings",
        None,
    ),
    ("D34", lambda r: replace(r, settings={"seed": 2**32}), "pass_content_settings", None),
    (
        "D35",
        lambda r: replace(r, settings={"max_tokens": 2**53 + 1}),
        "pass_content_settings",
        None,
    ),
    (
        "D36",
        lambda r: replace(r, settings={"temperature": math.inf}),
        "pass_content_settings",
        None,
    ),
    ("D46", lambda r: replace(r, settings=MappingProxyType({})), "pass_content_settings", None),
    # ---- function tool definitions
    (
        "D37",
        lambda r: params(r, function_tools=[shipped_tool(metadata={"n": REVEALED})]),
        "pass_content_tool_definition",
        None,
    ),
    (
        "D38",
        lambda r: params(r, function_tools=[shipped_tool(kind="output")]),
        "pass_content_tool_definition",
        None,
    ),
    (
        "D39",
        lambda r: params(r, function_tools=[shipped_tool()]),
        "pass_content_tool_definition",
        ("TOOL_DEFINITION_FIELDS", module.TOOL_DEFINITION_FIELDS - {"capability_id"}),
    ),
    # ---- instruction parts
    (
        "D42",
        lambda r: params(
            r, instruction_parts=[replace(p, name=SLUG) for p in r.params.instruction_parts or ()]
        ),
        "pass_content_field_unknown",
        None,
    ),
    (
        "D43",
        lambda r: params(
            r,
            instruction_parts=[
                replace(p, content=p.content + "\n" + REVEALED)
                for p in r.params.instruction_parts or ()
            ],
        ),
        "pass_content_instructions",
        None,
    ),
    # ---- the pass itself (S28-14)
    ("P1", lambda r: replace(r, granted=look_alike()), "pass_content_pass_part", None),
    ("P2", lambda r: replace(r, granted=unchecked()), "pass_content_pass_part", None),
    ("P3", lambda r: replace(r, granted=mutated_part()), "pass_content_pass_part", None),
    (
        "P4",
        lambda r: replace(r, granted=unchecked(*_pass().parts, "free text")),
        "pass_content_pass_part",
        None,
    ),
]


@pytest.mark.parametrize(
    ("change", "reason", "patch"),
    [pytest.param(c, reason, patch, id=rule) for rule, c, reason, patch in ROWS],
)
def test_llm_each_sub_rule_refuses_its_hostile_input(
    monkeypatch: pytest.MonkeyPatch, change: Change, reason: str, patch: Any
) -> None:
    if patch is not None:
        monkeypatch.setattr(module, patch[0], patch[1])
    assert check(change(base())) == reason


def test_llm_check_admits_the_base_requests() -> None:
    """The control: the captured requests, the shipped tool and a shipped crop are admitted."""
    request = base()
    assert check(request) is None
    first = _SEEN[0]
    assert check(Request(_pass(), list(first[0]), first[1], first[2])) is None
    assert check(params(request, function_tools=[shipped_tool()])) is None
    assert check(crop(request)) is None
    assert check(replace(request, settings={"seed": 2**32 - 1, "temperature": 0.5})) is None
    assert (
        check(parts(request, ToolReturnPart("final_result", 7, tool_call_id=call_id(request))))
        is None
    )
    assert (
        check(parts(request, ToolReturnPart("final_result", 2**53, tool_call_id=call_id(request))))
        is None
    )


def test_llm_shipped_definition_key_set_is_exact() -> None:
    """D40: a pass text is a definition only with exactly the four content keys.

    At ``check`` level this sub-rule is equivalent (a definition's canonical form always has
    exactly those four keys, so a text with more or fewer never equals one); it is tested here,
    at the helper, so that its removal is still seen.
    """
    text = package_fixture_manifest().load(TOOL_DEFINITION).text()
    assert len(_shipped_definitions([text])) == 1
    import json

    wider = json.dumps({**json.loads(text), "extra": REVEALED})
    narrower = json.dumps({k: v for k, v in json.loads(text).items() if k != "return_schema"})
    assert _shipped_definitions([wider, narrower, "[]", "not json"]) == frozenset()
