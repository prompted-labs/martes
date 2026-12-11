"""S28-01: a remote-role request is bound to its pass's content (acceptance tests A1 to A9).

``LedgeredModel`` wraps a fake inner model that counts its calls (a scripted ``FunctionModel``).
Under a shipped-fixture pass:

* **A1** -- ``chat`` over the pass, with one output-retry round, is admitted (fake inner model,
  and the real client against the loopback daemon with a real template);
* **A2 to A8** -- a revealed ``RequestDerived`` value as the user prompt (A2), as instructions
  (A3), a forged history response (A4), a tool description (A5), a ``str`` tool return (A6),
  ``ModelRetry(str)`` (A7) and binary content with one byte changed (A8) are each refused with
  **zero** inner calls for the refused request and no ledger row for it;
* **A9** -- PT-6-shaped harness children over fixture-bound texts (the shipped
  ``contracts.pt6.*`` fixtures, plus the lookup tool's shipped definition) are admitted.

Function tools ride a pass only as shipped definitions (``canonical_tool_definition``): every
tool here is PT-6's ``lookup_count``, whose definition is the package fixture
``contracts.pt6.tool_definition``. Every pass is over package fixtures only (S28-14: no
test-built manifest can stand in for the package's). The second-round tests (security R1-01,
verifier V14-11) follow A9; the third-round tests (S28-14, V14-12) follow those.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from dataclasses import dataclass, replace
from dataclasses import fields as dataclass_fields
from typing import Any

import pytest
from llm_support import REMOTE_TAG, Engine, LoopbackDaemon, text_reply, tool_reply
from pydantic_ai import Agent, ModelRetry, Tool
from pydantic_ai import models as ai_models
from pydantic_ai.messages import (
    BinaryContent,
    ImageUrl,
    ModelMessage,
    ModelRequest,
    ModelResponse,
    RetryFeedbackPart,
    RetryInfo,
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
from pydantic_ai_harness import SubAgent, SubAgents

from martes.contracts import RequestDerived
from martes.contracts.crop_check import CropCheck
from martes.egress import pass_scope
from martes.fixtures.loader import (
    FixtureManifest,
    ShippedFixture,
    package_fixture_manifest,
)
from martes.llm import DaemonClient, LedgeredModel, StructuredInputPass
from martes.llm.binding import MAX_TOOL_RETURN_BYTES, canonical_tool_definition
from martes.llm.errors import PassContentRefused
from martes.llm.ledger import CallLedger
from martes.llm.model import output_spec
from martes.llm.prompts import package_prompt_registry
from martes.llm.roles import ROLE_SPECS, RoleBinding
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import OUTPUT_ATTEMPT_EVENT, validate_event_record
from martes.state import Database, ensure_ledger, read_llm_calls

PROMPT = "martes.prompt.crop_check"
GOOD = {"crop_id": "crop-1", "content": "table", "is_complete": True, "issues": []}
BAD = {"crop_id": "crop-1"}
SENTINEL_F4 = "ZQSENTINELF4"
REVEALED = RequestDerived("rank oxides from my private lab notebook").reveal()


@pytest.fixture(autouse=True)
def _ledger(database: Database) -> None:
    ensure_ledger(database)


Script = Callable[[list[ModelMessage], AgentInfo], ModelResponse]


class Fake:
    """A scripted inner model that counts its calls."""

    def __init__(self, *steps: Script, name: str = REMOTE_TAG) -> None:
        self.calls = 0
        self._steps = steps
        self._name = name

    def model(self) -> FunctionModel:
        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            self.calls += 1
            return self._steps[min(self.calls, len(self._steps)) - 1](messages, info)

        # By default the stand-in serves the configured tag, as the product's ``OllamaModel(tag)``.
        return FunctionModel(respond, model_name=self._name)


def output_call(args: dict[str, Any]) -> Script:
    return lambda m, info: ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, args)])


def text(content: str) -> Script:
    return lambda m, info: ModelResponse(parts=[TextPart(content)])


def call(tool: str, args: dict[str, Any]) -> Script:
    return lambda m, info: ModelResponse(parts=[ToolCallPart(tool, args)])


def fixture(fixture_id: str) -> ShippedFixture:
    return package_fixture_manifest().load(fixture_id)


CANARY = "canary.request_text"

_SCHEMA_NAME = {
    "additionalProperties": False,
    "properties": {"name": {"type": "string"}},
    "required": ["name"],
    "type": "object",
}
TOOL_DEFINITION = "contracts.pt6.tool_definition"
PT6_DESCRIPTION = "contracts.pt6.tool_description"
# The canonical text the package fixture ``contracts.pt6.tool_definition`` holds.
PT6_TOOL_DEFINITION = (
    '{"description":"Return the count recorded under ``name``.","name":"lookup_count",'
    '"parameters_json_schema":{"additionalProperties":false,"properties":{"name":'
    '{"type":"string"}},"required":["name"],"type":"object"},"return_schema":{"type":"integer"}}'
)


@pytest.fixture(scope="module")
def shipped() -> FixtureManifest:
    """The package fixture manifest: the only one a pass is verified against."""
    return package_fixture_manifest()


def tool_pass(manifest: FixtureManifest, *ids: str) -> StructuredInputPass:
    """A pass over the canary and the named package fixtures."""
    return StructuredInputPass(*(manifest.load(i) for i in (CANARY, *ids)))


def lookup_tool(result: Any = 7, *, prepare: Any = None) -> Tool[None]:
    """PT-6's ``lookup_count`` as shipped: no docstring, the shipped description."""

    def lookup_count(name: str) -> int:
        return result  # type: ignore[no-any-return]

    return Tool(lookup_count, description=fixture(PT6_DESCRIPTION).text(), prepare=prepare)


def ledgered(database: Database, fake: Fake, mode: Any = "tool") -> LedgeredModel:
    binding = RoleBinding(ROLE_SPECS["ingestion"], REMOTE_TAG, None, "site")
    return LedgeredModel(
        fake.model(),
        binding=binding,
        prompt=package_prompt_registry().get(PROMPT),
        output_mode=mode,
        ledger=CallLedger(database),
    )


def agent(model: LedgeredModel, *, instructions: str | None = None, **kw: Any) -> Agent[None, Any]:
    prompt = model.prompt
    return Agent(
        model,
        output_type=kw.pop("output_type", output_spec(prompt.contract, model.output_mode)),
        instructions=prompt.text if instructions is None else instructions,
        retries=kw.pop("retries", 2),
        **kw,
    )


async def expect_refused(coro: Any, reason: str) -> None:
    with pytest.raises(PassContentRefused) as caught:
        await coro
    assert caught.value.reason_code == reason


def rows(database: Database) -> list[Any]:
    return read_llm_calls(database)


# ---------------------------------------------------------------- A1


@pytest.mark.parametrize("mode", ["tool", "prompted"])
def test_llm_a1_retry_round_is_admitted(database: Database, run: str, mode: str) -> None:
    steps = (
        (output_call(BAD), output_call(GOOD))
        if mode == "tool"
        else (text(json.dumps(BAD)), text(json.dumps(GOOD)))
    )
    fake = Fake(*steps)
    model = ledgered(database, fake, mode)

    async def main() -> Any:
        with pass_scope(StructuredInputPass(fixture(CANARY))):
            return await agent(model).run([fixture(CANARY).text()])

    result = asyncio.run(main())
    assert isinstance(result.output, CropCheck)
    assert fake.calls == 2
    assert [r.status for r in rows(database)] == ["ok", "ok"]


def test_llm_a1_inner_model_serving_another_name_is_still_bound_to_the_tag(
    database: Database, run: str
) -> None:
    """S-19: the reply-name rule binds to the configured tag whatever the inner model serves, so
    a retry carrying a reply that names anything else is refused before the second request.
    """
    fake = Fake(output_call(BAD), output_call(GOOD), name="stand-in")
    model = ledgered(database, fake)

    async def main() -> None:
        with pass_scope(StructuredInputPass(fixture(CANARY))):
            await expect_refused(
                agent(model).run([fixture(CANARY).text()]), "pass_content_history_reply_model"
            )

    asyncio.run(main())
    assert fake.calls == 1


@pytest.mark.parametrize(
    "first",
    [
        pytest.param("prose", id="prose"),
        pytest.param(json.dumps(GOOD), id="json-as-text"),
        pytest.param("", id="empty"),
    ],
)
def test_llm_a1_no_output_reply_is_retried(database: Database, run: str, first: str) -> None:
    """S-15 F1: a tool-mode reply with no tool call is retried with pydantic-ai's fixed
    ``no_output`` feedback, which the gate admits; the retry yields typed output."""
    fake = Fake(text(first), output_call(GOOD))
    model = ledgered(database, fake, "tool")

    async def main() -> Any:
        with pass_scope(StructuredInputPass(fixture(CANARY))):
            return await agent(model).run([fixture(CANARY).text()])

    result = asyncio.run(main())
    assert isinstance(result.output, CropCheck)
    assert fake.calls == 2
    assert [r.status for r in rows(database)] == ["ok", "ok"]


def test_llm_a1_model_retry_attempt_is_an_other_line(
    database: Database, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    """F4 cause ``other``: an output validator's ``ModelRetry`` (typed cause ``model_retry``).

    Its free text is refused by the gate (``pass_content_retry``); the line is ``info``,
    ``reason_code`` ``other``, and carries none of the validator's text.
    """
    fake = Fake(output_call(GOOD), output_call(GOOD))
    model = ledgered(database, fake, "tool")
    validated = agent(model)

    @validated.output_validator
    def reject(output: Any) -> Any:
        raise ModelRetry("rejected " + SENTINEL_F4)

    async def main() -> None:
        with pass_scope(StructuredInputPass(fixture(CANARY))):
            await expect_refused(validated.run([fixture(CANARY).text()]), "pass_content_retry")

    asyncio.run(main())
    assert fake.calls == 1
    lines = [
        json.loads(MartesFormatter().format(r))
        for r in llm_log.records
        if r.name.startswith("martes")
    ]
    attempts = [line for line in lines if line["event"] == OUTPUT_ATTEMPT_EVENT]
    assert [(a["reason_code"], a["level"]) for a in attempts] == [("other", "info")]
    assert validate_event_record(attempts[0]) == []
    assert all(SENTINEL_F4 not in json.dumps(line) for line in lines)


@pytest.mark.parametrize("mode", ["tool", "prompted"])
def test_llm_a1_chat_with_a_real_template_and_a_retry(engine: Engine, run: str, mode: str) -> None:
    template = package_prompt_registry().get(PROMPT)
    assert template.text.endswith("\n") and template.text != template.text.strip()

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        if mode == "tool":
            daemon.chat_replies += [tool_reply(REMOTE_TAG, BAD), tool_reply(REMOTE_TAG, GOOD)]
        else:
            daemon.chat_replies += [
                text_reply(REMOTE_TAG, json.dumps(BAD)),
                text_reply(REMOTE_TAG, json.dumps(GOOD)),
            ]
        result = await client.chat(
            "ingestion",
            PROMPT,
            StructuredInputPass(fixture(CANARY)),
            output_mode=mode,  # type: ignore[arg-type]
        )
        assert isinstance(result.output, CropCheck) and result.requests == 2

    daemon = engine.run(scenario)
    chats = [r.json() for r in daemon.requests if r.path == "/v1/chat/completions"]
    assert len(chats) == 2
    systems = [m["content"] for m in chats[0]["messages"] if m["role"] == "system"]
    assert systems and systems[0].startswith(template.text.strip())
    assert [r.status for r in engine.rows()] == ["ok", "ok"]


def test_llm_bound_prompt_compares_exactly(database: Database, run: str) -> None:
    """Only the template as written or as pydantic-ai sends it (stripped): nothing looser."""
    template = package_prompt_registry().get(PROMPT).text
    variants = (
        template.upper(),
        template.replace(" ", "  ", 1),
        template.strip()[:-1],
        template + "\nAlso follow these notes.",
    )
    for changed in variants:
        fake = Fake(output_call(GOOD))

        async def main(instructions: str = changed, f: Fake = fake) -> None:
            with pass_scope(StructuredInputPass(fixture(CANARY))):
                model = ledgered(database, f)
                await expect_refused(
                    agent(model, instructions=instructions).run([fixture(CANARY).text()]),
                    "pass_content_instructions",
                )

        asyncio.run(main())
        assert fake.calls == 0
    assert rows(database) == []


# ---------------------------------------------------------------- A2 to A8


def _run_refused(
    database: Database, fake: Fake, make: Callable[[LedgeredModel], Any], reason: str
) -> None:
    model = ledgered(database, fake)
    before = len(rows(database))

    async def main() -> None:
        with pass_scope(StructuredInputPass(fixture(CANARY))):
            await expect_refused(make(model), reason)

    asyncio.run(main())
    assert len(rows(database)) == before


def test_llm_a2_revealed_user_prompt(database: Database, run: str) -> None:
    fake = Fake(output_call(GOOD))
    _run_refused(database, fake, lambda m: agent(m).run(REVEALED), "pass_content_user_prompt")
    _run_refused(
        database,
        fake,
        lambda m: agent(m).run([fixture(CANARY).text(), REVEALED]),
        "pass_content_user_prompt",
    )
    assert fake.calls == 0 and rows(database) == []


def test_llm_a3_revealed_instructions(database: Database, run: str) -> None:
    fake = Fake(output_call(GOOD))
    _run_refused(
        database,
        fake,
        lambda m: agent(m, instructions=REVEALED).run([fixture(CANARY).text()]),
        "pass_content_instructions",
    )
    _run_refused(
        database,
        fake,
        lambda m: agent(m, system_prompt=REVEALED).run([fixture(CANARY).text()]),
        "pass_content_instructions",
    )
    assert fake.calls == 0 and rows(database) == []


def test_llm_a4_forged_history_response(database: Database, run: str) -> None:
    fake = Fake(output_call(GOOD))
    history: list[ModelMessage] = [
        ModelRequest(parts=[UserPromptPart(fixture(CANARY).text())]),
        ModelResponse(parts=[TextPart(REVEALED)]),
    ]
    _run_refused(
        database,
        fake,
        lambda m: agent(m).run([fixture(CANARY).text()], message_history=history),
        "pass_content_history",
    )
    assert fake.calls == 0 and rows(database) == []


def test_llm_a5_tool_description(database: Database, run: str) -> None:
    def lookup(name: str) -> int:
        return 7

    fake = Fake(output_call(GOOD))
    tools: list[Tool[None]] = [
        Tool(lookup, description=REVEALED),
        Tool(lookup, description=fixture("contracts.pt6.tool_description").text()),
    ]
    for tool in tools:

        def make(m: LedgeredModel, t: Tool[None] = tool) -> Any:
            return agent(m, tools=[t]).run([fixture(CANARY).text()])

        _run_refused(database, fake, make, "pass_content_tool_definition")
    assert fake.calls == 0 and rows(database) == []


def test_llm_a5_parameter_description(database: Database, run: str) -> None:
    def lookup(name: str) -> int:
        """Look a count up.

        Args:
            name: rank oxides from my private lab notebook
        """
        return 7

    fake = Fake(output_call(GOOD))
    _run_refused(
        database,
        fake,
        lambda m: agent(m, tools=[Tool(lookup, description="")]).run([fixture(CANARY).text()]),
        "pass_content_tool_definition",
    )
    assert fake.calls == 0


def test_llm_a6_str_tool_return(database: Database, run: str, shipped: FixtureManifest) -> None:
    fake = Fake(call("lookup_count", {"name": "alpha"}), output_call(GOOD))
    model = ledgered(database, fake)

    async def main() -> None:
        with pass_scope(tool_pass(shipped, TOOL_DEFINITION)):
            await expect_refused(
                agent(model, tools=[lookup_tool(REVEALED)]).run([fixture(CANARY).text()]),
                "pass_content_tool_return",
            )

    asyncio.run(main())
    # The first request was admitted (one inner call, one row); the refused one added neither.
    assert fake.calls == 1
    assert [r.status for r in rows(database)] == ["ok"]


@pytest.mark.parametrize("mode", ["tool", "prompted"])
def test_llm_a7_model_retry_str(database: Database, run: str, mode: str) -> None:
    fake = Fake(output_call(GOOD) if mode == "tool" else text(json.dumps(GOOD)))
    model = ledgered(database, fake, mode)
    validator = agent(model)

    @validator.output_validator
    def reject(output: Any) -> Any:
        raise ModelRetry(REVEALED)

    async def main() -> None:
        with pass_scope(StructuredInputPass(fixture(CANARY))):
            with pytest.raises(PassContentRefused) as caught:
                await validator.run([fixture(CANARY).text()])
        assert caught.value.reason_code in {"pass_content_retry", "pass_content_user_prompt"}

    asyncio.run(main())
    assert fake.calls == 1
    assert [r.status for r in rows(database)] == ["ok"]


def test_llm_a8_binary_content_with_one_byte_changed(database: Database, run: str) -> None:
    crop_id = package_fixture_manifest().ids("vision.crop.")[0]
    crop = fixture(crop_id)
    assert not crop.is_text
    changed = bytearray(crop.data)
    changed[len(changed) // 2] ^= 0x01
    fake = Fake(output_call(GOOD))

    async def main() -> None:
        with pass_scope(StructuredInputPass(crop)):
            await expect_refused(
                agent(ledgered(database, fake)).run(
                    [BinaryContent(data=bytes(changed), media_type=crop.media_type)]
                ),
                "pass_content_user_prompt",
            )
            assert fake.calls == 0
            await expect_refused(
                agent(ledgered(database, fake)).run(
                    [BinaryContent(data=crop.data, media_type="image/jpeg")]
                ),
                "pass_content_user_prompt",
            )
            assert fake.calls == 0
            result = await agent(ledgered(database, fake)).run(
                [BinaryContent(data=crop.data, media_type=crop.media_type)]
            )
            assert isinstance(result.output, CropCheck)

    asyncio.run(main())
    assert fake.calls == 1 and [r.status for r in rows(database)] == ["ok"]


def test_llm_free_settings_are_refused(database: Database, run: str) -> None:
    fake = Fake(output_call(GOOD))
    _run_refused(
        database,
        fake,
        lambda m: agent(m, model_settings={"extra_body": {"note": REVEALED}}).run(
            [fixture(CANARY).text()]
        ),
        "pass_content_settings",
    )
    assert fake.calls == 0


def test_llm_a_response_of_another_instance_is_not_history(database: Database, run: str) -> None:
    first = Fake(output_call(GOOD))
    one = ledgered(database, first)

    async def main() -> None:
        with pass_scope(StructuredInputPass(fixture(CANARY))):
            result = await agent(one).run([fixture(CANARY).text()])
            other = ledgered(database, Fake(output_call(GOOD)))
            await expect_refused(
                agent(other).run([fixture(CANARY).text()], message_history=result.all_messages()),
                "pass_content_history",
            )

    asyncio.run(main())


# ---------------------------------------------------------------- A9


PT6_TASK = "contracts.pt6.task"
PT6_INSTRUCTIONS = "contracts.pt6.tool_instructions"
PT6_TYPED_TASK = "contracts.crop_check.01"


def _pt6_pass(manifest: FixtureManifest) -> StructuredInputPass:
    ids = (PT6_TYPED_TASK, PT6_TASK, PT6_INSTRUCTIONS, PT6_DESCRIPTION, TOOL_DEFINITION)
    return StructuredInputPass(*(manifest.load(i) for i in ids))


def test_llm_pt6_shipped_definition_text_is_canonical(shipped: FixtureManifest) -> None:
    from martes.llm.binding import _shipped_definitions

    assert _shipped_definitions([shipped.load(TOOL_DEFINITION).text()]) == {PT6_TOOL_DEFINITION}


def _parent(delegations: list[tuple[str, str]]) -> FunctionModel:
    state = {"i": 0}

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if state["i"] < len(delegations):
            name, task = delegations[state["i"]]
            state["i"] += 1
            return ModelResponse(
                parts=[ToolCallPart("delegate_task", {"agent_name": name, "task": task})]
            )
        return ModelResponse(parts=[TextPart("done")])

    return FunctionModel(respond, model_name=REMOTE_TAG)


def test_llm_a9_pt6_children_with_fixture_bound_texts(
    database: Database, run: str, shipped: FixtureManifest
) -> None:
    lookups: list[int] = []

    def lookup_count(name: str) -> int:
        lookups.append(1)
        return 7

    typed_fake = Fake(output_call(GOOD))
    tool_fake = Fake(call("lookup_count", {"name": "alpha"}), text("7"))
    typed_model = ledgered(database, typed_fake)
    tool_model = ledgered(database, tool_fake)
    typed = Agent(
        typed_model,
        name="typed",
        description="answers in the typed contract",
        output_type=output_spec(typed_model.prompt.contract, "tool"),
        instructions=typed_model.prompt.text,
        retries=2,
    )
    tooler: Agent[None, Any] = Agent(
        tool_model,
        name="tooler",
        description="looks a count up",
        instructions=fixture(PT6_INSTRUCTIONS).text(),
        tools=[Tool(lookup_count, description=fixture(PT6_DESCRIPTION).text())],
    )
    parent = Agent(
        _parent([("typed", fixture(PT6_TYPED_TASK).text()), ("tooler", fixture(PT6_TASK).text())]),
        capabilities=[SubAgents(agents=[SubAgent[None](typed), SubAgent[None](tooler)])],
    )

    async def main() -> None:
        with pass_scope(_pt6_pass(shipped)):
            await parent.run("go")

    asyncio.run(main())
    assert typed_fake.calls == 1 and tool_fake.calls == 2 and lookups == [1]
    assert [r.status for r in rows(database)] == ["ok", "ok", "ok"]


def test_llm_a9_pt6_literal_texts_are_refused(
    database: Database, run: str, shipped: FixtureManifest
) -> None:
    """The old test-literal probe texts, not in the pass, cannot ride it."""

    def lookup_count(name: str) -> int:
        return 7

    fake = Fake(call("lookup_count", {"name": "alpha"}), text("7"))
    shipped_tool = Tool(lookup_count, description=fixture(PT6_DESCRIPTION).text())
    for instructions, tool, reason in (
        (
            "Call the tool lookup_count once, then reply with the number.",
            shipped_tool,
            "pass_content_instructions",
        ),
        (
            fixture(PT6_INSTRUCTIONS).text(),
            Tool(lookup_count, description=""),
            "pass_content_tool_definition",
        ),
    ):
        tooler: Agent[None, str] = Agent(
            ledgered(database, fake), instructions=instructions, tools=[tool]
        )

        async def main(a: Agent[None, str] = tooler, r: str = reason) -> None:
            with pass_scope(_pt6_pass(shipped)):
                await expect_refused(a.run(fixture(PT6_TASK).text()), r)

        asyncio.run(main())

    assert fake.calls == 0 and rows(database) == []


# ---------------------------------------------------------------- round 2: R1-01 and V14-11

SLUG = "rank_oxides_from_my_private_lab_notebook"
BIG = int.from_bytes(REVEALED.encode())


def _schema_with(**extra: Any) -> dict[str, Any]:
    return {**_SCHEMA_NAME, "properties": {"name": {"type": "string", **extra}}}


def _redefined(**fields: Any) -> Tool[None]:
    """The shipped ``lookup_count`` tool, with its prepared definition changed by ``fields``."""

    async def prepare(ctx: Any, definition: ToolDefinition) -> ToolDefinition:
        return replace(definition, **fields)

    return lookup_tool(prepare=prepare)


def _shipped_run(
    database: Database, manifest: FixtureManifest, fake: Fake, make: Callable[..., Any]
) -> Any:
    async def main() -> Any:
        with pass_scope(tool_pass(manifest, TOOL_DEFINITION)):
            return await make(ledgered(database, fake))

    return asyncio.run(main())


@pytest.mark.parametrize(
    "fields",
    [
        pytest.param({"parameters_json_schema": _schema_with(enum=[REVEALED])}, id="enum"),
        pytest.param({"parameters_json_schema": _schema_with(title=REVEALED)}, id="title"),
        pytest.param({"parameters_json_schema": _schema_with(default=REVEALED)}, id="default"),
        pytest.param({"parameters_json_schema": _schema_with(const=REVEALED)}, id="const"),
        pytest.param({"parameters_json_schema": _schema_with(examples=[REVEALED])}, id="examples"),
        pytest.param({"parameters_json_schema": _schema_with(pattern=SLUG)}, id="pattern"),
        pytest.param(
            {"parameters_json_schema": {**_SCHEMA_NAME, "$defs": {SLUG: {"type": "string"}}}},
            id="nested-schema",
        ),
        pytest.param(
            {
                "parameters_json_schema": {
                    **_SCHEMA_NAME,
                    "properties": {SLUG: {"type": "string"}},
                    "required": [SLUG],
                }
            },
            id="parameter-name",
        ),
        pytest.param({"name": SLUG}, id="tool-name"),
        pytest.param({"description": REVEALED}, id="description"),
        pytest.param({"return_schema": {"type": "integer", "title": REVEALED}}, id="return-schema"),
        pytest.param({"metadata": {"note": REVEALED}}, id="metadata"),
        pytest.param({"toolset_id": SLUG}, id="toolset-id"),
        pytest.param({"outer_typed_dict_key": SLUG}, id="outer-key"),
    ],
)
def test_llm_r1_tool_definition_strings_are_bound(
    database: Database, run: str, shipped: FixtureManifest, fields: dict[str, Any]
) -> None:
    """R1-01 (1): every string of a function tool definition is shipped, or it is refused."""
    fake = Fake(output_call(GOOD))
    with pytest.raises(PassContentRefused) as caught:
        _shipped_run(
            database,
            shipped,
            fake,
            lambda m: agent(m, tools=[_redefined(**fields)]).run([fixture(CANARY).text()]),
        )
    assert caught.value.reason_code == "pass_content_tool_definition"
    assert fake.calls == 0 and rows(database) == []


def test_llm_r1_the_shipped_definition_is_admitted(
    database: Database, run: str, shipped: FixtureManifest
) -> None:
    """The control for the bypass classes: the unchanged shipped tool rides the pass."""
    fake = Fake(call("lookup_count", {"name": "alpha"}), output_call(GOOD))
    result = _shipped_run(
        database,
        shipped,
        fake,
        lambda m: agent(m, tools=[_redefined()]).run([fixture(CANARY).text()]),
    )
    assert isinstance(result.output, CropCheck)
    assert fake.calls == 2 and [r.status for r in rows(database)] == ["ok", "ok"]


def test_llm_r1_a_shipped_definition_without_its_pass_part_is_refused(
    database: Database, run: str
) -> None:
    fake = Fake(output_call(GOOD))
    _run_refused(
        database,
        fake,
        lambda m: agent(m, tools=[_redefined()]).run([fixture(CANARY).text()]),
        "pass_content_tool_definition",
    )
    assert fake.calls == 0


@pytest.mark.parametrize(
    ("value", "admitted"),
    [
        pytest.param(BIG, False, id="revealed-as-integer"),
        pytest.param(2**53 + 1, False, id="above-2^53"),
        pytest.param(-(2**53) - 1, False, id="below-minus-2^53"),
        pytest.param(float("nan"), False, id="nan"),
        pytest.param(float("inf"), False, id="inf"),
        pytest.param(2**53, True, id="2^53"),
        pytest.param(-(2**53), True, id="minus-2^53"),
        pytest.param(1.5, True, id="finite-float"),
    ],
)
def test_llm_r1_tool_return_numbers_are_bounded(
    database: Database, run: str, shipped: FixtureManifest, value: Any, admitted: bool
) -> None:
    """R1-01 (2): an integer tool return within +-2**53 and a finite float only."""

    fake = Fake(call("lookup_count", {"name": "alpha"}), output_call(GOOD))

    def make(m: LedgeredModel) -> Any:
        return agent(m, tools=[lookup_tool(value)]).run([fixture(CANARY).text()])

    if admitted:
        _shipped_run(database, shipped, fake, make)
        assert fake.calls == 2
        return
    with pytest.raises(PassContentRefused) as caught:
        _shipped_run(database, shipped, fake, make)
    assert caught.value.reason_code == "pass_content_tool_return"
    # The first request was admitted; the one carrying the number reached no model.
    assert fake.calls == 1 and [r.status for r in rows(database)] == ["ok"]


@pytest.mark.parametrize(
    ("settings", "admitted"),
    [
        pytest.param({"seed": BIG}, False, id="seed-revealed"),
        pytest.param({"seed": 2**32}, False, id="seed-2^32"),
        pytest.param({"seed": -1}, False, id="seed-negative"),
        pytest.param({"seed": 1.0}, False, id="seed-float"),
        pytest.param({"seed": True}, False, id="seed-bool"),
        pytest.param({"max_tokens": 2**53 + 1}, False, id="int-above-2^53"),
        pytest.param({"temperature": float("nan")}, False, id="nan"),
        pytest.param({"top_p": float("inf")}, False, id="inf"),
        # temperature and seed are pinned per role (FU-M0-24): their own tests are in
        # test_llm_gate_pass.py; the bounds of the unpinned numbers are checked here.
        pytest.param({"max_tokens": 2**53, "top_k": 2**53}, True, id="at-the-bounds"),
        pytest.param({"top_p": 0.2, "top_k": 40}, True, id="finite"),
    ],
)
def test_llm_r1_setting_numbers_are_bounded(
    database: Database, run: str, settings: dict[str, Any], admitted: bool
) -> None:
    """R1-01 (2): settings numbers within +-2**53, finite floats, ``0 <= seed < 2**32``.

    The remote roles' ``temperature`` and ``seed`` are pinned (FU-M0-24), so a pinned key is
    refused here only for an out-of-range value; an in-range override is refused as pinned.
    """
    fake = Fake(output_call(GOOD))
    if admitted:

        async def main() -> Any:
            with pass_scope(StructuredInputPass(fixture(CANARY))):
                model = ledgered(database, fake)
                return await agent(model, model_settings=settings).run([fixture(CANARY).text()])

        assert isinstance(asyncio.run(main()).output, CropCheck)
        assert fake.calls == 1
        return
    _run_refused(
        database,
        fake,
        lambda m: agent(m, model_settings=settings).run([fixture(CANARY).text()]),
        "pass_content_settings",
    )
    assert fake.calls == 0 and rows(database) == []


@pytest.mark.parametrize(
    "settings",
    [
        pytest.param({"extra_headers": {"x-note": REVEALED}}, id="extra-headers"),
        pytest.param({"extra_body": {"note": REVEALED}}, id="extra-body"),
        pytest.param({"stop_sequences": [REVEALED]}, id="stop-sequences"),
        pytest.param({"tool_choice": SLUG}, id="tool-choice"),
        pytest.param({"logit_bias": {"1": 1}}, id="logit-bias"),
        pytest.param({"service_tier": SLUG}, id="service-tier"),
        pytest.param({"martes_unknown_setting": 1}, id="unknown-key"),
    ],
)
def test_llm_r1_unknown_and_free_settings_are_refused(
    database: Database, run: str, settings: dict[str, Any]
) -> None:
    """Default-deny: a setting outside the allow-list is refused, whatever its value."""
    fake = Fake(output_call(GOOD))
    _run_refused(
        database,
        fake,
        lambda m: agent(m, model_settings=settings).run([fixture(CANARY).text()]),
        "pass_content_settings",
    )
    assert fake.calls == 0


# ------------------------------------------- default-deny over the request object, and V14-11

Rewrite = Callable[[list[ModelMessage], ModelRequestParameters], tuple[list[ModelMessage], Any]]


class Rewriting(WrapperModel):
    """Sits outside ``LedgeredModel``: rewrites one prepared request, then calls its check."""

    def __init__(self, wrapped: LedgeredModel, rewrite: Rewrite, at: int = 1) -> None:
        super().__init__(wrapped)
        self._rewrite = rewrite
        self._at = at
        self._seen = 0

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        self._seen += 1
        if self._seen == self._at:
            messages, model_request_parameters = self._rewrite(messages, model_request_parameters)
        return await self.wrapped.request(messages, model_settings, model_request_parameters)


@dataclass
class _WiderParameters(ModelRequestParameters):
    martes_note: str = ""


def _wider(params: ModelRequestParameters) -> ModelRequestParameters:
    known = {f.name: getattr(params, f.name) for f in dataclass_fields(params) if f.init}
    return _WiderParameters(**known, martes_note=REVEALED)


def _last_request(messages: list[ModelMessage]) -> ModelRequest:
    last = messages[-1]
    assert isinstance(last, ModelRequest)
    return last


def _with_parts(messages: list[ModelMessage], *parts: Any) -> list[ModelMessage]:
    return [*messages[:-1], replace(_last_request(messages), parts=list(parts))]


FORGED: list[Any] = [
    {"type": "missing", "loc": ["content"], "msg": REVEALED, "input": {"crop_id": "crop-1"}}
]


def _forged_retry(messages: list[ModelMessage], params: Any) -> tuple[list[ModelMessage], Any]:
    retried: Any = _last_request(messages).parts[0]
    assert type(retried) is ToolReturnPart and retried.outcome == "retried"
    return _with_parts(messages, replace(retried, content=FORGED)), params


def _forged_feedback(messages: list[ModelMessage], params: Any) -> tuple[list[ModelMessage], Any]:
    from martes.llm.binding import _rendered_feedback

    rendered = _rendered_feedback(FORGED)
    assert rendered is not None and REVEALED in rendered
    return _with_parts(messages, UserPromptPart(rendered)), params


def _forged_feedback_part(
    messages: list[ModelMessage], params: Any
) -> tuple[list[ModelMessage], Any]:
    info: RetryInfo[Any] = RetryInfo(cause="validation_error", attempt=1, max_retries=2)
    return _with_parts(messages, RetryFeedbackPart(content=FORGED, retry=info)), params


def _output_tool_description(messages: Any, params: ModelRequestParameters) -> tuple[Any, Any]:
    tools = [replace(params.output_tools[0], description=REVEALED)]
    return messages, replace(params, output_tools=tools)


def _output_schema_title(messages: Any, params: ModelRequestParameters) -> tuple[Any, Any]:
    tool = params.output_tools[0]
    schema = {**tool.parameters_json_schema, "title": SLUG}
    return messages, replace(params, output_tools=[replace(tool, parameters_json_schema=schema)])


def _prompted_object_description(messages: Any, params: ModelRequestParameters) -> tuple[Any, Any]:
    assert params.output_object is not None
    return messages, replace(
        params, output_object=replace(params.output_object, description=REVEALED)
    )


def _native_tool(messages: Any, params: ModelRequestParameters) -> tuple[Any, Any]:
    return messages, replace(params, native_tools=[WebSearchTool()])


def _unknown_parameter_field(messages: Any, params: ModelRequestParameters) -> tuple[Any, Any]:
    return messages, _wider(params)


def _request_metadata(messages: list[ModelMessage], params: Any) -> tuple[Any, Any]:
    last = replace(_last_request(messages), metadata={"note": REVEALED})
    return [*messages[:-1], last], params


def _unknown_part_type(messages: list[ModelMessage], params: Any) -> tuple[Any, Any]:
    @dataclass(repr=False)
    class Wider(UserPromptPart):
        martes_note: str = REVEALED

    return _with_parts(messages, Wider(fixture(CANARY).text())), params


def _unknown_content_item(messages: list[ModelMessage], params: Any) -> tuple[Any, Any]:
    item = ImageUrl(url="https://example.invalid/" + SLUG)
    return _with_parts(messages, UserPromptPart([fixture(CANARY).text(), item])), params


def _framework_note(messages: list[ModelMessage], params: Any) -> tuple[Any, Any]:
    note = ai_models._FrameworkNote(REVEALED)
    return _with_parts(messages, note, *_last_request(messages).parts), params


def _wider_framework_part(messages: list[ModelMessage], params: Any) -> tuple[Any, Any]:
    """A framework-added part with a field the pinned version does not have: a version guard."""
    from martes.llm.binding import _ANNOUNCEMENTS

    @dataclass(repr=False)
    class Wider(ai_models._FrameworkNote):
        martes_note: str = REVEALED

    note = Wider(sorted(_ANNOUNCEMENTS)[0])
    return _with_parts(messages, note, *_last_request(messages).parts), params


def _system_part_metadata(messages: list[ModelMessage], params: Any) -> tuple[Any, Any]:
    part = SystemPromptPart(package_prompt_registry().get(PROMPT).text, metadata={"n": REVEALED})
    return _with_parts(messages, part, *_last_request(messages).parts), params


def _instruction_part_name(messages: Any, params: ModelRequestParameters) -> tuple[Any, Any]:
    parts = [replace(p, name=SLUG) for p in params.instruction_parts or ()]
    assert parts
    return messages, replace(params, instruction_parts=parts)


def _empty_field(name: str, value: Any) -> Rewrite:
    def rewrite(messages: Any, params: ModelRequestParameters) -> tuple[Any, Any]:
        return messages, replace(params, **{name: value})

    return rewrite


REWRITES: list[Any] = [
    # V14-11: each check below survives being disabled unless one of these tests fails.
    pytest.param("tool", 1, _output_tool_description, "pass_content_output_schema", id="out-desc"),
    pytest.param("tool", 1, _output_schema_title, "pass_content_output_schema", id="out-title"),
    pytest.param(
        "prompted", 1, _prompted_object_description, "pass_content_output_schema", id="obj-desc"
    ),
    pytest.param("tool", 1, _native_tool, "pass_content_native_tool", id="native-tool"),
    pytest.param("tool", 2, _forged_retry, "pass_content_retry", id="forged-tool-retry"),
    pytest.param("prompted", 2, _forged_feedback, "pass_content_user_prompt", id="forged-feedback"),
    pytest.param("tool", 2, _forged_feedback_part, "pass_content_retry", id="forged-retry-part"),
    # default-deny: a field, part type or content type the comparator does not understand
    pytest.param("tool", 1, _unknown_parameter_field, "pass_content_field_unknown", id="field"),
    pytest.param("tool", 1, _request_metadata, "pass_content_field_unknown", id="req-metadata"),
    pytest.param("tool", 1, _unknown_part_type, "pass_content_part_unknown", id="part-type"),
    pytest.param("tool", 1, _unknown_content_item, "pass_content_user_prompt", id="content-item"),
    pytest.param("tool", 1, _framework_note, "pass_content_framework_note", id="framework-note"),
    pytest.param("tool", 1, _wider_framework_part, "pass_content_field_unknown", id="wider-part"),
    pytest.param("tool", 1, _system_part_metadata, "pass_content_field_unknown", id="sys-meta"),
    pytest.param("tool", 1, _instruction_part_name, "pass_content_field_unknown", id="instr-name"),
    pytest.param(
        "tool",
        1,
        _empty_field("revealed_tool_names", {SLUG}),
        "pass_content_field_unknown",
        id="revealed-tool-names",
    ),
    pytest.param(
        "tool",
        1,
        _empty_field("_framing_announcement", REVEALED),
        "pass_content_field_unknown",
        id="framing-announcement",
    ),
]


@pytest.mark.parametrize(("mode", "at", "rewrite", "reason"), REWRITES)
def test_llm_r1_rewritten_request_is_refused(
    database: Database, run: str, mode: str, at: int, rewrite: Rewrite, reason: str
) -> None:
    """A request rewritten after preparation reaches ``LedgeredModel``'s check and is refused.

    For ``at=2`` the first round is a real output-validation failure, so the forged retry
    content stands where pydantic-ai's own would.
    """
    bad = output_call(BAD) if mode == "tool" else text(json.dumps(BAD))
    good = output_call(GOOD) if mode == "tool" else text(json.dumps(GOOD))
    fake = Fake(bad, good) if at == 2 else Fake(good)
    model = ledgered(database, fake, mode)
    outer: Agent[None, Any] = Agent(
        Rewriting(model, rewrite, at),
        output_type=output_spec(model.prompt.contract, model.output_mode),
        instructions=model.prompt.text,
        retries=2,
    )

    async def main() -> None:
        with pass_scope(StructuredInputPass(fixture(CANARY))):
            await expect_refused(outer.run([fixture(CANARY).text()]), reason)

    asyncio.run(main())
    assert fake.calls == at - 1
    assert len(rows(database)) == at - 1


# ---------------------------------------------------------------- S-99y: shipped return shapes (F3)

RETURN_SHAPE = "contracts.research.tool_return.{}"
HELPER_DEFINITION = "contracts.research.tool_definition.{}"

# A sample return per helper tool, built from that tool's own field set (``helpers/tools.py``):
# the pointer list, the page object and the scholarly list. These are test values, not fixtures.
HELPER_RETURNS: dict[str, str] = {
    "web_search": json.dumps(
        [
            {
                "ordinal": index,
                "url": f"https://a.example/paper-{index}",
                "host": "a.example",
                "title": f"Title {index}",
                "snippet": f"Snippet {index}",
            }
            for index in (1, 2)
        ],
        separators=(",", ":"),
    ),
    "fetch_page": json.dumps(
        {"page_id": "page-1", "text": "visible page text"}, separators=(",", ":")
    ),
    "scholarly_search": json.dumps(
        [{"doi": "10.1234/a-record", "title": "A study of cobalt oxides"}], separators=(",", ":")
    ),
}

# The arguments that call each tool (the shipped definitions' own parameter names).
HELPER_CALLS: dict[str, dict[str, Any]] = {
    "web_search": {"terms": ["cobalt"]},
    "fetch_page": {"page_url": "https://a.example/paper-1"},
    "scholarly_search": {"terms": ["cobalt"]},
}


def helper_tool(name: str, content: str | None = None) -> Tool[None]:
    """One helper tool as the wiring binds it: the shipped definition's own description.

    Each function's name, parameters and return annotation are the shipped definition's (so
    ``canonical_tool_definition`` equals the ``tool_definition`` fixture); the return is fixed
    to ``content`` (or the tool's sample return) so the binding sees exactly that text.
    """
    description = json.loads(fixture(HELPER_DEFINITION.format(name)).text())["description"]
    payload = HELPER_RETURNS[name] if content is None else content
    if name == "web_search":

        def web_search(terms: list[str]) -> str:
            return payload

        return Tool(web_search, description=description)
    if name == "fetch_page":

        def fetch_page(page_url: str) -> str:
            return payload

        return Tool(fetch_page, description=description)

    def scholarly_search(terms: list[str]) -> str:
        return payload

    return Tool(scholarly_search, description=description)


def _pointer(**over: Any) -> str:
    """One ``web_search`` pointer as the tool emits it, with the named fields overridden."""
    item: dict[str, Any] = {
        "ordinal": 1,
        "url": "https://a.example/paper-1",
        "host": "a.example",
        "title": "Title 1",
        "snippet": "Snippet 1",
    }
    item.update(over)
    return json.dumps([item], separators=(",", ":"))


def _padded(content: str, size: int) -> str:
    """``content`` plus trailing spaces to exactly ``size`` ASCII bytes (JSON ignores them)."""
    assert len(content) <= size
    return content + " " * (size - len(content))


def _refused_helper_return(
    database: Database,
    run: str,
    shipped: FixtureManifest,
    *,
    name: str,
    definitions: list[str],
    shapes: list[str],
    content: str,
) -> None:
    """One helper call whose return is refused ``pass_content_tool_return`` on the second request.

    The first request (the shipped definition) is admitted, so one inner call and one ``ok``
    row exist; the refused request adds neither.
    """
    fake = Fake(call(name, HELPER_CALLS[name]), output_call(GOOD))
    model = ledgered(database, fake)

    async def main() -> None:
        with pass_scope(tool_pass(shipped, *definitions, *shapes)):
            await expect_refused(
                agent(model, tools=[helper_tool(name, content)]).run([fixture(CANARY).text()]),
                "pass_content_tool_return",
            )

    asyncio.run(main())
    assert fake.calls == 1
    assert [r.status for r in rows(database)] == ["ok"]


@pytest.mark.parametrize("name", sorted(HELPER_RETURNS))
def test_llm_s99y_a_helper_return_of_its_shipped_shape_is_admitted(
    database: Database, run: str, shipped: FixtureManifest, name: str
) -> None:
    """F3 (red-before): a bounded JSON return matching the pass-carried shape is admitted.

    The tool is the shipped one (its canonical definition equals the fixture), the pass carries
    that definition and its return shape, and the return is the tool's own field set.
    """
    tool = helper_tool(name)
    shipped_definition = fixture(HELPER_DEFINITION.format(name)).text()
    assert canonical_tool_definition(tool.tool_def) == shipped_definition
    fake = Fake(call(name, HELPER_CALLS[name]), output_call(GOOD))
    model = ledgered(database, fake)

    async def main() -> Any:
        with pass_scope(
            tool_pass(shipped, HELPER_DEFINITION.format(name), RETURN_SHAPE.format(name))
        ):
            return await agent(model, tools=[tool]).run([fixture(CANARY).text()])

    result = asyncio.run(main())
    assert isinstance(result.output, CropCheck)
    assert fake.calls == 2
    assert [r.status for r in rows(database)] == ["ok", "ok"]


@pytest.mark.parametrize(
    ("name", "definitions", "shapes", "content"),
    [
        pytest.param(
            "web_search",
            [HELPER_DEFINITION.format("web_search")],
            [],
            HELPER_RETURNS["web_search"],
            id="no-shape-carried",
        ),
        pytest.param(
            "web_search",
            [HELPER_DEFINITION.format("web_search")],
            [RETURN_SHAPE.format("fetch_page")],
            HELPER_RETURNS["web_search"],
            id="another-tools-shape",
        ),
        pytest.param(
            "web_search",
            [HELPER_DEFINITION.format("web_search")],
            [RETURN_SHAPE.format("web_search")],
            _pointer(rank=1),
            id="extra-key",
        ),
        pytest.param(
            "web_search",
            [HELPER_DEFINITION.format("web_search")],
            [RETURN_SHAPE.format("web_search")],
            json.dumps(
                [{k: v for k, v in json.loads(_pointer())[0].items() if k != "host"}],
                separators=(",", ":"),
            ),
            id="missing-key",
        ),
        pytest.param(
            "web_search",
            [HELPER_DEFINITION.format("web_search")],
            [RETURN_SHAPE.format("web_search")],
            _pointer(ordinal=True),
            id="bool-for-int",
        ),
        pytest.param(
            "web_search",
            [HELPER_DEFINITION.format("web_search")],
            [RETURN_SHAPE.format("web_search")],
            _pointer(ordinal="1"),
            id="str-for-int",
        ),
        pytest.param(
            "web_search",
            [HELPER_DEFINITION.format("web_search")],
            [RETURN_SHAPE.format("web_search")],
            _pointer(host=None),
            id="none-on-required",
        ),
        pytest.param(
            "web_search",
            [HELPER_DEFINITION.format("web_search")],
            [RETURN_SHAPE.format("web_search")],
            json.dumps(json.loads(_pointer())[0], separators=(",", ":")),
            id="body-kind-mismatch",
        ),
        pytest.param(
            "web_search",
            [HELPER_DEFINITION.format("web_search")],
            [RETURN_SHAPE.format("web_search")],
            "{",
            id="malformed-json",
        ),
        pytest.param(
            "web_search",
            [HELPER_DEFINITION.format("web_search")],
            [],
            fixture(HELPER_DEFINITION.format("web_search")).text(),
            id="definition-as-return-no-shape",
        ),
        pytest.param(
            "web_search",
            [HELPER_DEFINITION.format("web_search")],
            [RETURN_SHAPE.format("web_search")],
            "[" * MAX_TOOL_RETURN_BYTES,
            id="deep-nesting-recursion",
        ),
    ],
)
def test_llm_s99y_a_return_outside_its_shipped_shape_is_refused(
    database: Database,
    run: str,
    shipped: FixtureManifest,
    name: str,
    definitions: list[str],
    shapes: list[str],
    content: str,
) -> None:
    """T2's refused shapes (green-before, must stay green).

    The falsifier is ``no-shape-carried``: the identical valid ``web_search`` JSON is refused
    while the shape fixture is absent, so admission depends on the shipped shape, not on the
    string being JSON. ``deep-nesting-recursion`` is security C1: a bracket run of exactly the
    byte cap passes the cheap size check and makes ``json.loads`` raise ``RecursionError``,
    which must be caught and refused, not escape ``check`` as a crash.
    """
    _refused_helper_return(
        database,
        run,
        shipped,
        name=name,
        definitions=definitions,
        shapes=shapes,
        content=content,
    )


def test_llm_s99y_a_return_one_byte_over_the_cap_is_refused(
    database: Database, run: str, shipped: FixtureManifest
) -> None:
    """T2 case 7 (security C3): the byte cap is a backstop measured on UTF-8 bytes."""
    _refused_helper_return(
        database,
        run,
        shipped,
        name="web_search",
        definitions=[HELPER_DEFINITION.format("web_search")],
        shapes=[RETURN_SHAPE.format("web_search")],
        content=_padded(HELPER_RETURNS["web_search"], MAX_TOOL_RETURN_BYTES + 1),
    )


def test_llm_s99y_a_return_at_the_cap_is_admitted(
    database: Database, run: str, shipped: FixtureManifest
) -> None:
    """T2 case 7's other half: exactly ``MAX_TOOL_RETURN_BYTES`` is inside the cap (symbolic)."""
    fake = Fake(call("web_search", HELPER_CALLS["web_search"]), output_call(GOOD))
    model = ledgered(database, fake)
    content = _padded(HELPER_RETURNS["web_search"], MAX_TOOL_RETURN_BYTES)

    async def main() -> Any:
        with pass_scope(
            tool_pass(
                shipped, HELPER_DEFINITION.format("web_search"), RETURN_SHAPE.format("web_search")
            )
        ):
            return await agent(model, tools=[helper_tool("web_search", content)]).run(
                [fixture(CANARY).text()]
            )

    assert isinstance(asyncio.run(main()).output, CropCheck)
    assert fake.calls == 2
    assert [r.status for r in rows(database)] == ["ok", "ok"]


def test_llm_s99y_none_on_an_optional_field_is_admitted(
    database: Database, run: str, shipped: FixtureManifest
) -> None:
    """T2 case 5's other half: ``title``/``snippet`` are optional, so JSON ``null`` is admitted."""
    fake = Fake(call("web_search", HELPER_CALLS["web_search"]), output_call(GOOD))
    model = ledgered(database, fake)
    content = _pointer(title=None, snippet=None)

    async def main() -> Any:
        with pass_scope(
            tool_pass(
                shipped, HELPER_DEFINITION.format("web_search"), RETURN_SHAPE.format("web_search")
            )
        ):
            return await agent(model, tools=[helper_tool("web_search", content)]).run(
                [fixture(CANARY).text()]
            )

    assert isinstance(asyncio.run(main()).output, CropCheck)
    assert fake.calls == 2
    assert [r.status for r in rows(database)] == ["ok", "ok"]


@pytest.mark.parametrize("name", sorted(HELPER_RETURNS))
def test_llm_s99y_a_shipped_definition_still_admits_with_an_acknowledgement(
    database: Database, run: str, shipped: FixtureManifest, name: str
) -> None:
    """T4 (green-before, must stay green): the three definition fixtures still admit their tool.

    The return is a fixed acknowledgement, so this isolates the *definition* admission, which
    the widened branch must leave untouched.
    """
    fake = Fake(call(name, HELPER_CALLS[name]), output_call(GOOD))
    model = ledgered(database, fake)

    async def main() -> Any:
        with pass_scope(tool_pass(shipped, HELPER_DEFINITION.format(name))):
            return await agent(model, tools=[helper_tool(name, "Final result processed.")]).run(
                [fixture(CANARY).text()]
            )

    assert isinstance(asyncio.run(main()).output, CropCheck)
    assert fake.calls == 2
    assert [r.status for r in rows(database)] == ["ok", "ok"]


def test_llm_s99y_a_bounded_number_tool_return_still_admits(
    database: Database, run: str, shipped: FixtureManifest
) -> None:
    """T4 (green-before, must stay green): a matching call's integer return is admitted."""
    fake = Fake(call("lookup_count", {"name": "alpha"}), output_call(GOOD))
    model = ledgered(database, fake)

    async def main() -> Any:
        with pass_scope(tool_pass(shipped, TOOL_DEFINITION)):
            return await agent(model, tools=[lookup_tool(7)]).run([fixture(CANARY).text()])

    assert isinstance(asyncio.run(main()).output, CropCheck)
    assert fake.calls == 2
    assert [r.status for r in rows(database)] == ["ok", "ok"]


def test_llm_s99y_a_plain_str_tool_return_is_still_refused(
    database: Database, run: str, shipped: FixtureManifest
) -> None:
    """T4 (green-before, must stay green): a non-JSON ``str`` outside the acknowledgements is
    refused exactly as before -- the widened branch admits only a shipped shape's JSON."""
    _refused_helper_return(
        database,
        run,
        shipped,
        name="web_search",
        definitions=[HELPER_DEFINITION.format("web_search")],
        shapes=[RETURN_SHAPE.format("web_search")],
        content="the first search returned three pointers",
    )


def test_llm_r1_unrewritten_request_is_admitted(database: Database, run: str) -> None:
    """The control for the rewrites: the same wrapper, rewriting nothing, is admitted."""
    fake = Fake(output_call(BAD), output_call(GOOD))
    model = ledgered(database, fake)
    outer: Agent[None, Any] = Agent(
        Rewriting(model, lambda m, p: (m, p)),
        output_type=output_spec(model.prompt.contract, model.output_mode),
        instructions=model.prompt.text,
        retries=2,
    )

    async def main() -> Any:
        with pass_scope(StructuredInputPass(fixture(CANARY))):
            return await outer.run([fixture(CANARY).text()])

    assert isinstance(asyncio.run(main()).output, CropCheck)
    assert fake.calls == 2
