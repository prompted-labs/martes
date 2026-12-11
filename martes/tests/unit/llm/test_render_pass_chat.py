"""S71: the ``RenderPass`` chat path -- admission, content, binding and ordering (F65-A/B, F81).

The transport half of F91 is here: the page image rides only a minted ``RenderPass``, so a call
with no pass (or with a pass of another run) refuses and the transport records zero requests.
The pass binds the role and the prompt it was minted for, and a mismatch refuses with
``LlmPathRefused("render_pass_prompt_mismatch")`` **before ``remote_model`` and the dispatch**
(F81, IO-R8-E1/E2).

Every test drives the real ``DaemonClient.chat()``; only the model's transport is scripted, and
no request leaves the loopback listener. No paid call, no network.
"""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any, cast

import pytest
from llm_support import REMOTE_TAG, Engine, LoopbackDaemon, mint_gate_pass
from pydantic_ai.messages import BinaryContent, ModelMessage, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.usage import RequestUsage

from martes.contracts import RequestDerived
from martes.contracts.transcription import Transcription
from martes.egress import GatePassMissing
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import DaemonClient, LlmPathRefused, StructuredInputPass
from martes.llm import client as client_module
from martes.llm.gate import RenderIssuer, RenderPass
from martes.llm.ledger import CallLedger
from martes.llm.model import LedgeredModel
from martes.llm.prompts import package_prompt_registry
from martes.llm.roles import ROLE_SPECS, RoleBinding
from martes.markdown.visuals import page_id_for, transcription_input
from martes.obs import run_scope
from martes.obs.context import current_run_id, stage_context
from martes.orchestrate.spend import SpendEntry, SpendMeter, package_price_table
from martes.state import Database

ROLE = "ingestion"
OTHER_ROLE = "martes"
PROMPT_ID = "martes.prompt.transcription"
OTHER_PROMPT_ID = "martes.prompt.crop_check"
CANARY = "canary.request_text"
STAGE = "transcribe"
TABLE = package_price_table()

PUBLICATION = "pub_" + "a" * 32
PAGE = 12
PAGE_NUMBER = 12
IMAGE = b"\x89PNG\r\n\x1a\nRENDERPASSIMAGE-bytes"
IMAGE_SHA = hashlib.sha256(IMAGE).hexdigest()
PAGE_ID = page_id_for(PUBLICATION, PAGE, IMAGE_SHA)
PROMPT_INPUT = transcription_input(PAGE_ID, PAGE_NUMBER)
TRANSCRIPTION = {"page_id": PAGE_ID, "text": "synthetic transcription", "numeric_tokens": ["12"]}


class Recording:
    """A scripted transcription model that keeps the messages it was handed."""

    def __init__(self) -> None:
        self.calls = 0
        self.messages: tuple[ModelMessage, ...] = ()

    def model(self) -> FunctionModel:
        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            self.calls += 1
            self.messages = tuple(messages)
            return ModelResponse(
                parts=[ToolCallPart(info.output_tools[0].name, TRANSCRIPTION)],
                usage=RequestUsage(input_tokens=21, output_tokens=9),
                model_name=REMOTE_TAG,
            )

        return FunctionModel(respond, model_name=REMOTE_TAG)


def _remote_model(database: Database, recording: Recording) -> LedgeredModel:
    binding = RoleBinding(ROLE_SPECS[ROLE], REMOTE_TAG, None, "site")
    return LedgeredModel(
        recording.model(),
        binding=binding,
        prompt=package_prompt_registry().get(PROMPT_ID),
        output_mode="tool",
        ledger=CallLedger(database),
    )


def _mint(*, role: str = ROLE, prompt_id: str = PROMPT_ID) -> RenderPass:
    """Mint a ``RenderPass`` for the run in progress through the product issuer."""
    issuer = RenderIssuer(run_id=package_run_id())
    return issuer.rendering(
        publication_id=PUBLICATION,
        page=PAGE,
        page_number=PAGE_NUMBER,
        image=IMAGE,
        page_id=PAGE_ID,
        role=role,
        prompt_id=prompt_id,
    )


def package_run_id() -> str:
    """The run in progress (the ``run`` fixture's scope), as the issuer needs it."""
    run_id = current_run_id()
    assert run_id is not None
    return run_id


def _user_contents(messages: tuple[ModelMessage, ...]) -> list[Any]:
    """Every user-content value the model was sent, flattened out of the message parts."""
    found: list[Any] = []
    for message in messages:
        for part in getattr(message, "parts", ()):
            content = getattr(part, "content", None)
            if isinstance(content, list | tuple):
                found.extend(content)
            elif content is not None:
                found.append(content)
    return found


async def _start(
    engine: Engine, daemon: LoopbackDaemon, *, meter: SpendMeter | None = None
) -> DaemonClient:
    return await DaemonClient.start(
        engine.config(daemon),
        policy=engine.policy,
        audit=engine.audit,
        database=engine.database,
        meter=meter,
    )


# ---------------------------------------------------------------- F65-A: chat admits the pass


def test_chat_admits_a_minted_render_pass_and_sends_the_document_and_image(
    engine: Engine, run: str
) -> None:
    """F65-A and F65-B: the pass is admitted, and the user content is the document + the image."""
    granted = _mint()
    recording = Recording()
    daemon = LoopbackDaemon()

    async def drive() -> Any:
        async with daemon:
            client = await _start(engine, daemon)
            try:
                model = _remote_model(engine.database, recording)
                object.__setattr__(
                    client, "remote_model", lambda role, prompt_id, *, output_mode=None: model
                )
                with stage_context(STAGE):
                    return await client.chat(ROLE, PROMPT_ID, granted)
            finally:
                await client.aclose()

    result = asyncio.run(drive())

    assert isinstance(result.output, Transcription)
    assert recording.calls == 1
    contents = _user_contents(recording.messages)
    assert PROMPT_INPUT in contents
    images = [value for value in contents if isinstance(value, BinaryContent)]
    assert len(images) == 1
    assert images[0].data == IMAGE
    assert images[0].media_type == "image/png"
    # A RenderPass is ``paper``/``never``; the result states the pass's policy (IO-R8-E3).
    assert result.persist_text == "never"


def test_user_content_for_a_render_pass_is_the_document_and_one_png(run: str) -> None:
    """F65-B directly: without the branch, ``.parts`` is read and raises ``AttributeError``."""
    granted = _mint()

    content = client_module._user_content(granted)

    assert content[0] == PROMPT_INPUT
    image = content[1]
    assert isinstance(image, BinaryContent)
    assert (image.data, image.media_type) == (IMAGE, "image/png")


# ---------------------------------------------------------------- F81: the pass binds role/prompt


@pytest.mark.parametrize(
    ("role", "prompt_id", "label"),
    [
        pytest.param(OTHER_ROLE, PROMPT_ID, "role"),
        pytest.param(ROLE, OTHER_PROMPT_ID, "prompt"),
    ],
    ids=["role-mismatch", "prompt-mismatch"],
)
def test_a_render_pass_for_another_role_or_prompt_refuses_before_remote_model(
    engine: Engine, run: str, role: str, prompt_id: str, label: str
) -> None:
    """F81/IO-R8-E1/E2: the mismatch refuses, and ``remote_model`` is never reached.

    Dropping the comparison lets the page image reach a prompt (or role) it was not minted for,
    and the spy below reddens because ``remote_model`` would be called.
    """
    granted = _mint()
    daemon = LoopbackDaemon()
    reached: list[tuple[Any, ...]] = []

    def spy(*args: Any, **kwargs: Any) -> Any:
        reached.append((args, kwargs))
        raise AssertionError("render_pass_prompt_mismatch must precede remote_model")

    async def drive() -> None:
        async with daemon:
            client = await _start(engine, daemon)
            try:
                object.__setattr__(client, "remote_model", spy)
                with stage_context(STAGE):
                    await client.chat(role, prompt_id, granted)
            finally:
                await client.aclose()

    with pytest.raises(LlmPathRefused) as caught:
        asyncio.run(drive())

    assert caught.value.reason_code == "render_pass_prompt_mismatch"
    assert reached == []  # remote_model (and so any dispatch) was never reached


def test_a_render_pass_of_another_run_refuses_at_chat_with_zero_requests(
    engine: Engine,
) -> None:
    """The chat guard's ``render_pass_admitted`` predicate: another run's pass is no pass."""
    with run_scope("otherrun1"):
        granted = _mint()

    recording = Recording()
    daemon = LoopbackDaemon()

    async def drive() -> None:
        async with daemon:
            client = await _start(engine, daemon)
            try:
                model = _remote_model(engine.database, recording)
                object.__setattr__(
                    client, "remote_model", lambda role, prompt_id, *, output_mode=None: model
                )
                with stage_context(STAGE):
                    await client.chat(ROLE, PROMPT_ID, granted)
            finally:
                await client.aclose()

    with run_scope("llmtest1"), pytest.raises(GatePassMissing):
        asyncio.run(drive())

    assert recording.calls == 0


# ---------------------------------------------------------------- F91: no pass, no transport


def test_chat_with_no_pass_refuses_with_zero_requests(engine: Engine, run: str) -> None:
    """F91's transport half: without a minted pass the vision call records zero requests."""
    recording = Recording()
    daemon = LoopbackDaemon()

    async def drive() -> None:
        async with daemon:
            client = await _start(engine, daemon)
            try:
                model = _remote_model(engine.database, recording)
                object.__setattr__(
                    client, "remote_model", lambda role, prompt_id, *, output_mode=None: model
                )
                with stage_context(STAGE):
                    # A request-derived value is not a pass: the runtime guard, not the type,
                    # is what this test exercises.
                    await client.chat(
                        ROLE, PROMPT_ID, cast(Any, RequestDerived("synthetic request"))
                    )
            finally:
                await client.aclose()

    with pytest.raises(GatePassMissing):
        asyncio.run(drive())

    assert recording.calls == 0


# ---------------------------------------------------------------- IO-R8-E3: billing first


def test_the_persist_policy_is_applied_after_the_call_is_billed(engine: Engine, run: str) -> None:
    """``persist_text`` is computed after the ``finally`` bills; the sink fires first."""
    granted = _mint()
    recording = Recording()
    daemon = LoopbackDaemon()
    meter = SpendMeter(10.0, TABLE)
    billed: list[SpendEntry] = []

    async def drive() -> Any:
        async with daemon:
            client = await _start(engine, daemon, meter=meter)
            try:
                model = _remote_model(engine.database, recording)
                object.__setattr__(
                    client, "remote_model", lambda role, prompt_id, *, output_mode=None: model
                )
                client.set_spend_sink(billed.append)
                with stage_context(STAGE):
                    return await client.chat(ROLE, PROMPT_ID, granted)
            finally:
                await client.aclose()

    result = asyncio.run(drive())

    assert len(billed) == 1  # the call was billed while it ran
    assert result.persist_text == "never"  # and the returned policy describes the billed call
    assert len(meter.entries) == 1
    assert meter.entries[0].call_kind == "chat"


# ---------------------------------------------------------------- the row's non-goals


def test_a_gate_pass_still_carries_text_and_no_image(run: str) -> None:
    """The image never rides a ``GatePass``: its user content is its payload, as before."""
    granted = mint_gate_pass(package_run_id(), PROMPT_INPUT)

    content = client_module._user_content(granted)

    assert content == [PROMPT_INPUT]
    assert not any(isinstance(value, BinaryContent) for value in content)


def test_the_same_structured_input_lane_is_unchanged(run: str) -> None:
    """A ``StructuredInputPass`` still comes from the package's verified fixtures."""
    granted = StructuredInputPass(package_fixture_manifest().load(CANARY))

    content = client_module._user_content(granted)

    assert content  # the fixture lane is untouched by the render branch


def test_the_chat_annotation_names_the_render_pass() -> None:
    """The row's parameter annotation: ``chat(granted)`` admits the third pass kind."""
    parameters = client_module.DaemonClient.chat.__annotations__
    assert "RenderPass" in str(parameters["granted"])
