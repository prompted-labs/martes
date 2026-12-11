"""S28-15: the pass and content checks run at the start of every attempt, on what is sent.

``LedgeredModel.request`` retries a transient failure (a daemon 503) after a backoff. Code that
holds the request's message objects could change them while the retry waits. Every attempt
therefore copies the request, checks the copy, and sends that same copy:

* security's probe (a 503, then the held user prompt rewritten during the backoff) is refused
  after exactly one inner call, with the 503's ledger row only;
* a legitimate transient retry is still admitted (two inner calls, two rows);
* the inner model receives the checked copy, never the caller's objects.

It also pins the known live risk recorded by the case owner: a reply that reports a model name
other than the requested tag makes every output retry a history refusal. The rule is unchanged;
the refusal now has its own reason code, ``pass_content_history_reply_model``.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any

import pytest
from llm_support import REMOTE_TAG, Engine, LoopbackDaemon, tool_reply
from pydantic_ai import Agent
from pydantic_ai.exceptions import ModelHTTPError
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ModelResponse,
    ToolCallPart,
    UserPromptPart,
)
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.models.wrapper import WrapperModel
from pydantic_ai.settings import ModelSettings

from martes.contracts import RequestDerived
from martes.contracts.crop_check import CropCheck
from martes.egress import pass_scope
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import DaemonClient, LedgeredModel, StructuredInputPass
from martes.llm import model as llm_model
from martes.llm.errors import PassContentRefused
from martes.llm.ledger import CallLedger
from martes.llm.model import output_spec
from martes.llm.prompts import package_prompt_registry
from martes.llm.roles import ROLE_SPECS, RoleBinding
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import validate_log_record
from martes.state import Database, ensure_ledger, read_llm_calls

CANARY = "canary.request_text"
PROMPT = "martes.prompt.crop_check"
GOOD = {"crop_id": "crop-1", "content": "table", "is_complete": True, "issues": []}
BAD = {"crop_id": "crop-1"}
REVEALED = RequestDerived("rank oxides from my private lab notebook").reveal()


@pytest.fixture(autouse=True)
def _ledger(database: Database) -> None:
    ensure_ledger(database)


class Inner:
    """Scripted inner model: each step is an answer or an exception; records what it got."""

    def __init__(self, *steps: Any, model_name: str | None = None) -> None:
        self.steps = list(steps)
        self.received: list[list[ModelMessage]] = []
        self.model_name = model_name

    def model(self) -> FunctionModel:
        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            self.received.append(messages)
            step = self.steps.pop(0)
            if isinstance(step, Exception):
                raise step
            call = ToolCallPart(info.output_tools[0].name, step)
            return ModelResponse(parts=[call], model_name=self.model_name)

        # Like the daemon's model: its id names the requested tag (``function:<tag>``).
        return FunctionModel(respond, model_name=REMOTE_TAG)

    @property
    def calls(self) -> int:
        return len(self.received)


class Holding(WrapperModel):
    """Outside ``LedgeredModel``: keeps the caller's message objects, as the probe's code did."""

    def __init__(self, wrapped: LedgeredModel) -> None:
        super().__init__(wrapped)
        self.held: list[ModelMessage] = []

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        self.held = messages
        return await self.wrapped.request(messages, model_settings, model_request_parameters)


def unavailable() -> ModelHTTPError:
    return ModelHTTPError(503, REMOTE_TAG, body=None)


def run_through(
    database: Database,
    inner: Inner,
    monkeypatch: pytest.MonkeyPatch,
    during_backoff: Any = None,
    tag: str = REMOTE_TAG,
) -> tuple[Any, Holding]:
    model = LedgeredModel(
        inner.model(),
        binding=RoleBinding(ROLE_SPECS["ingestion"], tag, None, "site"),
        prompt=package_prompt_registry().get(PROMPT),
        output_mode="tool",
        ledger=CallLedger(database),
    )
    outer = Holding(model)

    async def backoff(seconds: float) -> None:
        if during_backoff is not None:
            during_backoff(outer.held)

    monkeypatch.setattr(
        llm_model, "asyncio", SimpleNamespace(sleep=backoff, CancelledError=asyncio.CancelledError)
    )
    agent: Agent[None, Any] = Agent(
        outer, output_type=output_spec(CropCheck, "tool"), instructions=model.prompt.text
    )
    part = package_fixture_manifest().load(CANARY)

    async def main() -> Any:
        with pass_scope(StructuredInputPass(part)):
            return await agent.run([part.text()])

    return asyncio.run(main()), outer


def rewrite_user_prompt(held: list[ModelMessage]) -> None:
    first = held[0]
    assert isinstance(first, ModelRequest)
    part: Any = first.parts[0]
    part.content = [REVEALED]


def test_llm_rewrite_during_backoff_is_refused_after_one_call(
    database: Database, run: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Security's S28-15 probe: a 503, then the held user prompt rewritten during the backoff."""
    inner = Inner(unavailable(), GOOD)
    with pytest.raises(PassContentRefused) as caught:
        run_through(database, inner, monkeypatch, during_backoff=rewrite_user_prompt)
    assert caught.value.reason_code == "pass_content_user_prompt"
    assert inner.calls == 1
    assert [r.status for r in read_llm_calls(database)] != []
    assert all(r.status != "ok" for r in read_llm_calls(database))
    assert len(read_llm_calls(database)) == 1


def test_llm_legitimate_transient_retry_is_admitted(
    database: Database, run: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    inner = Inner(unavailable(), GOOD)
    result, _ = run_through(database, inner, monkeypatch)
    assert isinstance(result.output, CropCheck)
    assert inner.calls == 2
    statuses = [r.status for r in read_llm_calls(database)]
    assert len(statuses) == 2 and statuses[-1] == "ok" and statuses[0] != "ok"


def test_llm_inner_model_receives_the_checked_copy(
    database: Database, run: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    inner = Inner(GOOD)
    _, outer = run_through(database, inner, monkeypatch)
    (received,) = inner.received
    assert received is not outer.held
    assert all(a is not b for a, b in zip(received, outer.held, strict=True))


def _refusals(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    out = []
    for record in caplog.records:
        if record.name.startswith("martes.llm"):
            parsed = json.loads(MartesFormatter().format(record))
            assert validate_log_record(parsed) == [], parsed
            if parsed["event"] == "pass_content_refused":
                out.append(parsed)
    return out


@pytest.mark.parametrize("reply_model", ["another-model:cloud", REMOTE_TAG])
def test_llm_reply_model_name_other_than_the_tag_is_an_unmistakable_refusal(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture, reply_model: str
) -> None:
    """KNOWN LIVE RISK, through the real client and the loopback daemon.

    The daemon's reply names ``reply_model``. Naming another model, the output retry is refused
    with its own code, ``pass_content_history_reply_model``: the log record schema is closed, so
    the code carries which name differed, and no name from the reply is logged. Naming the
    requested tag (the control), the retry is admitted.
    """

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies += [tool_reply(reply_model, BAD), tool_reply(reply_model, GOOD)]
        granted = StructuredInputPass(package_fixture_manifest().load(CANARY))
        if reply_model == REMOTE_TAG:
            result = await client.chat("ingestion", PROMPT, granted)
            assert isinstance(result.output, CropCheck) and result.requests == 2
            return
        with pytest.raises(PassContentRefused) as caught:
            await client.chat("ingestion", PROMPT, granted)
        assert caught.value.reason_code == "pass_content_history_reply_model"

    daemon = engine.run(scenario)
    chats = [r for r in daemon.requests if r.path == "/v1/chat/completions"]
    if reply_model == REMOTE_TAG:
        assert len(chats) == 2 and _refusals(llm_log) == []
        return
    assert len(chats) == 1
    (record,) = _refusals(llm_log)
    assert record["reason_code"] == "pass_content_history_reply_model"
    assert record["model_tag"] == REMOTE_TAG and record["role"] == "ingestion"
    assert "another-model" not in json.dumps(record)


# ---------------------------------------------------------------- V14-15: copy vs original


class _CopiesAsOther(list):  # type: ignore[type-arg]
    """The verifier's probe: the original holds shipped text, its deep copy holds other text."""

    def __deepcopy__(self, memo: dict[int, Any]) -> list[str]:
        return [REVEALED]


class _Uncopyable(list):  # type: ignore[type-arg]
    def __deepcopy__(self, memo: dict[int, Any]) -> list[str]:
        raise TypeError("cannot be copied")


class Substituting(WrapperModel):
    """Outside ``LedgeredModel``: hands it a user prompt whose content is ``content``."""

    def __init__(self, wrapped: LedgeredModel, content: list[str]) -> None:
        super().__init__(wrapped)
        self._content = content

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        first = messages[0]
        assert isinstance(first, ModelRequest)
        changed = ModelRequest(
            parts=[UserPromptPart(self._content)],
            instructions=first.instructions,
            timestamp=first.timestamp,
            run_id=first.run_id,
            conversation_id=first.conversation_id,
        )
        return await self.wrapped.request(
            [changed, *messages[1:]], model_settings, model_request_parameters
        )


def run_substituted(database: Database, inner: Inner, content: list[str]) -> Any:
    model = LedgeredModel(
        inner.model(),
        binding=RoleBinding(ROLE_SPECS["ingestion"], REMOTE_TAG, None, "site"),
        prompt=package_prompt_registry().get(PROMPT),
        output_mode="tool",
        ledger=CallLedger(database),
    )
    agent: Agent[None, Any] = Agent(
        Substituting(model, content),
        output_type=output_spec(CropCheck, "tool"),
        instructions=model.prompt.text,
    )
    part = package_fixture_manifest().load(CANARY)

    async def main() -> Any:
        with pass_scope(StructuredInputPass(part)):
            return await agent.run([part.text()])

    return asyncio.run(main())


def test_llm_check_runs_on_the_copy_that_is_sent(database: Database, run: str) -> None:
    """V14-15 A04: the original passes the check, the copy (what would be sent) does not."""
    shipped = package_fixture_manifest().load(CANARY).text()
    inner = Inner(GOOD)
    with pytest.raises(PassContentRefused) as caught:
        run_substituted(database, inner, _CopiesAsOther([shipped]))
    assert caught.value.reason_code == "pass_content_user_prompt"
    assert inner.calls == 0 and read_llm_calls(database) == []
    # The control: a plain list of the same shipped text is admitted.
    assert isinstance(run_substituted(database, inner, [shipped]).output, CropCheck)
    assert inner.calls == 1


def test_llm_uncopyable_request_is_refused(database: Database, run: str) -> None:
    """V14-15 A05: a request that cannot be copied is refused, never sent as it is."""
    shipped = package_fixture_manifest().load(CANARY).text()
    inner = Inner(GOOD)
    with pytest.raises(PassContentRefused) as caught:
        run_substituted(database, inner, _Uncopyable([shipped]))
    assert caught.value.reason_code == "pass_content_request_not_copyable"
    assert inner.calls == 0 and read_llm_calls(database) == []
