"""S34: one bill per ``chat()``, settled from the model's own usage on every exit.

The S20d run billed 1,151,680 claimify tokens across three HTTP responses and recorded
``$0.003248``: the success-only ``_record_spend(result.usage)`` never ran because
``typed_output_failed`` raised first. Ruling Decision 2 replaces it with a ``finally`` around
``agent.run`` that settles ``LedgeredModel.settle_usage()`` -- idempotent, and accumulated by
``_record`` from every successful response whether or not the call returns.

Each test drives the **real** ``DaemonClient.chat()`` with a scripted inner model, a bound stage
and a real ``SpendMeter``; only the model's transport is scripted. The existing ``ScriptedChat``
test in ``tests/unit/orchestrate/test_wire_pipeline.py`` is not evidence: its failure raises a
token-free exception and never exercises spend-then-fail.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import pytest
from llm_support import REMOTE_TAG, Engine, LoopbackDaemon
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.usage import RequestUsage

from martes.contracts.crop_check import CropCheck
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import ChatResult, DaemonClient, LedgeredModel, StructuredInputPass
from martes.llm.errors import TypedOutputFailed
from martes.llm.ledger import CallLedger
from martes.llm.prompts import package_prompt_registry
from martes.llm.roles import ROLE_SPECS, RoleBinding
from martes.obs.context import stage_context
from martes.orchestrate.spend import SpendEntry, SpendMeter, package_price_table
from martes.state import Database

ROLE = "ingestion"
PROMPT = "martes.prompt.crop_check"
CANARY = "canary.request_text"
STAGE = "claimify"
TABLE = package_price_table()

BAD = {"crop_id": "crop-1"}  # CropCheck requires content/is_complete/issues: never validates
GOOD = {"crop_id": "crop-1", "content": "table", "is_complete": True, "issues": []}

# Three distinct usages, so a double bill is exactly twice a single one.
USAGES: tuple[tuple[int, int], ...] = ((1_000, 10), (2_000, 20), (4_000, 40))


class Scripted:
    """A scripted inner model: one response per request, each with its own usage."""

    def __init__(self, *usages: tuple[int, int], valid: bool = False) -> None:
        self._usages = list(usages)
        self._valid = valid
        self.calls = 0

    def model(self) -> FunctionModel:
        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            input_tokens, output_tokens = self._usages[min(self.calls, len(self._usages) - 1)]
            self.calls += 1
            args = GOOD if self._valid else BAD
            return ModelResponse(
                parts=[ToolCallPart(info.output_tools[0].name, args)],
                usage=RequestUsage(input_tokens=input_tokens, output_tokens=output_tokens),
                model_name=REMOTE_TAG,
            )

        return FunctionModel(respond, model_name=REMOTE_TAG)


class Failing:
    """A transport whose first request raises: no response is ever recorded."""

    def model(self) -> FunctionModel:
        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            raise RuntimeError("the daemon refused the request")

        return FunctionModel(respond, model_name=REMOTE_TAG)


class SinkFault(RuntimeError):
    """The ``stage_spend`` writer's failure, as the sink raises it."""


def _remote_model(database: Database, scripted: Scripted | Failing) -> LedgeredModel:
    binding = RoleBinding(ROLE_SPECS[ROLE], REMOTE_TAG, None, "site")
    return LedgeredModel(
        scripted.model(),
        binding=binding,
        prompt=package_prompt_registry().get(PROMPT),
        output_mode="tool",
        ledger=CallLedger(database),
    )


async def _drive(
    engine: Engine,
    meter: SpendMeter,
    scripted: Scripted | Failing,
    *,
    sink: Callable[[SpendEntry], None] | None = None,
) -> ChatResult:
    """Run the real ``chat()`` over the scripted model, under a bound stage and a real meter."""
    async with LoopbackDaemon() as daemon:
        client = await DaemonClient.start(
            engine.config(daemon),
            policy=engine.policy,
            audit=engine.audit,
            database=engine.database,
            meter=meter,
            spend_sink=sink,
        )
        try:
            model = _remote_model(engine.database, scripted)
            object.__setattr__(
                client,
                "remote_model",
                lambda role, prompt_id, *, output_mode=None: model,
            )
            granted = StructuredInputPass(package_fixture_manifest().load(CANARY))
            with stage_context(STAGE):
                return await client.chat(ROLE, PROMPT, granted)
        finally:
            await client.aclose()


def _total(usages: tuple[tuple[int, int], ...]) -> float:
    return sum(TABLE.cost(REMOTE_TAG, input_tokens, output) for input_tokens, output in usages)


# ---------------------------------------------------------------- the defect, measured


def test_a_typed_output_failure_bills_every_response_once(engine: Engine, run: str) -> None:
    """Three responses, three attempts, one bill -- exactly the sum, never twice it."""
    meter = SpendMeter(10.0, TABLE)
    scripted = Scripted(*USAGES)

    with pytest.raises(TypedOutputFailed) as caught:
        asyncio.run(_drive(engine, meter, scripted))

    assert caught.value.reason_code == "typed_output_failed"
    assert scripted.calls == 3  # one + OUTPUT_RETRIES

    # For these usages the aggregate cost is bit-identical to the three calls' sum (asserted,
    # not assumed): the ruling's ``price(sum of the three usages)`` and the meter's own
    # accumulation are the same number.
    total_in = sum(tokens for tokens, _ in USAGES)
    total_out = sum(tokens for _, tokens in USAGES)
    expected = _total(USAGES)
    assert expected == TABLE.cost(REMOTE_TAG, total_in, total_out)

    assert meter.used == expected
    assert meter.used != 2 * expected  # a double bill would be exactly twice
    assert len(meter.entries) == 1  # one row per chat(), not per HTTP response

    (entry,) = meter.entries
    assert entry.stage == STAGE
    assert entry.call_kind == "chat"
    assert (entry.input_tokens, entry.output_tokens) == (total_in, total_out)
    assert sum(row.usd for row in meter.entries) == meter.used  # the identity still holds


# ---------------------------------------------------------------- the success path


def test_a_successful_chat_bills_the_result_usage_once(engine: Engine, run: str) -> None:
    meter = SpendMeter(10.0, TABLE)
    scripted = Scripted(USAGES[0], valid=True)

    result = asyncio.run(_drive(engine, meter, scripted))

    assert isinstance(result.output, CropCheck)
    assert scripted.calls == 1
    assert meter.used == TABLE.cost(REMOTE_TAG, *USAGES[0])
    assert len(meter.entries) == 1
    (entry,) = meter.entries
    assert (entry.input_tokens, entry.output_tokens) == USAGES[0]
    # Reporting is not billing: ``ChatResult`` keeps ``result.usage`` and the values agree.
    assert (result.input_tokens, result.output_tokens) == USAGES[0]
    assert entry.stage == STAGE


# ---------------------------------------------------------------- no successful response


def test_a_call_with_no_successful_response_writes_no_entry(engine: Engine, run: str) -> None:
    """A ``(0, 0)`` settle skips the entry; the identity holds at zero."""
    meter = SpendMeter(10.0, TABLE)

    with pytest.raises(TypedOutputFailed):
        asyncio.run(_drive(engine, meter, Failing()))

    assert meter.used == 0.0
    assert sum(row.usd for row in meter.entries) == meter.used
    assert meter.entries == ()


# ---------------------------------------------------------------- a raising sink fails closed


def test_a_raising_sink_fails_closed_and_stays_chained(engine: Engine, run: str) -> None:
    """The writer's failure surfaces chained to the in-flight typed-output failure.

    Nothing is swallowed: no fabricated entry is written, and the real entry the meter recorded
    before the sink raised is the only one.
    """
    meter = SpendMeter(10.0, TABLE)
    scripted = Scripted(*USAGES)

    def raising_sink(entry: SpendEntry) -> None:
        raise SinkFault("the stage_spend writer failed")

    with pytest.raises(SinkFault) as caught:
        asyncio.run(_drive(engine, meter, scripted, sink=raising_sink))

    assert isinstance(caught.value.__context__, TypedOutputFailed)
    assert len(meter.entries) == 1  # the meter's real entry; no phantom second one
