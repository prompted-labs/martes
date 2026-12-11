"""S71: the paid leg's pre-dispatch spend check at the two billing sites (F26, F27).

The check-site set must **equal** the ``_record_spend`` call-site set: ``chat`` and the
embedding path, never ``classify``. The guard is the billing site's own -- a client with no
meter, or a call outside a ``martes.stage/1`` stage, is not checked -- so the rule is
**stage-gated**, not price-gated: an ``embed`` at a reached cap is refused by design although it
bills ``$0``.

Every test drives the **real** ``DaemonClient``; only the chat model's transport is scripted and
no request leaves the loopback listener. No paid call, no network.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
from pathlib import Path
from typing import Any

import pytest
from llm_support import EMBED_TAG, REMOTE_TAG, Engine, LoopbackDaemon, tags_entry
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.usage import RequestUsage

from martes import llm as llm_package
from martes.contracts.crop_check import CropCheck
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import DaemonClient, LedgeredModel, StructuredInputPass
from martes.llm import client as client_module
from martes.llm.ledger import CallLedger
from martes.llm.prompts import package_prompt_registry
from martes.llm.roles import ROLE_SPECS, RoleBinding
from martes.obs.context import stage_context
from martes.orchestrate.errors import SpendCapReached
from martes.orchestrate.spend import SpendMeter, package_price_table
from martes.state import Database

ROLE = "ingestion"
PROMPT = "martes.prompt.crop_check"
CANARY = "canary.request_text"
STAGE = "transcribe"
TABLE = package_price_table()
CHAT_PATH = "/v1/chat/completions"
EMBED_PATH = "/api/embed"
GOOD = {"crop_id": "crop-1", "content": "table", "is_complete": True, "issues": []}


class Scripted:
    """A scripted inner chat model: one valid ``CropCheck`` response per request."""

    def __init__(self) -> None:
        self.calls = 0

    def model(self) -> FunctionModel:
        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            self.calls += 1
            return ModelResponse(
                parts=[ToolCallPart(info.output_tools[0].name, GOOD)],
                usage=RequestUsage(input_tokens=11, output_tokens=7),
                model_name=REMOTE_TAG,
            )

        return FunctionModel(respond, model_name=REMOTE_TAG)


def _remote_model(database: Database, scripted: Scripted) -> LedgeredModel:
    binding = RoleBinding(ROLE_SPECS[ROLE], REMOTE_TAG, None, "site")
    return LedgeredModel(
        scripted.model(),
        binding=binding,
        prompt=package_prompt_registry().get(PROMPT),
        output_mode="tool",
        ledger=CallLedger(database),
    )


async def _chat(
    engine: Engine,
    daemon: LoopbackDaemon,
    scripted: Scripted,
    *,
    meter: SpendMeter | None,
    stage: str | None = STAGE,
) -> Any:
    """Drive the real ``chat()`` with ``meter``, inside ``stage`` when one is named.

    ``daemon`` and ``scripted`` belong to the caller so a test can inspect what the wire and the
    model saw **after** a refused call raised.
    """
    async with daemon:
        client = await DaemonClient.start(
            engine.config(daemon),
            policy=engine.policy,
            audit=engine.audit,
            database=engine.database,
            meter=meter,
        )
        try:
            model = _remote_model(engine.database, scripted)
            object.__setattr__(
                client, "remote_model", lambda role, prompt_id, *, output_mode=None: model
            )
            granted = StructuredInputPass(package_fixture_manifest().load(CANARY))
            if stage is None:
                return await client.chat(ROLE, PROMPT, granted)
            with stage_context(stage):
                return await client.chat(ROLE, PROMPT, granted)
        finally:
            await client.aclose()


async def _embed_text(
    engine: Engine,
    daemon: LoopbackDaemon,
    *,
    meter: SpendMeter | None,
    stage: str | None = STAGE,
) -> Any:
    """Drive the real embedding path (the second billing site) with ``meter``."""
    async with daemon:
        client = await DaemonClient.start(
            engine.config(daemon),
            policy=engine.policy,
            audit=engine.audit,
            database=engine.database,
            meter=meter,
        )
        try:
            if stage is None:
                return await client.embed_text("synthetic claim text")
            with stage_context(stage):
                return await client.embed_text("synthetic claim text")
        finally:
            await client.aclose()


def _posts(daemon: LoopbackDaemon, path: str) -> list[Any]:
    return [r for r in daemon.requests if r.method == "POST" and r.path == path]


# ---------------------------------------------------------------- F26: chat refuses pre-dispatch


def test_a_reached_cap_refuses_chat_before_dispatch(engine: Engine, run: str) -> None:
    """A cap of zero refuses the first remote call; the model and the wire both see nothing."""
    meter = SpendMeter(0.0, TABLE)
    daemon = LoopbackDaemon()
    scripted = Scripted()

    with pytest.raises(SpendCapReached) as caught:
        asyncio.run(_chat(engine, daemon, scripted, meter=meter, stage=STAGE))

    assert caught.value.stage == STAGE
    assert meter.entries == ()  # nothing was billed
    # The refusal happens before ``remote_model`` and before any chat request is sent.
    assert scripted.calls == 0
    assert _posts(daemon, CHAT_PATH) == []


def test_a_meter_at_its_cap_refuses_the_next_chat(engine: Engine, run: str) -> None:
    """A meter already spent to its cap refuses the next ``chat()`` with the stage named."""
    meter = SpendMeter(0.000001, TABLE)
    meter.add(REMOTE_TAG, 1_000_000, 0)  # exactly one unit per million tokens: at the cap
    daemon = LoopbackDaemon()
    scripted = Scripted()

    with pytest.raises(SpendCapReached):
        asyncio.run(_chat(engine, daemon, scripted, meter=meter, stage=STAGE))

    assert scripted.calls == 0
    assert _posts(daemon, CHAT_PATH) == []


# ---------------------------------------------------------------- F27: embed is a check site


def test_a_reached_cap_refuses_embed_before_dispatch(engine: Engine, run: str) -> None:
    """An ``embed`` at a reached cap is refused by design, before its request is sent.

    The rule is stage-gated, not price-gated: the call would bill ``$0``, and it is still
    refused because the billing site is a check site.
    """
    meter = SpendMeter(0.0, TABLE)
    daemon = LoopbackDaemon(
        tags=[tags_entry(EMBED_TAG)],
        embed_replies=[(200, b'{"embeddings": [[0.1, 0.2]]}')],
    )

    with pytest.raises(SpendCapReached):
        asyncio.run(_embed_text(engine, daemon, meter=meter, stage=STAGE))

    assert _posts(daemon, EMBED_PATH) == []


def test_the_guard_is_stage_gated_not_price_gated(engine: Engine, run: str) -> None:
    """Outside a ``martes.stage/1`` stage the check does not fire -- and bills nothing.

    This asserts the guard's shape (``stage in STAGE_ORDER``), not a price rule: an unbilled
    call outside a stage is not refused by a reached meter.
    """
    meter = SpendMeter(0.0, TABLE)
    daemon = LoopbackDaemon()
    scripted = Scripted()

    result = asyncio.run(_chat(engine, daemon, scripted, meter=meter, stage=None))

    assert isinstance(result.output, CropCheck)
    assert scripted.calls == 1
    assert meter.entries == ()  # no stage, so no bill and no check


def test_an_unmetered_client_is_not_checked(engine: Engine, run: str) -> None:
    """A client with no meter (a harness child's) has no cap to check, and still runs."""
    daemon = LoopbackDaemon()
    scripted = Scripted()

    result = asyncio.run(_chat(engine, daemon, scripted, meter=None, stage=STAGE))

    assert isinstance(result.output, CropCheck)
    assert scripted.calls == 1


# ---------------------------------------------------------------- F27: the sets are equal


def _call_sites(attribute: str) -> dict[str, int]:
    """Count ``self.<attribute>(...)`` calls per enclosing function in ``llm/client.py``."""
    source = Path(client_module.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    counts: dict[str, int] = {}

    class Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.stack: list[str] = []

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        def visit_Call(self, node: ast.Call) -> None:
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == attribute:
                enclosing = self.stack[-1]
                counts[enclosing] = counts.get(enclosing, 0) + 1
            self.generic_visit(node)

    Visitor().visit(tree)
    return counts


def test_the_check_sites_equal_the_billing_sites() -> None:
    """F27: set **equality**, not containment -- and exactly one call per billing site."""
    check_sites = _call_sites("_check_spend")
    billing_sites = _call_sites("_record_spend")

    assert check_sites == billing_sites
    assert check_sites == {"chat": 1, "_embed_inputs": 1}
    # The classifier is neither a billing nor a check site.
    for classifier_site in ("classify", "classify_fixed"):
        assert classifier_site not in check_sites
        assert classifier_site not in billing_sites


# ---------------------------------------------------------------- the residual


def test_the_residual_names_one_chat_as_three_requests() -> None:
    """PO-P3: one ``chat()`` is up to ``1 + OUTPUT_RETRIES`` = three requests, one entry."""
    assert 1 + client_module.OUTPUT_RETRIES == 3
    residual = inspect.getdoc(DaemonClient._check_spend) or ""
    assert "1 + OUTPUT_RETRIES" in residual
    assert "three requests" in residual
    assert "one summed entry" in residual


def test_the_package_exports_nothing_new_for_the_check() -> None:
    """The check adds no public name (the row's "no counter and no event")."""
    assert not hasattr(llm_package, "_check_spend")
    assert "_check_spend" not in llm_package.__all__
