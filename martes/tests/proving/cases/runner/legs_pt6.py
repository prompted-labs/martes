"""PT-6 leg (S-22): the harness at its pinned version, children on the deepseek tag.

``probe_harness`` is model-agnostic so the same code is exercised offline (scripted
``FunctionModel`` stand-ins, ``selftest/test_cases_pt6.py``) and live (the ledgered deepseek model
through the real C-04 transport and C-06 client, the ``harness_children`` leg below). It reports
**facts only** (counts, booleans, type names, tool names, versions): never a child's output.

What is observed, and how:

* **typed child output** -- a child ``Agent`` whose ``output_type`` is the product contract; an
  output validator counts the instances that validated as that contract;
* **per-child tools** -- a child with a local tool (a constant lookup); the tool's call counter, and
  the parent's own tool list (which must hold ``delegate_task`` only: a child's tool is not the
  parent's);
* **max_calls** -- a delegate with ``max_calls=1`` delegated to twice: the second returns the
  ``on_failure`` marker without running the child;
* **usage** -- a tool-using child with ``UsageLimits(request_limit=1)``: the second request is a
  soft outcome (the marker), not a run-stopping error;
* **timeouts** -- a child with a tiny ``timeout_seconds``: the marker;
* **spend** -- a standalone tool-using agent with ``SpendLimits`` (one-token run budget): the next
  request raises ``SpendLimitExceeded``;
* **depth** -- two scripted levels with ``max_depth`` 2 then 3: a run at the limit has no
  ``delegate_task``. (A mechanic observed on the tool list; it needs no model.)

**Every text a child model receives is pass content (S28-01).** The model layer refuses any
outbound element that is not a part of the bound pass, the bound prompt, or the layer's own fixed
framing, so the probe's texts are shipped synthetic fixtures (``contracts.pt6.*``, byte-identical to
the probe texts PT-6 always used): the child task (``contracts.pt6.task``), the tool child's
instructions (``contracts.pt6.tool_instructions``) and the lookup tool's description
(``contracts.pt6.tool_description``, with no parameter descriptions). A function tool is admitted
only as a **shipped definition** carried in the pass (``binding.canonical_tool_definition``): its
name, description, parameter schema and return schema must equal ``contracts.pt6.tool_definition``
exactly, so the leg's real tool is ``lookup_count(name: str) -> int`` with the definition's own
description and no docstring (``_lookup_tool``). ``probe_pass`` binds all of them, with the typed
child's query-spec fixture, into one ``StructuredInputPass``; the typed child's instructions are
the bound prompt's own text.

The parent is a scripted model on purpose: *which* delegation it makes is the thing under test, not
the parent model's willingness to choose it. Soft outcomes are recognised by the ``on_failure``
marker each delegate carries (no capability event hook is used: a hook turns the run to streaming,
which the ledgered model refuses).
"""

from __future__ import annotations

import asyncio
import importlib.metadata
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from pydantic_ai import Agent, Tool
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models import Model
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.usage import UsageLimits
from pydantic_ai_harness import SpendLimits, SubAgent, SubAgents
from pydantic_ai_harness.spend import Budget

from martes.egress import pass_scope
from martes.fixtures.loader import FixtureManifest, package_fixture_manifest
from martes.llm import OUTPUT_RETRIES, StructuredInputPass
from martes.llm.model import output_spec
from martes.llm.roles import CHAT_PATH
from proving.cases.counts import WindowMeter
from proving.cases.legs import LegContext, leg
from proving.cases.passcontent import refused_fields
from proving.cases.runner.legs_pt1 import error_facts, open_engine

__all__ = [
    "MARKER",
    "PT6_FIXTURES",
    "TOOL_NAME",
    "TOOL_RESULT",
    "ProbeModels",
    "ProbeTexts",
    "harness_children",
    "probe_harness",
    "probe_pass",
    "probe_texts",
]

MARKER: Final = "pt6_soft_outcome"
TOOL_RESULT: Final = 7
_PROMPT_ID: Final = "martes.prompt.query_spec"
_FIXTURE_ID: Final = "contracts.query_spec.01"
_TASK_ID: Final = "contracts.pt6.task"
_INSTRUCTIONS_ID: Final = "contracts.pt6.tool_instructions"
_DESCRIPTION_ID: Final = "contracts.pt6.tool_description"
_DEFINITION_ID: Final = "contracts.pt6.tool_definition"
PT6_FIXTURES: Final = (_FIXTURE_ID, _TASK_ID, _INSTRUCTIONS_ID, _DESCRIPTION_ID, _DEFINITION_ID)
TOOL_NAME: Final = "lookup_count"
_TIMEOUT_SECONDS: Final = 0.05


@dataclass(frozen=True)
class ProbeTexts:
    """The probe's texts toward a child model: each is the text of a part of the bound pass."""

    task: str
    tool_instructions: str
    tool_description: str


def probe_pass(manifest: FixtureManifest) -> StructuredInputPass:
    """The one pass every PT-6 child request is bound to: the typed child's query-spec fixture and
    the ``contracts.pt6.*`` probe texts and the lookup tool's shipped definition."""
    return StructuredInputPass(*(manifest.load(i) for i in PT6_FIXTURES), manifest=manifest)


def _shipped_description(manifest: FixtureManifest) -> str:
    """The lookup tool's description, from its shipped definition (one source for it). Refuses a
    definition that does not name the leg's tool or whose description differs from the
    ``contracts.pt6.tool_description`` part."""
    definition = json.loads(manifest.load(_DEFINITION_ID).text())
    description = definition.get("description") if isinstance(definition, dict) else None
    if (
        not isinstance(definition, dict)
        or definition.get("name") != TOOL_NAME
        or description != manifest.load(_DESCRIPTION_ID).text()
    ):
        raise ValueError("pt6_tool_definition_mismatch")
    return str(description)


def probe_texts(manifest: FixtureManifest) -> ProbeTexts:
    return ProbeTexts(
        task=manifest.load(_TASK_ID).text(),
        tool_instructions=manifest.load(_INSTRUCTIONS_ID).text(),
        tool_description=_shipped_description(manifest),
    )


ProbeModels = Mapping[str, Callable[[], Model]]
"""``typed``, ``tool``, ``usage``, ``timeout``, ``spend``: a fresh model for each child."""


def _scripted_parent(delegations: list[tuple[str, str]], seen: list[ToolReturnPart]) -> Model:
    """A parent that makes the given ``(agent_name, task)`` delegations in order, then stops."""
    state = {"i": 0}

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        for message in messages:
            for part in getattr(message, "parts", []):
                if isinstance(part, ToolReturnPart) and part not in seen:
                    seen.append(part)
        index = state["i"]
        if index < len(delegations):
            state["i"] += 1
            name, task = delegations[index]
            return ModelResponse(
                parts=[ToolCallPart("delegate_task", {"agent_name": name, "task": task})]
            )
        return ModelResponse(parts=[TextPart("done")])

    return FunctionModel(respond)


def _soft(seen: list[ToolReturnPart]) -> list[bool]:
    """For each delegation result: did the harness return the marker (a soft outcome)?"""
    return [isinstance(p.content, str) and MARKER in p.content for p in seen]


def _lookup_tool(texts: ProbeTexts, counter: list[int]) -> Tool[None]:
    """The local constant lookup, exactly the shipped ``contracts.pt6.tool_definition``: name
    ``lookup_count``, one string parameter ``name``, an integer return, the definition's
    description, and no parameter descriptions (the function carries no docstring on purpose:
    pydantic-ai would send one)."""

    def lookup_count(name: str) -> int:
        counter.append(1)
        return TOOL_RESULT

    return Tool(lookup_count, name=TOOL_NAME, description=texts.tool_description)


def _tool_child(model: Model, counter: list[int], name: str, texts: ProbeTexts) -> Agent[None, str]:
    # ``description`` is read by the (scripted, local) parent only; it never reaches the child
    return Agent(
        model,
        name=name,
        description="looks a count up",
        instructions=texts.tool_instructions,
        tools=[_lookup_tool(texts, counter)],
    )


def _failure(exc: BaseException | None) -> dict[str, Any]:
    """A probe run's failure as data: ``error_type`` (``None``: it ran), and for a
    ``PassContentRefused`` its typed outcome with the ``pass_content_*`` code (F2)."""
    if exc is None:
        return {"error_type": None}
    return {"error_type": type(exc).__name__, **refused_fields(exc)}


async def _run(parent: Agent[None, str]) -> dict[str, Any]:
    """Run a parent; its failure as data (``_failure``)."""
    try:
        await parent.run("go")
    except Exception as exc:  # noqa: BLE001 - reported by type and code only
        return _failure(exc)
    return _failure(None)


def _parent(model: Model, agents: list[SubAgent[None]], depth: int = 3) -> Agent[None, str]:
    return Agent(model, capabilities=[SubAgents(agents=agents, max_depth=depth)])


async def probe_harness(
    models: ProbeModels,
    *,
    typed_spec: Any,
    typed_class: type,
    typed_instructions: str,
    typed_task: str,
    texts: ProbeTexts,
) -> dict[str, Any]:
    """Run every probe; see the module docstring. Exceptions are reported by type (and a
    ``PassContentRefused`` by its typed outcome and code, F2), never raised."""
    report: dict[str, Any] = {
        "harness_version": importlib.metadata.version("pydantic-ai-harness"),
        "pydantic_ai_version": importlib.metadata.version("pydantic-ai-slim"),
    }

    # typed child output + max_calls
    validated: list[int] = []
    typed: Agent[None, Any] = Agent(
        models["typed"](),
        name="typed",
        description="answers in the typed contract",
        output_type=typed_spec,
        instructions=typed_instructions,
        retries=OUTPUT_RETRIES,
    )

    @typed.output_validator
    def _count(output: Any) -> Any:
        if isinstance(output, typed_class):
            validated.append(1)
        return output

    seen: list[ToolReturnPart] = []
    parent = _parent(
        _scripted_parent([("typed", typed_task), ("typed", typed_task)], seen),
        [SubAgent(typed, max_calls=1, on_failure=MARKER)],
    )
    error = await _run(parent)
    soft = _soft(seen)
    report["typed_and_max_calls"] = {
        **error,
        "delegations": len(seen),
        "typed_outputs_validated": len(validated),
        "first_delegation_ran": bool(soft[:1]) and not soft[0],
        "second_delegation_soft": len(soft) > 1 and soft[1],
        "max_calls": 1,
    }

    # per-child tool
    tool_calls: list[int] = []
    parent_tools: list[list[str]] = []

    def spying(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        parent_tools.append(sorted(t.name for t in info.function_tools))
        return ModelResponse(parts=[TextPart("done")])

    seen = []
    parent = _parent(
        _scripted_parent([("tooler", texts.task)], seen),
        [SubAgent(_tool_child(models["tool"](), tool_calls, "tooler", texts), on_failure=MARKER)],
    )
    error = await _run(parent)
    spy_agent = Agent(
        FunctionModel(spying),
        capabilities=[
            SubAgents(agents=[SubAgent(_tool_child(FunctionModel(spying), [], "x", texts))])
        ],
    )
    await spy_agent.run("go")
    soft = _soft(seen)
    report["per_child_tool"] = {
        **error,
        "tool_calls": len(tool_calls),
        "delegation_ran": bool(soft) and not soft[0],
        "parent_tools": parent_tools[0] if parent_tools else [],
    }

    # usage limit: a delegate allowed one request that needs two
    seen = []
    parent = _parent(
        _scripted_parent([("limited", texts.task)], seen),
        [
            SubAgent(
                _tool_child(models["usage"](), [], "limited", texts),
                usage_limits=UsageLimits(request_limit=1),
                on_failure=MARKER,
            )
        ],
    )
    error = await _run(parent)
    report["usage_limit"] = {
        **error,
        "soft_outcome": any(_soft(seen)),
        "request_limit": 1,
    }

    # timeout
    seen = []
    parent = _parent(
        _scripted_parent([("slow", texts.task)], seen),
        [
            SubAgent(
                _tool_child(models["timeout"](), [], "slow", texts),
                timeout_seconds=_TIMEOUT_SECONDS,
                on_failure=MARKER,
            )
        ],
    )
    error = await _run(parent)
    report["timeout"] = {
        **error,
        "soft_outcome": any(_soft(seen)),
        "timeout_seconds": _TIMEOUT_SECONDS,
    }

    # spend: a standalone agent under a one-token run budget
    spent: Agent[None, str] = Agent(
        models["spend"](),
        instructions=texts.tool_instructions,
        tools=[_lookup_tool(texts, [])],
        capabilities=[SpendLimits[None](budgets=[Budget(tokens=1, window="run")])],
    )
    error = await _run_prompt(spent, texts.task)
    report["spend_limit"] = {**error, "token_ceiling": 1}

    # depth: the tool list of a run at the limit
    report["depth"] = {
        "at_limit_has_delegate_tool": await _depth_has_delegate(2),
        "below_limit_has_delegate_tool": await _depth_has_delegate(3),
        "max_depth_at_limit": 2,
        "observed_with": "scripted levels (a mechanic read off the tool list; no model needed)",
    }
    return report


async def _run_prompt(agent: Agent[None, str], task: str) -> dict[str, Any]:
    try:
        await agent.run(task)
    except Exception as exc:  # noqa: BLE001 - reported by type and code only
        return _failure(exc)
    return _failure(None)


async def _depth_has_delegate(max_depth: int) -> bool:
    """Whether the middle of three scripted levels, with ``max_depth``, can delegate."""
    mid_tools: list[list[str]] = []

    def mid_respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        mid_tools.append(sorted(t.name for t in info.function_tools))
        return ModelResponse(parts=[TextPart("done")])

    leaf = Agent(FunctionModel(mid_respond), name="leaf", description="leaf")
    mid = Agent(
        FunctionModel(mid_respond),
        name="mid",
        description="middle",
        capabilities=[SubAgents(agents=[SubAgent(leaf)], max_depth=max_depth)],
    )
    top = Agent(
        _scripted_parent([("mid", "go")], []),
        capabilities=[SubAgents(agents=[SubAgent(mid)], max_depth=max_depth)],
    )
    await top.run("go")
    return any("delegate_task" in names for names in mid_tools[:1])


@leg
async def harness_children(ctx: LegContext) -> dict[str, Any]:
    """PT-6 live: every probe against the real deepseek tag, every child request bound to one
    shipped-fixture pass (``probe_pass``)."""
    engine = await open_engine(ctx, name="pt6")
    try:
        client = engine.client
        manifest = package_fixture_manifest()
        fixture = manifest.load(_FIXTURE_ID)
        granted = probe_pass(manifest)
        sample = client.remote_model("martes", _PROMPT_ID, output_mode="tool")
        prompt = sample.prompt

        def make() -> Model:
            return client.remote_model("martes", _PROMPT_ID, output_mode="tool")

        meter = WindowMeter().begin()
        try:
            with pass_scope(granted):
                report = await asyncio.wait_for(
                    probe_harness(
                        {k: make for k in ("typed", "tool", "usage", "timeout", "spend")},
                        typed_spec=output_spec(prompt.contract, "tool"),
                        typed_class=prompt.contract,
                        typed_instructions=prompt.text,
                        typed_task=fixture.text(),
                        texts=probe_texts(manifest),
                    ),
                    timeout=600,
                )
        except Exception as exc:  # noqa: BLE001 - reported by type and reason code only
            report = {"probe_error": error_facts(exc)}
        window = meter.report(engine.database, run_id=engine.run_id, path=CHAT_PATH)
        report.update(
            model_tag=client.registry.binding("martes").tag,
            window=window,
            prompt_id=_PROMPT_ID,
        )
        return report
    finally:
        await engine.client.aclose()
        engine.database.close()
