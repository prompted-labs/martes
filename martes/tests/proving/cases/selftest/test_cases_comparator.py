"""Every case leg that sends a model request through the ledgered model, run offline against the
real request comparator (``martes.llm.binding``, S28-01 R1-01) with a stand-in provider.

The comparator is default-deny: a request element it does not recognise is refused
(``PassContentRefused``, a ``pass_content_*`` reason code) **before** the provider is called. So
each leg here runs its own request-building code with a stand-in provider -- an in-process
loopback daemon (``tests/unit/llm/llm_support.LoopbackDaemon``, loaded by path) behind the real
``DaemonClient``, or a scripted inner model behind the real ``LedgeredModel`` -- and passes only
when every request the leg made reached the stand-in and none was refused.

Legs covered: PT-1 ``run_calls`` over every M0 prompt in both output modes (PT-1 series and
window, and the PT-2 / PT-4 vision compositions, which use the same ``pair_fixtures``); PT-0's
engine chat (``prog_pt0._model_call``); DOCTOR's minimal role calls (the product's own
``martes.cli.doctor._role_call``, driven, not copied: V14-13); PT-6's probe harness. Legs
that send no request through the ledgered model, and are therefore out of this sweep: the
embedding calls (PT-0, PT-5, F-45; local role, ``/api/embed``), the raw-body probes (PT-1 d/e,
F-33 limbs; built by the case and sent through the C-04 zone directly, S28-13 residual), and the
F-33 code limb (no pass: refused before the model layer).
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import logging
import sys
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from pydantic_ai import Tool
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from martes.egress import load_package_policy, pass_scope
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import OUTPUT_RETRIES, DaemonClient, LedgeredModel
from martes.llm.binding import canonical_tool_definition
from martes.llm.ledger import CallLedger
from martes.llm.model import output_spec
from martes.llm.prompts import package_prompt_registry
from martes.llm.roles import ROLE_SPECS, RoleBinding
from martes.obs import run_scope
from martes.state import Database, ensure_ledger, prepare_data_directory, read_llm_calls
from proving.cases.runner.legs_pt1 import Engine, pair_fixtures, run_calls
from proving.cases.runner.legs_pt6 import (
    PT6_FIXTURES,
    TOOL_NAME,
    _lookup_tool,
    probe_harness,
    probe_pass,
    probe_texts,
)

MARTES = Path(__file__).resolve().parents[4]


def _load_llm_support() -> Any:
    """The S-06 loopback daemon helpers (``tests/unit/llm/llm_support.py``), by path, read-only."""
    path = MARTES / "tests" / "unit" / "llm" / "llm_support.py"
    spec = importlib.util.spec_from_file_location("llm_support", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("llm_support", module)
    spec.loader.exec_module(module)
    return module


support = _load_llm_support()
REFUSAL = "pass_content_refused"


@pytest.fixture(autouse=True)
def _registry() -> Iterator[None]:
    with support.clean_registry():
        yield


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_ledger(db)
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def refusals(caplog: pytest.LogCaptureFixture) -> Callable[[], list[str]]:
    """The model layer's refusal log lines (it logs ``pass_content_refused`` by code only)."""
    caplog.set_level(logging.DEBUG, logger="martes")
    return lambda: [r.getMessage() for r in caplog.records if REFUSAL in r.getMessage()]


Scenario = Callable[[Engine, Any], Awaitable[Any]]


def _through_loopback(tmp_path: Path, database: Database, scenario: Scenario) -> Any:
    """Run ``scenario`` with a real ``DaemonClient`` whose daemon is the loopback stand-in."""

    async def main() -> tuple[Any, Any]:
        async with support.LoopbackDaemon() as daemon:
            config = support.load_site(
                tmp_path, daemon.url, support.site_text(data_dir=tmp_path / "data")
            )
            audit = support.audit_writer(
                database, tmp_path / "secrets" / "audit.key", tmp_path / "data"
            )
            client = await DaemonClient.start(
                config, policy=load_package_policy(), audit=audit, database=database
            )
            try:
                with run_scope(support.RUN_ID) as run_id:
                    out = await scenario(Engine(client, database, audit, config, run_id), daemon)
            finally:
                await client.aclose()
            return out, daemon

    return asyncio.run(main())


_CHAT = "/v1/chat/completions"


def _chats(daemon: Any) -> int:
    return int(daemon.paths("POST").count(_CHAT))


def _invalid_replies(daemon: Any, tag: str | None, mode: str, count: int) -> None:
    """Replies that never validate, so the leg also sends every retry (history + feedback)."""
    assert tag is not None
    for _ in range(count):
        if mode == "prompted":
            daemon.chat_replies.append(support.text_reply(tag, "not a typed output"))
        else:
            daemon.chat_replies.append(support.tool_reply(tag, {}))


# --------------------------------------------------------------- PT-1 / PT-2 / PT-4 chat legs


def _prompts_with_fixtures() -> list[str]:
    manifest = package_fixture_manifest()
    known = set(manifest.ids(""))
    return [
        prompt_id
        for prompt_id in package_prompt_registry().ids()
        if set(pair_fixtures(prompt_id, 1)) <= known
    ]


@pytest.mark.parametrize("mode", ["tool", "prompted"])
@pytest.mark.parametrize("prompt_id", _prompts_with_fixtures())
def test_pt1_run_calls_pass_the_comparator(
    tmp_path: Path,
    database: Database,
    refusals: Callable[[], list[str]],
    prompt_id: str,
    mode: str,
) -> None:
    prompt = package_prompt_registry().get(prompt_id)

    async def scenario(engine: Engine, daemon: Any) -> Any:
        tag = engine.client.registry.binding(prompt.role).tag
        _invalid_replies(daemon, tag, mode, OUTPUT_RETRIES + 1)
        facts, _stopped = await run_calls(engine, prompt.role, prompt_id, mode, [1])
        return facts

    facts, daemon = _through_loopback(tmp_path, database, scenario)
    (entry,) = facts
    assert not str(entry.get("reason_code") or "").startswith("pass_content"), entry
    assert not refusals(), refusals()
    # every request the leg made (first call and every retry) reached the stand-in
    assert _chats(daemon) == OUTPUT_RETRIES + 1, (entry, daemon.paths("POST"))
    assert entry["error_type"] == "TypedOutputFailed"


def test_the_sweep_covers_the_vision_prompts_pt2_and_pt4_use() -> None:
    covered = set(_prompts_with_fixtures())
    assert "martes.prompt.transcription" in covered  # PT-2 / PT-4 transcribe_pages
    assert any(len(pair_fixtures(p, 1)) == 2 for p in covered), "no multimodal pass swept"


# --------------------------------------------------------------- PT-0 engine chat, DOCTOR


def test_pt0_engine_chat_passes_the_comparator(
    tmp_path: Path, database: Database, refusals: Callable[[], list[str]]
) -> None:
    from proving.cases.engine import prog_pt0

    async def scenario(engine: Engine, daemon: Any) -> Any:
        tag = engine.client.registry.binding("ingestion").tag
        _invalid_replies(daemon, tag, "tool", OUTPUT_RETRIES + 1)
        return await prog_pt0._model_call("chat", engine.config, engine.database, engine.audit)

    fields, daemon = _through_loopback(tmp_path, database, scenario)
    assert fields["outcome"] == "typed_output_failed", fields
    assert not refusals() and _chats(daemon) == OUTPUT_RETRIES + 1


def _doctor_role_calls(
    tmp_path: Path, database: Database, replies: Callable[[Any, str, str], None]
) -> tuple[list[dict[str, Any]], Any]:
    """Drive the product's own ``martes.cli.doctor._role_call`` (no copy) for every configured
    remote role, with the real ``DaemonClient`` and comparator over the loopback stand-in. The
    records are those doctor itself writes, read off its ``_Report``."""
    from martes.cli import doctor

    class Recorded(doctor._Report):
        def __init__(self) -> None:
            super().__init__()
            self.records: list[dict[str, Any]] = []

        def line(self, record: str, fields: Any) -> None:
            self.records.append({"record": record, **fields})

    async def scenario(engine: Engine, daemon: Any) -> Any:
        report = Recorded()
        for binding in engine.client.registry.configured("remote"):
            tag = binding.tag
            assert tag is not None
            if binding.role in doctor._PROBES:  # a role doctor skips sends nothing to answer
                replies(daemon, binding.role, tag)
            await doctor._role_call(report, engine.client, binding)
        return [r for r in report.records if r.get("check") == "role_call"]

    records, daemon = _through_loopback(tmp_path, database, scenario)
    return list(records), daemon


def test_doctor_role_calls_pass_the_comparator(
    tmp_path: Path, database: Database, refusals: Callable[[], list[str]]
) -> None:
    """Doctor's real role call, every request (and every retry) admitted by the comparator."""

    def invalid(daemon: Any, role: str, tag: str) -> None:
        _invalid_replies(daemon, tag, "tool", OUTPUT_RETRIES + 1)

    records, daemon = _doctor_role_calls(tmp_path, database, invalid)
    called = [r for r in records if r["status"] != "not_run"]
    assert {r["role"] for r in called} == {"martes", "ingestion"}, records
    for record in called:
        assert record["status"] == "failed" and record["error_type"] == "TypedOutputFailed", record
        assert not str(record["reason_code"]).startswith("pass_content"), record
    assert not refusals() and _chats(daemon) == len(called) * (OUTPUT_RETRIES + 1)


# Synthetic typed replies of the two probe contracts (the shapes the S-11 doctor tests use).
_TYPED_REPLIES: dict[str, dict[str, Any]] = {
    "martes": {
        "material_class": "battery_cathode",
        "hard_filters": [{"kind": "element", "symbol": "Li", "presence": "required"}],
        "preferences": [],
        "fuzzy_defaults": [],
        "mode": "triage",
    },
    "ingestion": {
        "profile_id": "prof.sweep.test",
        "material_class": "battery_cathode",
        "property_ids": ["specific_capacity"],
        "sections": ["abstract"],
    },
}


def test_doctor_role_calls_record_ok_on_typed_replies(
    tmp_path: Path, database: Database, refusals: Callable[[], list[str]]
) -> None:
    """Each probed role answered with a typed reply: doctor's own records say ``ok``."""

    def typed(daemon: Any, role: str, tag: str) -> None:
        daemon.chat_replies.append(support.tool_reply(tag, _TYPED_REPLIES[role]))

    records, daemon = _doctor_role_calls(tmp_path, database, typed)
    by_role = {r["role"]: r for r in records}
    for role in ("martes", "ingestion"):
        assert by_role[role]["status"] == "ok", by_role[role]
        assert by_role[role]["requests"] == 1 and by_role[role]["output_mode"] == "tool"
    assert by_role["helpers"]["status"] == "not_run"
    assert not refusals() and _chats(daemon) == 2


# --------------------------------------------------------------- PT-6 harness children


def test_pt6_probe_harness_passes_the_comparator(
    database: Database, refusals: Callable[[], list[str]]
) -> None:
    """Every child of every PT-6 probe behind the real ``LedgeredModel`` (role ``martes``, the
    query-spec prompt, tool output mode), with a scripted inner model as the provider."""
    manifest = package_fixture_manifest()
    prompt = package_prompt_registry().get("martes.prompt.query_spec")
    good = json.loads(manifest.load("contracts.query_spec.01").text())
    reached: dict[str, int] = {}
    sent_tools: list[tuple[str, str | None, Any]] = []

    def stand_in(kind: str) -> FunctionModel:
        async def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            reached[kind] = reached.get(kind, 0) + 1
            sent_tools.extend(
                (t.name, t.description, t.parameters_json_schema) for t in info.function_tools
            )
            if kind == "timeout":
                await asyncio.sleep(1)
            if info.output_tools:
                return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, good)])
            if info.function_tools and len(messages) == 1:
                return ModelResponse(parts=[ToolCallPart(TOOL_NAME, {"name": "alpha"})])
            return ModelResponse(parts=[TextPart("7")])

        return FunctionModel(respond, model_name=support.MARTES_TAG)  # replies name the tag

    def ledgered(kind: str) -> Callable[[], LedgeredModel]:
        binding = RoleBinding(ROLE_SPECS["martes"], support.MARTES_TAG, None, "site")
        return lambda: LedgeredModel(
            stand_in(kind),
            binding=binding,
            prompt=prompt,
            output_mode="tool",
            ledger=CallLedger(database),
        )

    async def main() -> dict[str, Any]:
        with run_scope(support.RUN_ID), pass_scope(probe_pass(manifest)):
            return await probe_harness(
                {k: ledgered(k) for k in ("typed", "tool", "usage", "timeout", "spend")},
                typed_spec=output_spec(prompt.contract, "tool"),
                typed_class=prompt.contract,
                typed_instructions=prompt.text,
                typed_task=manifest.load("contracts.query_spec.01").text(),
                texts=probe_texts(manifest),
            )

    report = asyncio.run(main())
    assert not refusals(), refusals()
    assert report["per_child_tool"]["tool_calls"] == 1, report
    assert {"typed", "tool", "usage", "timeout"} <= set(reached), reached
    shipped = json.loads(manifest.load(PT6_FIXTURES[-1]).text())
    sent = {(n, d, json.dumps(p, sort_keys=True)) for n, d, p in sent_tools}
    expected = (
        shipped["name"],
        shipped["description"],
        json.dumps(shipped["parameters_json_schema"], sort_keys=True),
    )
    assert sent == {expected}, sent
    assert read_llm_calls(database)


def test_the_leg_tool_is_exactly_the_shipped_definition() -> None:
    """Name, description, parameter schema and return schema, byte for byte canonical."""
    manifest = package_fixture_manifest()
    tool = _lookup_tool(probe_texts(manifest), [])
    assert canonical_tool_definition(tool.tool_def) == manifest.load(PT6_FIXTURES[-1]).text()


def test_a_tool_that_differs_from_the_shipped_definition_is_refused(
    database: Database,
) -> None:
    """Falsifier: the same leg tool with a docstring (a parameter description) is not admitted."""
    from pydantic_ai import Agent

    from martes.llm.errors import PassContentRefused

    manifest = package_fixture_manifest()
    prompt = package_prompt_registry().get("martes.prompt.query_spec")
    texts = probe_texts(manifest)

    def lookup_count(name: str) -> int:
        """Return a count.

        Args:
            name: the name to look up.
        """
        return 7

    inner = FunctionModel(lambda m, i: ModelResponse(parts=[TextPart("7")]))
    model = LedgeredModel(
        inner,
        binding=RoleBinding(ROLE_SPECS["martes"], support.MARTES_TAG, None, "site"),
        prompt=prompt,
        output_mode="tool",
        ledger=CallLedger(database),
    )
    agent: Agent[None, str] = Agent(
        model,
        instructions=texts.tool_instructions,
        tools=[Tool(lookup_count, name=TOOL_NAME, description=texts.tool_description)],
    )

    async def main() -> None:
        with run_scope(support.RUN_ID), pass_scope(probe_pass(manifest)):
            await agent.run(texts.task)

    with pytest.raises(PassContentRefused) as caught:
        asyncio.run(main())
    assert caught.value.reason_code == "pass_content_tool_definition"
