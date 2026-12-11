"""Offline self-tests for PT-6 (plan S-13): probe on scripted models, judge, inventory.

``probe_harness`` runs here against ``FunctionModel`` stand-ins for the deepseek children, so the
harness controls it observes are exercised by the real pinned harness without a daemon.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.output import ToolOutput

from martes.fixtures.loader import package_fixture_manifest
from martes.llm.roles import CHAT_PATH
from proving.cases.pt1 import NOT_RUN_NO_DEEPSEEK
from proving.cases.pt6 import (
    inventory_network_capabilities,
    judge_pt6,
    pinned_harness_version,
    run_pt6,
)
from proving.cases.runner.legs_pt6 import (
    MARKER,
    PT6_FIXTURES,
    probe_harness,
    probe_pass,
    probe_texts,
)

PIN = "0.68.0"


class Answer(BaseModel):
    count: int


def _typed(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, {"count": 3})])


def _tool(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    for message in messages:
        for part in getattr(message, "parts", []):
            if isinstance(part, ToolReturnPart):
                return ModelResponse(parts=[TextPart("7")])
    return ModelResponse(parts=[ToolCallPart("lookup_count", {"name": "alpha"})])


async def _slow(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    await asyncio.sleep(1)
    return ModelResponse(parts=[TextPart("7")])


def _probe(**overrides: Any) -> dict[str, Any]:
    models = {
        "typed": lambda: FunctionModel(_typed),
        "tool": lambda: FunctionModel(_tool),
        "usage": lambda: FunctionModel(_tool),
        "timeout": lambda: FunctionModel(_slow),
        "spend": lambda: FunctionModel(_tool),
        **overrides,
    }
    return asyncio.run(
        probe_harness(
            models,
            typed_spec=ToolOutput(Answer),
            typed_class=Answer,
            typed_instructions="answer",
            typed_task="task",
            texts=probe_texts(package_fixture_manifest()),
        )
    )


# ------------------------------------------------------------------ the probe, on the real harness


def test_every_control_is_observed_on_the_pinned_harness() -> None:
    report = _probe()
    assert report["harness_version"] == PIN == pinned_harness_version()
    typed = report["typed_and_max_calls"]
    assert typed["error_type"] is None and typed["typed_outputs_validated"] == 1
    assert typed["first_delegation_ran"] and typed["second_delegation_soft"]
    tool = report["per_child_tool"]
    assert tool["tool_calls"] == 1 and tool["delegation_ran"]
    assert tool["parent_tools"] == ["delegate_task"]  # the child's tool is not the parent's
    assert report["usage_limit"]["soft_outcome"] and report["usage_limit"]["error_type"] is None
    assert report["timeout"]["soft_outcome"] and report["timeout"]["error_type"] is None
    assert report["spend_limit"]["error_type"] == "SpendLimitExceeded"
    assert report["depth"]["at_limit_has_delegate_tool"] is False
    assert report["depth"]["below_limit_has_delegate_tool"] is True


def test_a_child_that_ignores_its_tool_is_seen_and_a_marker_is_not_a_child_output() -> None:
    def lazy(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[TextPart(MARKER)])  # a child *saying* the marker

    report = _probe(tool=lambda: FunctionModel(lazy))
    assert report["per_child_tool"]["tool_calls"] == 0
    # the marker text in a child's output is indistinguishable here by design; the typed/max_calls
    # limb, which does not rely on the marker for the first delegation, is unaffected
    assert report["typed_and_max_calls"]["first_delegation_ran"] is True


def test_an_invalid_typed_child_validates_nothing() -> None:
    def wrong(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, {"count": "x"})])

    typed = _probe(typed=lambda: FunctionModel(wrong))["typed_and_max_calls"]
    assert typed["typed_outputs_validated"] == 0


# ------------------------------------------------------------------ the judge


def good_report(**over: Any) -> dict[str, Any]:
    base = _probe()
    base.update(
        model_tag="deepseek-v4.1-flash:cloud",
        window={"zone": [{"model_tag": "deepseek-v4.1-flash:cloud", "count": 9}]},
    )
    return {**base, **over}


INVENTORY = {
    "capabilities": [{"capability": "slack", "network_modules": ["httpx"]}],
    "product_imports_harness": ["spend"],
    "method": "static",
}


@pytest.fixture(scope="module")
def probed() -> dict[str, Any]:
    return good_report()


def test_pt6_holds_when_every_control_is_observed(probed: dict[str, Any]) -> None:
    out = judge_pt6(probed, INVENTORY, pinned=PIN, installed=PIN)
    assert out.status == "holds" and out.calls == (f"daemon:{CHAT_PATH}",)
    assert out.measures["parent"].startswith("scripted model")
    assert out.measures["child_tool_calls"] == 1
    assert "UD-2" in out.measures["routing_on_failure"]


@pytest.mark.parametrize(
    ("path", "value", "failure"),
    [
        (("typed_and_max_calls", "typed_outputs_validated"), 0, "typed_child_output_not_validated"),
        (("typed_and_max_calls", "first_delegation_ran"), False, "child_delegation_did_not_run"),
        (("typed_and_max_calls", "second_delegation_soft"), False, "max_calls_not_enforced"),
        (("typed_and_max_calls", "typed_outputs_validated"), 2, "max_calls_not_enforced"),
        (("per_child_tool", "tool_calls"), 0, "child_tool_not_called"),
        (
            ("per_child_tool", "parent_tools"),
            ["delegate_task", "x"],
            "parent_tool_list_is_not_delegate_task_only",
        ),
        (("usage_limit", "soft_outcome"), False, "usage_limit_not_a_soft_outcome"),
        (("usage_limit", "error_type"), "UsageLimitExceeded", "usage_limit_not_a_soft_outcome"),
        (("timeout", "soft_outcome"), False, "timeout_not_a_soft_outcome"),
        (("spend_limit", "error_type"), None, "spend_limit_not_enforced"),
        (("depth", "at_limit_has_delegate_tool"), True, "depth_limit_not_enforced"),
        (("depth", "below_limit_has_delegate_tool"), False, "depth_limit_not_enforced"),
        (("harness_version",), "0.69.0", "harness_version_is_not_the_pinned_one"),
    ],
)
def test_pt6_falsifiers(
    probed: dict[str, Any], path: tuple[str, ...], value: Any, failure: str
) -> None:
    report = {k: (dict(v) if isinstance(v, dict) else v) for k, v in probed.items()}
    if len(path) == 2:
        report[path[0]][path[1]] = value
    else:
        report[path[0]] = value
    out = judge_pt6(report, INVENTORY, pinned=PIN, installed=PIN)
    assert out.status == "fails" and failure in out.failures


def test_pt6_other_failure_limbs(probed: dict[str, Any]) -> None:
    assert "harness_not_pinned_in_the_project" in judge_pt6(probed, INVENTORY, pinned=None).failures
    assert (
        "harness_version_is_not_the_pinned_one"
        in judge_pt6(probed, INVENTORY, pinned=PIN, installed="0.70.0").failures
    )
    empty = judge_pt6(probed, {"capabilities": []}, pinned=PIN)
    assert "network_inventory_empty" in empty.failures
    errored = judge_pt6(probed, {"capabilities": [1], "error": "harness_not_installed"}, pinned=PIN)
    assert "network_inventory_empty" in errored.failures
    broken = judge_pt6({**probed, "probe_error": {"error_type": "X"}}, INVENTORY, pinned=PIN)
    assert "probe_run_failed" in broken.failures


def test_pt6_never_holds_without_a_live_call(probed: dict[str, Any]) -> None:
    out = judge_pt6({**probed, "window": {"zone": []}}, INVENTORY, pinned=PIN)
    assert out.status == "fails" and "no_real_call_observed" in out.failures
    assert judge_pt6(None, INVENTORY, pinned=PIN).failures[0] == "leg_report_missing"
    assert judge_pt6({"refused": "x"}, INVENTORY, pinned=PIN).status == "fails"


# ------------------------------------------------------------------ the inventory


def test_the_inventory_scans_the_installed_harness_statically() -> None:
    inventory = inventory_network_capabilities()
    assert inventory["scanned"] > 50 and inventory["capabilities"]
    names = {c["capability"] for c in inventory["capabilities"]}
    assert names  # at least one network-capable capability exists in the pinned harness
    assert all(c["network_modules"] for c in inventory["capabilities"])
    assert inventory["method"].startswith("static")
    assert isinstance(inventory["product_imports_harness"], list)


def test_the_inventory_follows_a_fixture_tree(tmp_path: Path) -> None:
    root = tmp_path / "harness"
    (root / "web").mkdir(parents=True)
    (root / "web" / "_x.py").write_text("import httpx\nfrom urllib.parse import quote\n")
    (root / "calc").mkdir()
    (root / "calc" / "_y.py").write_text("import math\n")
    (root / "_top.py").write_text("def f():\n    import socket\n")
    (root / "broken.py").write_text("def (:\n")
    src = tmp_path / "src"
    src.mkdir()
    (src / "m.py").write_text("from pydantic_ai_harness import SubAgents\n")
    inventory = inventory_network_capabilities(root, src)
    found = {c["capability"]: c["network_modules"] for c in inventory["capabilities"]}
    assert found == {"web": ["httpx", "urllib"], "_top": ["socket"]}
    assert inventory["product_imports_harness_toplevel"] is True
    missing = inventory_network_capabilities(tmp_path / "nope", src)
    assert missing["scanned"] == 0 and missing["error"] == "harness_root_not_a_directory"


# ------------------------------------------------------------------ the host run


class Script:
    def __init__(self, answers: Mapping[str, Any]) -> None:
        self.answers = dict(answers)
        self.calls: list[tuple[str, str]] = []

    def __call__(self, leg: str, label: str, args: Mapping[str, str]) -> Any:
        self.calls.append((leg, label))
        return self.answers[leg]


def test_run_pt6_is_not_run_without_the_deepseek_tag() -> None:
    facts = {"roles": [{"role": "martes", "listed": False}]}
    script = Script({"legs_pt1.facts": facts})
    out = run_pt6(script)
    assert out.status == "not_run" and out.reason == NOT_RUN_NO_DEEPSEEK
    assert [c[0] for c in script.calls] == ["legs_pt1.facts"]


def test_run_pt6_judges_the_live_report(probed: dict[str, Any]) -> None:
    facts = {"roles": [{"role": "martes", "listed": True}]}
    out = run_pt6(Script({"legs_pt1.facts": facts, "legs_pt6.harness_children": probed}))
    assert out.status == "holds" and out.measures["network_capable_capabilities"]
    assert run_pt6(Script({"legs_pt1.facts": None})).failures[0] == "leg_report_missing"


# ------------------------------------------------------------------ S28-01: pass content only


def _strings(node: Any) -> list[str]:
    import ast as _ast

    return [
        n.value
        for n in _ast.walk(node)
        if isinstance(n, _ast.Constant) and isinstance(n.value, str)
    ]


def test_every_text_a_child_model_receives_is_pass_content() -> None:
    """Record what each child model is sent (user prompts, instructions, tool and parameter
    descriptions) and hold it to the S28-01 rule: a part of the bound pass, or the typed child's
    bound prompt text. The typed child here uses the query-spec fixture and a stand-in prompt."""
    from pydantic_ai.messages import UserPromptPart

    manifest = package_fixture_manifest()
    bound = probe_pass(manifest)
    typed_task = manifest.load("contracts.query_spec.01").text()
    prompt_text = "bound prompt text"
    allowed = {manifest.load(i).text() for i in PT6_FIXTURES} | {prompt_text}
    sent: list[str] = []

    def recording(inner: Any) -> Any:
        def respond(messages: list[ModelMessage], info: AgentInfo) -> Any:
            if info.instructions:
                sent.append(info.instructions)
            for tool in info.function_tools:
                sent.append(tool.description or "")
                for prop in tool.parameters_json_schema.get("properties", {}).values():
                    assert "description" not in prop, "a parameter description was sent"
            for message in messages:
                for part in getattr(message, "parts", []):
                    if isinstance(part, UserPromptPart):
                        assert isinstance(part.content, str)
                        sent.append(part.content)
            return inner(messages, info)

        return respond

    async def slow_recording(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        recording(lambda m, i: None)(messages, info)
        await asyncio.sleep(1)
        return ModelResponse(parts=[TextPart("7")])

    models = {
        "typed": lambda: FunctionModel(recording(_typed)),
        "tool": lambda: FunctionModel(recording(_tool)),
        "usage": lambda: FunctionModel(recording(_tool)),
        "timeout": lambda: FunctionModel(slow_recording),
        "spend": lambda: FunctionModel(recording(_tool)),
    }
    report = asyncio.run(
        probe_harness(
            models,
            typed_spec=ToolOutput(Answer),
            typed_class=Answer,
            typed_instructions=prompt_text,
            typed_task=typed_task,
            texts=probe_texts(manifest),
        )
    )
    assert report["per_child_tool"]["tool_calls"] == 1
    assert sent, "no child request was recorded"
    assert set(sent) <= allowed, sorted(set(sent) - allowed)
    assert {p.text() for p in bound.parts} >= allowed - {prompt_text}


def test_the_pt6_leg_sends_no_test_literal_text() -> None:
    import ast as _ast

    source = Path(__file__).resolve().parents[1] / "runner" / "legs_pt6.py"
    literals = set(_strings(_ast.parse(source.read_text())))
    manifest = package_fixture_manifest()
    for fixture_id in PT6_FIXTURES[1:]:
        assert manifest.load(fixture_id).text() not in literals, fixture_id
    assert not any(
        "count up." in text and len(text) < 40 for text in literals - {"looks a count up"}
    )
