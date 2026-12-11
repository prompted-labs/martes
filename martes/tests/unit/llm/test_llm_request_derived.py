"""``RequestDerived`` never reaches a provider at M0 (S-06 delta; design T-4 "Passes"; K-47).

Request text may reach a provider only under the ``GatePass`` that C-02 issues from M1. At M0:

* ``StructuredInputPass`` refuses a ``RequestDerived`` part by name, alone or among fixtures;
* ``chat`` refuses a ``RequestDerived`` given as the pass (``GatePassMissing``);
* ``embed`` refuses a ``RequestDerived`` part;
* the composed model refuses any request without C-06's own ``StructuredInputPass`` in scope,
  so neither a wrapped nor a revealed value goes out under another pass kind;
* with a shipped-fixture pass in scope, a wrapped value still cannot become a prompt.

Every case sends no chat or embed request, writes no ledger row, and logs no text.
"""

from __future__ import annotations

import json
from typing import Any, ClassVar

import pytest
from llm_support import Engine, LoopbackDaemon, tool_reply
from pydantic_ai import Agent

from martes.contracts import RequestDerived
from martes.contracts.crop_check import CropCheck
from martes.egress import DaemonPass, GatePassMissing, pass_scope
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import DaemonClient, StructuredInputPass
from martes.obs import counter

PROMPT = "martes.prompt.crop_check"
REQUEST_TEXT = "find oxides like the one in my unpublished notebook"


class GatePass(DaemonPass):
    """A test-side pass of the M1 kind: C-06 admits only its own pass at M0."""

    pass_kind: ClassVar[str] = "GatePass"  # noqa: S105 - a pass kind name, not a secret


def _derived() -> RequestDerived:
    return RequestDerived(REQUEST_TEXT)


def _canary() -> Any:
    return package_fixture_manifest().load("canary.request_text")


def _refused() -> int:
    return counter("llm_request_derived_refused_count").total()


@pytest.mark.parametrize("parts", [(_derived(),), (_canary(), _derived()), (_derived(), _canary())])
def test_llm_pass_refuses_request_derived(
    parts: tuple[Any, ...], llm_log: pytest.LogCaptureFixture
) -> None:
    before = _refused()
    with pytest.raises(TypeError):
        StructuredInputPass(*parts)
    assert _refused() == before + 1
    assert REQUEST_TEXT not in llm_log.text
    events = [r.getMessage() for r in llm_log.records if r.name.startswith("martes.llm")]
    assert "request_derived_refused" in events and "policy_structured_input" not in events


def _no_sends(engine: Engine, daemon: LoopbackDaemon) -> None:
    assert daemon.paths("POST") == []
    assert engine.rows() == []


def test_llm_chat_refuses_request_derived_as_the_pass(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        before = _refused()
        with pytest.raises(GatePassMissing):
            await client.chat("ingestion", PROMPT, _derived())  # type: ignore[arg-type]
        assert _refused() == before + 1

    _no_sends(engine, engine.run(scenario))


def test_llm_embed_refuses_request_derived(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        with pytest.raises(TypeError):
            await client.embed([_derived()])  # type: ignore[list-item]
        with pytest.raises(TypeError):
            await client.embed([_canary(), _derived()])  # type: ignore[list-item]

    _no_sends(engine, engine.run(scenario))


@pytest.mark.parametrize("bound", [None, "gate_pass"])
@pytest.mark.parametrize("revealed", [False, True])
def test_llm_model_refuses_request_text_without_the_allowed_pass(
    engine: Engine, run: str, bound: str | None, revealed: bool
) -> None:
    """No pass, or another pass kind: refused before any send (revealed text: by the pass check)."""

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies.append(tool_reply("glm-5.3-flash:cloud", {}))
        agent: Agent[None, Any] = Agent(
            client.remote_model("ingestion", PROMPT), output_type=CropCheck
        )
        prompt: Any = _derived().reveal() if revealed else _derived()
        if bound is None:
            with pytest.raises((GatePassMissing, TypeError, ValueError)):
                await agent.run(prompt)
        else:
            with pass_scope(GatePass()), pytest.raises((GatePassMissing, TypeError, ValueError)):
                await agent.run(prompt)

    _no_sends(engine, engine.run(scenario))


def test_llm_wrapped_value_cannot_become_a_prompt_under_a_fixture_pass(
    engine: Engine, run: str
) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        agent: Agent[None, Any] = Agent(
            client.remote_model("ingestion", PROMPT), output_type=CropCheck
        )
        with pass_scope(StructuredInputPass(_canary())), pytest.raises((TypeError, ValueError)):
            await agent.run(_derived())  # type: ignore[call-overload]

    daemon = engine.run(scenario)
    for request in daemon.requests:
        assert REQUEST_TEXT not in request.body.decode("utf-8", "replace")
        assert REQUEST_TEXT not in json.dumps(request.headers)
    _no_sends(engine, daemon)
