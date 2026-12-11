"""The design's O-SEC-10 claim: an ingestion agent with an extra tool is refused at construction.

Design §B.6.5: "M3's first ingestion agent is built only through one helper, which calls
``REGISTRY.verify_agent_tools(role, names)`` before constructing." This file asserts the claim in
its own terms — the verified set is the tool set the call path would bind, and a role whose
registry entry gained a tool is refused **before** anything is constructed or called. The
helper's fuller surface is pinned in ``tests/unit/agents/ingestion/test_agent.py``.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from martes.agents.ingestion import INGESTION_ROLES, chat_ingestion, verify_ingestion_role
from martes.contracts.extraction import Extraction
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.llm import ChatResult, gate
from martes.obs import run_scope
from martes.tools import OUTPUT_TOOL_NAME, REGISTRY, ToolRefused, ToolSpec, build_registry
from martes.tools.registry import M3_ROLES

RUN_ID = "ingest1"
TS = "2026-12-07T00:00:00Z"


def _row() -> InboxJob:
    """An open, licensed row, so the O-SEC-3 gate allows the call this test exercises."""
    return InboxJob(
        job_id="inbox:run1:1",
        doi="10.1234/example",
        doi_verified_by="crossref",
        resolver="unpaywall",
        oa_status="gold",
        license="cc-by-4.0",
        oa_location=InboxOaLocation(
            host="example.org",
            scheme="https",
            url_without_query_or_fragment="https://example.org/paper.pdf",
        ),
        location_query_stripped=False,
        sha256="a" * 64,
        byte_length=1,
        digest_source="oa_location",
        fetch_run_id="run1",
        evidence_id="ev-acquire-9f2c1e",
        created_at=TS,
        contract_version="martes.inbox/2",
    )


class RecordingChat:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Any]] = []

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        self.calls.append((role, prompt_id, granted))
        return ChatResult(
            output=Extraction(
                profile_id="profile.m3.1", publication_id="pub_" + "a" * 32, items=[]
            ),
            role=role,
            model_tag="glm-5.3-flash:cloud",
            prompt_id=prompt_id,
            prompt_version="0.3.0",
            prompt_sha256="e" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=0,
            output_tokens=0,
            call_ids=(),
            persist_text="never",
        )


def _registry_with_extra_tool(role: str) -> Any:
    entries: dict[str, tuple[str, list[ToolSpec]]] = {}
    for name, entry in REGISTRY.snapshot()["roles"].items():
        entries[name] = (entry["model_role"], [ToolSpec(**tool) for tool in entry["tools"]])
    model_role, tools = entries[role]
    entries[role] = (
        model_role,
        [
            *tools,
            ToolSpec(
                name="extra_function",
                kind="function",
                contract_id=None,
                channel="function_call",
                zone="none",
                side_effect="none",
            ),
        ],
    )
    assert set(entries) == set(M3_ROLES)
    return build_registry(entries)


def test_every_ingestion_role_binds_exactly_its_registered_output_tool() -> None:
    for role in INGESTION_ROLES:
        # The names the call path binds are the registry's names, so verification is meaningful.
        assert [tool.name for tool in REGISTRY.tools(role)] == [OUTPUT_TOOL_NAME]
        verify_ingestion_role(role)


def test_an_agent_with_an_extra_tool_is_refused_before_any_call() -> None:
    chat = RecordingChat()
    registry = _registry_with_extra_tool("extract")
    with run_scope(RUN_ID):
        pass_ = gate.GatePass(run_id=RUN_ID, payload=("a document",), _mint=gate._MINT)
        with pytest.raises(ToolRefused) as caught:
            asyncio.run(
                chat_ingestion(
                    chat,
                    role="extract",
                    prompt_id="martes.prompt.extraction",
                    granted=pass_,
                    row=_row(),
                    registry=registry,
                )
            )
    assert caught.value.reason_code == "tool_set_mismatch"
    assert chat.calls == []
