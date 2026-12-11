"""The ingestion call site's API: role gate, registry-derived model role, and delegation (S11).

This is the lane's own home for the helper. The design's O-SEC-10 claim — a role that gained a
tool is refused **before** the chat runs — is asserted in ``tests/unit/m3/test_agent_tools.py``;
here the helper's surface is pinned so a change to it fails a test rather than a model call.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from martes.agents.ingestion import (
    INGESTION_ROLES,
    IngestionRefused,
    chat_ingestion,
    verify_ingestion_role,
)
from martes.contracts.extraction import Extraction
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.llm import ChatResult, gate
from martes.obs import run_scope
from martes.tools import OUTPUT_TOOL_NAME, REGISTRY, ToolRefused, ToolSpec, build_registry
from martes.tools.registry import M3_ROLES

RUN_ID = "ingest1"
TS = "2026-12-07T00:00:00Z"


def _row() -> InboxJob:
    """An open, licensed row, so the O-SEC-3 gate allows the call these tests exercise."""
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


def _pass(*payload: str) -> Any:
    return gate.GatePass(run_id=RUN_ID, payload=payload, _mint=gate._MINT)


@pytest.mark.parametrize("role", INGESTION_ROLES)
def test_every_ingestion_role_holds_exactly_its_one_output_tool(role: str) -> None:
    assert [tool.name for tool in REGISTRY.tools(role)] == [OUTPUT_TOOL_NAME]
    verify_ingestion_role(role)


@pytest.mark.parametrize("role", ["helpers", "interpret", "classifier", "not_a_role"])
def test_a_role_outside_the_ingestion_set_is_refused(role: str) -> None:
    with pytest.raises(IngestionRefused) as caught:
        verify_ingestion_role(role)
    assert caught.value.reason_code == "not_an_ingestion_role"


def test_a_role_that_gained_a_tool_is_refused() -> None:
    with pytest.raises(ToolRefused) as caught:
        verify_ingestion_role("extract", registry=_registry_with_extra_tool("extract"))
    assert caught.value.reason_code == "tool_set_mismatch"


def test_the_call_site_uses_the_registrys_model_role() -> None:
    chat = RecordingChat()
    with run_scope(RUN_ID):
        pass_ = _pass("a document")
        asyncio.run(
            chat_ingestion(
                chat,
                role="extract",
                prompt_id="martes.prompt.extraction",
                granted=pass_,
                row=_row(),
            )
        )
    assert chat.calls == [("ingestion", "martes.prompt.extraction", pass_)]


def test_the_call_site_refuses_before_the_chat_when_the_role_gained_a_tool() -> None:
    chat = RecordingChat()
    with run_scope(RUN_ID):
        pass_ = _pass("a document")
        with pytest.raises(ToolRefused):
            asyncio.run(
                chat_ingestion(
                    chat,
                    role="extract",
                    prompt_id="martes.prompt.extraction",
                    granted=pass_,
                    row=_row(),
                    registry=_registry_with_extra_tool("extract"),
                )
            )
    assert chat.calls == []
