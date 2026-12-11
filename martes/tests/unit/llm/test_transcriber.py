"""S87: the vision transcriber -- one mint and one chat per page (design §1.4, 8e §6).

The row's security property is exercised here: the page image enters the model only through a
``RenderPass`` C-02 minted for this run. The transcriber hands ``render.image`` to ``rendering()``
and nothing else, so the ``ChatClient`` seam has no image parameter to carry it another way; a
forged pass that is never minted is refused by the real ``chat`` and no request leaves the process.

Every test drives the real ``IngestionTranscriber``. The end-to-end test uses the real
``DaemonClient`` over a loopback listener with a scripted model reply; the rest use recording
seams. No paid call, no network.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from llm_support import REMOTE_TAG, RUN_ID, Engine, LoopbackDaemon, tool_reply

from martes.contracts.transcription import Transcription
from martes.egress import GatePassMissing
from martes.llm import DaemonClient, LlmPathRefused, TypedOutputFailed
from martes.llm import transcriber as transcriber_module
from martes.llm.gate import RenderIssuer, RenderMinter, RenderPass, render_pass_minted
from martes.llm.prompts import package_prompt_registry, package_template
from martes.llm.transcriber import (
    TRANSCRIPTION_PROMPT_ID,
    TRANSCRIPTION_ROLE,
    ChatClient,
    IngestionTranscriber,
)
from martes.markdown.transcription import PageRender
from martes.markdown.visuals import page_id_for, transcription_input
from martes.obs.context import stage_context
from martes.orchestrate.spend import SpendMeter, package_price_table

STAGE = "transcribe"
PUBLICATION = "pub_" + "a" * 32
TABLE = package_price_table()

PAGE = 12
IMAGE = b"\x89PNG\r\n\x1a\nTRANSCRIBER-IMAGE-bytes"
IMAGE_SHA = hashlib.sha256(IMAGE).hexdigest()
PAGE_ID = page_id_for(PUBLICATION, PAGE, IMAGE_SHA)
RENDER = PageRender(page=PAGE, page_id=PAGE_ID, bbox=(10.0, 20.0, 300.0, 400.0), image=IMAGE)

PAGE_2 = 13
IMAGE_2 = b"\x89PNG\r\n\x1a\nTRANSCRIBER-IMAGE-TWO-bytes"
PAGE_ID_2 = page_id_for(PUBLICATION, PAGE_2, hashlib.sha256(IMAGE_2).hexdigest())
RENDER_2 = PageRender(page=PAGE_2, page_id=PAGE_ID_2, bbox=(0.0, 0.0, 1.0, 1.0), image=IMAGE_2)

TRANSCRIPTION = {"page_id": PAGE_ID, "text": "the transcribed page", "numeric_tokens": ["12"]}


# ---------------------------------------------------------------- recording seams


class _RecordingMinter:
    """A real ``RenderIssuer`` wrapped to record the exact ``rendering()`` call it receives."""

    def __init__(self, inner: RenderMinter) -> None:
        self._inner = inner
        self.calls: list[dict[str, Any]] = []

    def rendering(
        self,
        *,
        publication_id: str,
        page: int,
        page_number: int,
        image: bytes,
        page_id: str,
        role: str,
        prompt_id: str,
    ) -> RenderPass:
        self.calls.append(
            {
                "publication_id": publication_id,
                "page": page,
                "page_number": page_number,
                "image": image,
                "page_id": page_id,
                "role": role,
                "prompt_id": prompt_id,
            }
        )
        return self._inner.rendering(
            publication_id=publication_id,
            page=page,
            page_number=page_number,
            image=image,
            page_id=page_id,
            role=role,
            prompt_id=prompt_id,
        )


class _FixedMinter:
    """A minter that returns a fixed pass regardless of what the transcriber asks for."""

    def __init__(self, pass_: RenderPass) -> None:
        self._pass = pass_

    def rendering(
        self,
        *,
        publication_id: str,
        page: int,
        page_number: int,
        image: bytes,
        page_id: str,
        role: str,
        prompt_id: str,
    ) -> RenderPass:
        return self._pass


class _RecordingClient:
    """A ``ChatClient`` that records each call and returns a fixed output."""

    def __init__(self, output: object) -> None:
        self.output = output
        self.calls: list[tuple[str, str, RenderPass]] = []

    async def chat(self, role: str, prompt_id: str, granted: RenderPass) -> Any:
        self.calls.append((role, prompt_id, granted))
        return SimpleNamespace(output=self.output)


def _forge_render_pass(role: str = TRANSCRIPTION_ROLE) -> RenderPass:
    """A fully populated ``RenderPass`` built around ``__init__`` -- never added to the mint.

    It carries the page image and a valid identity, so the *only* thing distinguishing it from a
    real pass is that C-02 never minted it. An admission that checked ``isinstance`` alone would
    let its image reach the model.
    """
    forged = object.__new__(RenderPass)
    for slot, value in {
        "_run_id": RUN_ID,
        "_publication_id": PUBLICATION,
        "_page": PAGE,
        "_page_id": PAGE_ID,
        "_page_number": PAGE,
        "_image": IMAGE,
        "_image_sha256": IMAGE_SHA,
        "_prompt_input": transcription_input(PAGE_ID, PAGE),
        "_role": role,
        "_prompt_id": TRANSCRIPTION_PROMPT_ID,
    }.items():
        object.__setattr__(forged, slot, value)
    return forged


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


# ---------------------------------------------------------------- the real path, end to end


def test_the_transcriber_mints_and_makes_one_metered_chat_in_the_transcribe_stage(
    engine: Engine, run: str
) -> None:
    """One mint, one model request, one ledger row, one meter entry in ``transcribe``."""
    daemon = LoopbackDaemon()
    daemon.chat_replies.append(tool_reply(REMOTE_TAG, TRANSCRIPTION, prompt=21, out=9))
    meter = SpendMeter(10.0, TABLE)

    async def drive() -> Transcription:
        async with daemon:
            client = await _start(engine, daemon, meter=meter)
            try:
                transcriber = IngestionTranscriber(
                    minter=RenderIssuer(run_id=run), client=client, publication_id=PUBLICATION
                )
                with stage_context(STAGE):
                    return await transcriber.transcribe(RENDER)
            finally:
                await client.aclose()

    result = asyncio.run(drive())

    assert isinstance(result, Transcription)
    assert (result.page_id, result.text, result.numeric_tokens) == (
        PAGE_ID,
        "the transcribed page",
        ["12"],
    )

    # Exactly one request, carrying the page image the pass bound.
    chat = [r for r in daemon.requests if r.path == "/v1/chat/completions"]
    assert len(chat) == 1
    assert base64.b64encode(IMAGE).decode() in chat[0].body.decode("latin-1")

    # One ledger row, on the transcription prompt and the ingestion role.
    (row,) = engine.rows()
    assert (row.role, row.call_kind, row.prompt_id, row.status) == (
        "ingestion",
        "chat",
        TRANSCRIPTION_PROMPT_ID,
        "ok",
    )

    # The call is metered in the ``transcribe`` stage.
    (entry,) = meter.entries
    assert (entry.stage, entry.call_kind, entry.model_tag) == (STAGE, "chat", REMOTE_TAG)
    assert (entry.input_tokens, entry.output_tokens) == (21, 9)


# ---------------------------------------------------------------- one per page, the right kwargs


def test_one_mint_and_one_chat_per_page_under_the_publication_id_it_holds(run: str) -> None:
    """The mint's ``publication_id`` is the constructor's, never derived, and each page gets one."""
    minter = _RecordingMinter(RenderIssuer(run_id=run))
    client = _RecordingClient(
        Transcription(page_id=PAGE_ID, text="page twelve", numeric_tokens=["12"])
    )
    transcriber = IngestionTranscriber(
        minter=minter, client=cast(ChatClient, client), publication_id=PUBLICATION
    )

    async def drive() -> None:
        client.output = Transcription(page_id=PAGE_ID, text="page twelve", numeric_tokens=["12"])
        assert isinstance(await transcriber.transcribe(RENDER), Transcription)
        client.output = Transcription(
            page_id=PAGE_ID_2, text="page thirteen", numeric_tokens=["13"]
        )
        assert isinstance(await transcriber.transcribe(RENDER_2), Transcription)

    asyncio.run(drive())

    assert len(minter.calls) == 2 and len(client.calls) == 2
    for call, render in zip(minter.calls, (RENDER, RENDER_2), strict=True):
        assert (call["publication_id"], call["page"], call["page_number"], call["page_id"]) == (
            PUBLICATION,
            render.page,
            render.page,
            render.page_id,
        )  # fmt: skip
        assert call["image"] == render.image
        assert (call["role"], call["prompt_id"]) == (TRANSCRIPTION_ROLE, TRANSCRIPTION_PROMPT_ID)

    for (role, prompt_id, granted), render in zip(client.calls, (RENDER, RENDER_2), strict=True):
        assert (role, prompt_id) == (TRANSCRIPTION_ROLE, TRANSCRIPTION_PROMPT_ID)
        # The chat got a pass, not the bytes: only the minted one, and it carries the page.
        assert render_pass_minted(granted)
        assert (granted.image, granted.page_id, granted.publication_id) == (
            render.image,
            render.page_id,
            PUBLICATION,
        )


# ---------------------------------------------------------------- the image is pass-gated


def test_a_forged_pass_carrying_the_image_never_reaches_the_model(engine: Engine, run: str) -> None:
    """An unminted but fully populated pass is refused, and zero requests reach the model.

    This is the row's security property: the image reaches the model only through a pass C-02
    minted. If the admission checked the type alone, the forged pass's image would be dispatched
    and the loopback listener would record one request.
    """
    forged = _forge_render_pass()
    assert not render_pass_minted(forged)  # the premise: it was never minted
    daemon = LoopbackDaemon()

    async def drive() -> None:
        async with daemon:
            client = await _start(engine, daemon)
            try:
                transcriber = IngestionTranscriber(
                    minter=_FixedMinter(forged), client=client, publication_id=PUBLICATION
                )
                with stage_context(STAGE):
                    await transcriber.transcribe(RENDER)
            finally:
                await client.aclose()

    with pytest.raises(GatePassMissing):
        asyncio.run(drive())

    assert daemon.paths("POST") == []


def test_a_chat_refusal_propagates_and_makes_no_request(engine: Engine, run: str) -> None:
    """The transcriber does not swallow a pass the chat refuses for the bound role."""
    mismatched = RenderIssuer(run_id=run).rendering(
        publication_id=PUBLICATION,
        page=PAGE,
        page_number=PAGE,
        image=IMAGE,
        page_id=PAGE_ID,
        role="martes",
        prompt_id=TRANSCRIPTION_PROMPT_ID,
    )
    daemon = LoopbackDaemon()

    async def drive() -> None:
        async with daemon:
            client = await _start(engine, daemon)
            try:
                transcriber = IngestionTranscriber(
                    minter=_FixedMinter(mismatched), client=client, publication_id=PUBLICATION
                )
                with stage_context(STAGE):
                    await transcriber.transcribe(RENDER)
            finally:
                await client.aclose()

    with pytest.raises(LlmPathRefused) as caught:
        asyncio.run(drive())

    assert caught.value.reason_code == "render_pass_prompt_mismatch"
    assert daemon.paths("POST") == []


# ---------------------------------------------------------------- fail closed, and the seams


def test_a_result_that_is_not_a_transcription_fails_closed(run: str) -> None:
    """A model result that is not the transcription contract is refused, never returned."""
    client = _RecordingClient(output=object())
    transcriber = IngestionTranscriber(
        minter=RenderIssuer(run_id=run), client=cast(ChatClient, client), publication_id=PUBLICATION
    )

    with pytest.raises(TypedOutputFailed) as caught:
        asyncio.run(transcriber.transcribe(RENDER))

    assert caught.value.reason_code == "typed_output_wrong_contract"


def test_the_transcriber_never_reads_back_the_pass() -> None:
    """It holds the publication id itself: no attribute is read off the pass it minted, and the
    image is handed only to ``rendering()`` (the chat receives no bytes)."""
    source = Path(transcriber_module.__file__).read_text(encoding="utf-8")
    assert "granted." not in source
    assert source.count("image=render.image") == 1

    chat_call = source.split("self._client.chat(", 1)[1].split(")", 1)[0]
    assert "image=" not in chat_call


def test_the_production_module_reaches_no_test_double_or_store() -> None:
    """The production path imports no test helper, no store and no filesystem handle."""
    source = Path(transcriber_module.__file__).read_text(encoding="utf-8")
    imports = ast.walk(ast.parse(source))
    modules = {node.module for node in imports if isinstance(node, ast.ImportFrom)}
    assert modules == {
        "__future__",
        "typing",
        "martes.contracts.transcription",
        "martes.llm.client",
        "martes.llm.errors",
        "martes.llm.gate",
        "martes.markdown.transcription",
    }


def test_the_constants_are_the_shipped_prompt_and_no_new_prompt_exists() -> None:
    """The role and prompt id are the shipped template's, and its bytes are unmodified."""
    template = package_prompt_registry().get(TRANSCRIPTION_PROMPT_ID)
    assert (template.role, template.contract_id, template.modality) == (
        TRANSCRIPTION_ROLE,
        "martes.transcription/0",
        "vision",
    )
    assert package_template(template) is not None
