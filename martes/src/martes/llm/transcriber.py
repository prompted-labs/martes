"""``IngestionTranscriber``: the real half of the transcription seam (S87; design §1.4, 8e §6).

:class:`martes.markdown.transcription.Transcriber` is the one call the transcription stage makes.
This module is the product implementation the stage receives in production: for one
:class:`~martes.markdown.transcription.PageRender` it mints one ``RenderPass`` through C-02's
``RenderMinter`` and drives one checked, ledgered chat over it.

**The image enters only through the pass.** The transcriber hands ``render.image`` to
``rendering()`` and nothing else: the chat call receives the pass, never the bytes, so the model
can be sent the page image only by a pass C-02 minted for this run, this page and this image
(``llm/gate.py`` re-derives ``image_sha256``, ``prompt_input`` and the page id). There is no store
handle, no path and no byte parameter on :class:`ChatClient` to carry an image another way.

**It holds the publication id, never the pass's.** ``publication_id`` is supplied at construction
and is the only one the transcriber mints under; after the mint the pass is passed straight to
``chat`` and no attribute is read back off it. This is a security property, not tidiness: the
transcriber cannot see what the pass carries, so it cannot leak it (SEC-R8-14, E6-a).

**A refusal is not caught.** ``chat`` refuses a mismatched role/prompt, a forged or other-run pass
or a reached spend cap with its own typed failure; the transcriber propagates it unchanged. A
model reply that is not the transcription contract fails closed with ``TypedOutputFailed`` rather
than being returned as text.
"""

from __future__ import annotations

from typing import Final, Protocol

from martes.contracts.transcription import Transcription
from martes.llm.client import ChatResult
from martes.llm.errors import TypedOutputFailed
from martes.llm.gate import RenderMinter, RenderPass
from martes.markdown.transcription import PageRender

__all__ = [
    "TRANSCRIPTION_PROMPT_ID",
    "TRANSCRIPTION_ROLE",
    "ChatClient",
    "IngestionTranscriber",
]

# The one vision prompt this milestone runs (design §B.8.1) and the role the registry binds it to.
# Both are read from the shipped prompt index, never registered, bumped or re-worded here (S87 pin).
TRANSCRIPTION_ROLE: Final = "ingestion"
TRANSCRIPTION_PROMPT_ID: Final = "martes.prompt.transcription"

_STEP: Final = "transcription"


class ChatClient(Protocol):
    """What the vision transcriber needs of C-06: one typed chat over a minted pass.

    The protocol has no image, store or path parameter by design: the only way to hand the model a
    page image is a :class:`~martes.llm.gate.RenderPass`, so a caller cannot bypass the mint.
    """

    async def chat(self, role: str, prompt_id: str, granted: RenderPass) -> ChatResult: ...


class IngestionTranscriber:
    """The transcription stage's real ``Transcriber``: one mint and one chat per page.

    ``minter`` is C-02's ``RenderIssuer`` read from the run's ``PolicyGate``; ``client`` is the
    metered ``DaemonClient``; ``publication_id`` is the publication the instrument admits the run
    under, passed explicitly so it cannot fall back to a derived default (E6-a).
    """

    def __init__(self, *, minter: RenderMinter, client: ChatClient, publication_id: str) -> None:
        if type(publication_id) is not str or not publication_id:
            raise ValueError("an ingestion transcriber is bound to a publication id")
        self._minter = minter
        self._client = client
        self._publication_id = publication_id

    async def transcribe(self, render: PageRender) -> Transcription:
        """Mint this page's pass, make the one vision call, return the validated transcription."""
        granted = self._minter.rendering(
            publication_id=self._publication_id,
            page=render.page,
            page_number=render.page,
            image=render.image,
            page_id=render.page_id,
            role=TRANSCRIPTION_ROLE,
            prompt_id=TRANSCRIPTION_PROMPT_ID,
        )
        result = await self._client.chat(
            role=TRANSCRIPTION_ROLE,
            prompt_id=TRANSCRIPTION_PROMPT_ID,
            granted=granted,
        )
        if not isinstance(result.output, Transcription):
            # ``chat`` already refuses a wrong contract; this is the fail-closed floor if the
            # prompt ever resolves to something other than ``martes.transcription/0``.
            raise TypedOutputFailed(_STEP, "typed_output_wrong_contract")
        return result.output
