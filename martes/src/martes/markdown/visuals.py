"""The one loader of ``visuals.json``: figure regions and page renders from one document (S70).

The parser writes ``visuals.json`` (``martes.visuals/1``, S84) beside its sidecar and its crops;
:func:`load_visuals` reads it back through the **one** closed parse
(:func:`martes.contracts.visuals.parse_visuals`) and returns the two lists the markdown lane needs,
from the same entries:

* :class:`martes.markdown.crops.RenderedFigure` for the crop limb — the caption pairing in
  :mod:`martes.markdown.crops` is driven by the parser's own regions, so every entry is a figure;
* :class:`martes.markdown.transcription.PageRender` for the transcription limb — the page image the
  vision call hands the model.

**Why one loader and not two.** The document is parsed once (a second closed parse is a second
place for the shape to drift), the crop bytes are read once per digest, and the two lists can never
name different entries for the same page. The loader imports no ``llm`` module: it is engine-side
data, and the pass minting that consumes it (``S85``/``S87``) imports *it*, not the reverse.

**Which entries become renders, and why the caller says so.** A render exists only for a page the
sidecar flagged ``scanned_page`` — exactly ``pages_needing_transcription(sidecar)``
(:func:`martes.markdown.transcription.pages_needing_transcription`), which is also the stage's own
selector, so the list is precisely what the stage will ask for. The document alone cannot carry
that fact: its entries are per *rendered block*, not per page class. ``transcription_pages`` is
therefore a required argument — an omitted one would silently build no renders and re-open the
``page_render_absent`` fault this loader exists to prevent. When a page carries several rendered
blocks, the **largest-area** block is its render and the rest remain figure regions only.

**The digest is the reference.** Every entry's ``image_sha256`` is resolved through the content
store; an entry naming no stored object raises the store's ``KeyError``, and a blob the document
does not name is never reached (the store has no kind index and this loader does not enumerate it).
The caller maps the store's refusals onto its own failure taxonomy; nothing here invents a code.

**One derivation each, for identity.** :func:`page_id_for` is the one definition of a page id, and
:func:`transcription_input` the one builder of the transcription prompt's user document. The pass
mint (``S85``) recomputes both and refuses a pass whose ``page_id`` or ``prompt_input`` differs, so
an id or a document that was made anywhere else cannot be admitted.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Collection
from dataclasses import dataclass
from typing import Final

from martes.contracts.visuals import VisualRegion, parse_visuals
from martes.evidence.cas import ContentStore
from martes.markdown.crops import RenderedFigure
from martes.markdown.transcription import PageRender

__all__ = [
    "LoadedVisuals",
    "TRANSCRIPTION_INPUT",
    "load_visuals",
    "page_id_for",
    "transcription_input",
]

# The transcription prompt's user-document id (``prompts/transcription.md``); the document the
# model is sent is this builder's output and nothing else.
TRANSCRIPTION_INPUT: Final = "martes.prompt_input.transcription/0"

# The domain separator of the page-id derivation; changing it changes every id and must be a
# deliberate migration, never a refactor.
_PAGE_ID_DOMAIN: Final = "martes.page/1"
_PAGE_ID: Final = re.compile(r"pg_[0-9a-f]{32}")


@dataclass(frozen=True)
class LoadedVisuals:
    """The two lists one ``visuals.json`` yields: the crop limb's figures and the page renders."""

    figures: tuple[RenderedFigure, ...]
    renders: tuple[PageRender, ...]


def page_id_for(publication_id: str, page: int, image_sha256: str) -> str:
    """``"pg_" + sha256`` over a domain-separated ``(publication, page, image)`` triple.

    The one derivation of a page id. It is recomputable from the sidecar's ``publication_id`` and
    the ``visuals.json`` entry's ``page`` and ``image_sha256`` — no stored page id exists — so two
    processes agree without a shared table, and two different triples cannot collide in shape.
    """
    payload = f"{_PAGE_ID_DOMAIN}\0{publication_id}\0{page}\0{image_sha256}"
    return "pg_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def transcription_input(page_id: str, page_number: int) -> str:
    """The transcription prompt's user document: three keys, canonical JSON, no other value.

    ``prompts/transcription.md`` names exactly ``input``, ``page_id`` and ``page_number``; a
    document built anywhere else would ask the model to infer a shape the prompt fixes. A value
    that is not a ``pg_`` id, or a page number below 1, is refused rather than emitted.
    """
    if _PAGE_ID.fullmatch(page_id) is None:
        raise ValueError("page_id_invalid")
    if page_number < 1:
        raise ValueError("page_number_invalid")
    return json.dumps(
        {"input": TRANSCRIPTION_INPUT, "page_id": page_id, "page_number": page_number},
        sort_keys=True,
        separators=(",", ":"),
    )


def _area(bbox: tuple[float, float, float, float]) -> float:
    x0, y0, x1, y1 = bbox
    return (x1 - x0) * (y1 - y0)


def load_visuals(
    raw: str | bytes,
    store: ContentStore,
    publication_id: str,
    *,
    transcription_pages: Collection[int],
) -> LoadedVisuals:
    """Parse ``visuals.json`` once and build the crop limb's figures and the transcription renders.

    ``transcription_pages`` is the sidecar's ``pages_needing_transcription`` tuple — the pages whose
    ``reason_code`` is ``scanned_page``. Every entry becomes a :class:`RenderedFigure`; an entry on
    such a page also becomes that page's :class:`PageRender`, the largest-area one when a page has
    several. Each entry's crop is read from ``store`` by its ``image_sha256``; an entry naming no
    stored object raises ``KeyError`` and an object the document does not name is never reached.
    Any malformed document raises ``ContractInvalid`` from the one closed parse, not from here.
    """
    document = parse_visuals(raw)
    figures = tuple(
        RenderedFigure(
            page=region.page,
            bbox=region.bbox,
            image_sha256=region.image_sha256,
            pixel_width=region.pixel_width,
            pixel_height=region.pixel_height,
            dpi=region.dpi,
        )
        for region in document.figures
    )
    chosen: dict[int, VisualRegion] = {}
    blobs: dict[str, bytes] = {}
    for region in document.figures:
        if region.image_sha256 not in blobs:
            blobs[region.image_sha256] = store.get(region.image_sha256)
        if region.page not in transcription_pages:
            continue
        current = chosen.get(region.page)
        if current is None or _area(region.bbox) > _area(current.bbox):
            chosen[region.page] = region
    renders = tuple(
        PageRender(
            page=page,
            page_id=page_id_for(publication_id, page, chosen[page].image_sha256),
            bbox=chosen[page].bbox,
            image=blobs[chosen[page].image_sha256],
        )
        for page in sorted(chosen)
    )
    return LoadedVisuals(figures=figures, renders=renders)
