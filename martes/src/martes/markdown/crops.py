"""Captioned figures into ``martes.crop/1`` rows: one parent per caption, panels as children.

D2's predicate is the whole detector: *a page region with an adjacent caption line matching*
``(Figure|Fig\\.|Table)\\s*\\d+``; *each member yields exactly one parent crop*. So a crop is not
found by looking at pixels — the engine has no image library and no PDF renderer — it is found by
pairing a caption **line in the canonical markdown** with a figure **region the parser rendered**.
:class:`RenderedFigure` is that region: its page, its PDF-point box, the SHA-256 of the rendered
PNG (the CAS ``crop`` object) and its pixel size. The pairing is deterministic: on the caption's
own page, the figure whose box ends highest above the caption line takes it, and a figure takes at
most one caption. Anything else is refused rather than guessed.

**No crop row exists without a hash.** ``martes.crop/1`` requires a 64-hex ``image_sha256``, and
this module refuses a region whose hash is not one; ``crops`` refuses the row at the table. A
parent's hash is the whole figure's PNG; a panel child's hash is its own PNG, because a child
without its own CAS object would be a row pointing at nothing.

**Panel children are supplied, not invented.** A figure's panels are the parser's own sub-renders
(:class:`RenderedPanel`). When a caption enumerates panels — ``(a)``, ``(b)`` … — and the figure
carries none, the mismatch is refused with ``crop_panels_missing``: silently emitting a parent
with no children would satisfy "zero or more children" while dropping the panels the caption
names.

The identifiers are the design's pinned formulas (the design record). The id is
``"crp_" + sha256`` over a canonical JSON object of the design's six fields, the same construction
``span_id`` uses for its own pinned formula; the IRI is the non-resolving ``martes.invalid`` form
the contract validates.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from martes.contracts.crop import Crop
from martes.contracts.parse import ParseSpan
from martes.markdown.canonical import BodyLine, read_body
from martes.parse.worker import sentence_hash

__all__ = [
    "CAPTION_PATTERN",
    "DETECTOR_VERSION",
    "CropError",
    "RenderedFigure",
    "RenderedPanel",
    "caption_lines",
    "crop_id",
    "crop_iri",
    "detect_crops",
]

DETECTOR_VERSION: Final = "martes.crop/1"

# D2's predicate, anchored at the start of the line so a mid-sentence "see Fig. 3" is not a caption.
CAPTION_PATTERN: Final = re.compile(
    r"^(?:figure|fig\.?|table)\s*(?P<number>[0-9]+)(?![0-9])", re.IGNORECASE
)
# A caption that enumerates panels: "(a)" through "(h)", at least two distinct letters.
_PANEL_MARK: Final = re.compile(r"\((?P<panel>[a-h])\)", re.IGNORECASE)
_IRI_PREFIX: Final = "https://martes.invalid/publication/"


class CropError(Exception):  # noqa: N818 -- a contract's "invalid" signal, not an Error
    """A crop cannot be derived from the supplied regions. Carries a closed reason code."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True)
class RenderedPanel:
    """One panel sub-render of a figure: its box, its PNG hash and its pixel size."""

    bbox: tuple[float, float, float, float]
    image_sha256: str
    pixel_width: int
    pixel_height: int
    dpi: int


@dataclass(frozen=True)
class RenderedFigure:
    """One figure region the parser rendered: page, box, PNG hash, pixel size and panels."""

    page: int
    bbox: tuple[float, float, float, float]
    image_sha256: str
    pixel_width: int
    pixel_height: int
    dpi: int
    panels: tuple[RenderedPanel, ...] = ()


def crop_id(
    publication_id: str,
    page: int,
    kind: str,
    bbox: Sequence[float],
    caption_sha256: str,
    parent_crop_id: str | None,
) -> str:
    """``"crp_" + sha256`` over the design's six pinned fields (the design record)."""
    payload = json.dumps(
        {
            "publication_id": publication_id,
            "page": page,
            "kind": kind,
            "bbox": [round(float(value), 3) for value in bbox],
            "caption_sha256": caption_sha256,
            "parent_crop_id": parent_crop_id or "",
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "crp_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def crop_iri(publication_id: str, crop_identifier: str) -> str:
    """The ``Crop`` node IRI the contract validates (a non-resolving ``martes.invalid`` IRI)."""
    return f"{_IRI_PREFIX}{publication_id}/crop/{crop_identifier}"


def caption_lines(lines: Sequence[BodyLine]) -> list[BodyLine]:
    """Every line in the body that opens with D2's caption predicate."""
    return [line for line in lines if CAPTION_PATTERN.match(line.text)]


def _panel_count(caption: str) -> int:
    """How many panels the caption enumerates (0 when it enumerates none, or only one)."""
    letters = {match["panel"].lower() for match in _PANEL_MARK.finditer(caption)}
    return len(letters) if len(letters) >= 2 else 0


def _check_hash(value: str, reason_code: str) -> str:
    """A 64-hex digest, or a refusal: a crop row without its CAS object is not a row."""
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise CropError(reason_code)
    return value


# D2 says "adjacent"; a caption more than this far (PDF points) from a figure box is not adjacent,
# so an unpaired figure stays unpaired rather than taking a caption across the page.
MAX_CAPTION_GAP: Final = 96.0


def _pair(
    captions: Sequence[tuple[BodyLine, tuple[float, float, float, float]]],
    figures: Sequence[RenderedFigure],
) -> list[tuple[BodyLine, tuple[float, float, float, float], RenderedFigure]]:
    """Pair each caption with the nearest unclaimed figure on its own page.

    The distance is vertical, between the caption's top edge and the figure's bottom edge; a
    caption directly under its figure scores near zero. Ties break on the figure's box, so the
    pairing does not depend on the order regions arrive in. A figure takes at most one caption.
    """
    available = list(figures)
    pairs: list[tuple[BodyLine, tuple[float, float, float, float], RenderedFigure]] = []
    for caption, caption_box in captions:
        best_index: int | None = None
        best_score: tuple[float, float, float] | None = None
        for index, figure in enumerate(available):
            if figure.page != caption.page:
                continue
            distance = abs(caption_box[1] - figure.bbox[3])
            if distance > MAX_CAPTION_GAP:
                continue
            score = (distance, figure.bbox[1], figure.bbox[0])
            if best_score is None or score < best_score:
                best_score = score
                best_index = index
        if best_index is None:
            continue
        pairs.append((caption, caption_box, available.pop(best_index)))
    return pairs


def detect_crops(
    publication_id: str,
    body: bytes,
    spans: Sequence[ParseSpan],
    figures: Sequence[RenderedFigure],
) -> list[Crop]:
    """One parent crop per captioned figure, plus one child per supplied panel.

    The caption's own geometry is the span whose ``sentence_hash`` equals the caption line's hash;
    a caption line with no span cannot anchor a crop and is refused with
    ``caption_anchor_absent``, because a row with an invented ``caption_bbox`` would be worse than
    no row. A caption with no figure on its page is not a captioned figure: it is skipped, and the
    parser's unpaired regions stay unpaired rather than being paired by proximity.
    """
    _, lines = read_body(body)
    spans_by_hash = {span.sentence_hash: span for span in spans}
    anchored: list[tuple[BodyLine, tuple[float, float, float, float]]] = []
    for caption in caption_lines(lines):
        anchor = spans_by_hash.get(sentence_hash(caption.text))
        if anchor is None:
            raise CropError("caption_anchor_absent")
        anchored.append(
            (caption, (anchor.bbox[0], anchor.bbox[1], anchor.bbox[2], anchor.bbox[3]))
        )
    crops: list[Crop] = []
    for caption, caption_box, figure in _pair(anchored, figures):
        caption_sha = sentence_hash(caption.text)
        parent = _crop(
            publication_id=publication_id,
            kind="figure_parent",
            parent_crop_id=None,
            page=figure.page,
            bbox=figure.bbox,
            caption_sha256=caption_sha,
            caption_page=caption.page,
            caption_bbox=caption_box,
            image_sha256=_check_hash(figure.image_sha256, "crop_hash_absent"),
            pixel_width=figure.pixel_width,
            pixel_height=figure.pixel_height,
            dpi=figure.dpi,
        )
        enumerated = _panel_count(caption.text)
        if enumerated and not figure.panels:
            raise CropError("crop_panels_missing")
        if figure.panels and enumerated and enumerated != len(figure.panels):
            raise CropError("crop_panel_count_mismatch")
        crops.append(parent)
        for panel in figure.panels:
            crops.append(
                _crop(
                    publication_id=publication_id,
                    kind="panel_child",
                    parent_crop_id=parent.crop_id,
                    page=figure.page,
                    bbox=panel.bbox,
                    caption_sha256=caption_sha,
                    caption_page=caption.page,
                    caption_bbox=caption_box,
                    image_sha256=_check_hash(panel.image_sha256, "crop_hash_absent"),
                    pixel_width=panel.pixel_width,
                    pixel_height=panel.pixel_height,
                    dpi=panel.dpi,
                )
            )
    return crops


def _crop(
    *,
    publication_id: str,
    kind: str,
    parent_crop_id: str | None,
    page: int,
    bbox: Sequence[float],
    caption_sha256: str,
    caption_page: int,
    caption_bbox: Sequence[float],
    image_sha256: str,
    pixel_width: int,
    pixel_height: int,
    dpi: int,
) -> Crop:
    """Build one validated ``martes.crop/1`` row (the contract is the one shape home)."""
    identifier = crop_id(publication_id, page, kind, bbox, caption_sha256, parent_crop_id)
    return Crop(
        crop_id=identifier,
        publication_id=publication_id,
        kind=kind,  # type: ignore[arg-type]  # a constant literal, not input
        parent_crop_id=parent_crop_id,
        page=page,
        bbox=[float(value) for value in bbox],
        caption_sha256=caption_sha256,
        caption_page=caption_page,
        caption_bbox=[float(value) for value in caption_bbox],
        image_sha256=image_sha256,
        pixel_width=pixel_width,
        pixel_height=pixel_height,
        dpi=dpi,
        detector_version=DETECTOR_VERSION,
        graph_node_id=crop_iri(publication_id, identifier),
    )
