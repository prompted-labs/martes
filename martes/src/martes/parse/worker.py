"""The isolated PDF parser sidecar (S06; design §B.2, §B.7).

The engine writes a ``martes.parse_job/1`` request into ``spool/admit/<parse_job_id>/``; this
process watches that directory, parses each PDF under the request's caps, and writes the
``martes.parse/1`` sidecar, the canonical markdown body, the figure crops and a terminal
``status.json`` into ``spool/out/<parse_job_id>/`` (design §B.2).

What the sidecar carries, and what it must not. The ``Parse`` record holds geometry, hashes and
counts — a span per sentence with its page, bounding box, origin and sentence hash — and no paper
text. The text lives only in ``markdown.md`` and in the crop images, which the engine ingests as
CAS content and deletes from the spool on every terminal path. This module never writes paper
text to a log, a status or the sidecar (design §B.4's sink table).

The page classes, section offsets and transcriptions are the pipeline's semantic additions:
this process has no model and no network, so it records a page's class and a reason code when a
page needs transcription, leaves ``transcription_applied`` empty, and emits no section offsets.
The engine's markdown/crop stage consumes the sidecar and fills those in.

PyMuPDF is imported inside :func:`parse_document`, not at module import, so the engine tree can
import this module and the pure helpers below without the parser image's dependency.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import time
import unicodedata
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal, cast

from martes.contracts import ContractInvalid
from martes.contracts.parse import PageOffset, Parse, ParsedPage, ParseSpan
from martes.contracts.parse_job import PARSER_REASON_CODES, ParseCaps, ParseJob
from martes.contracts.visuals import CONTRACT_ID as VISUALS_CONTRACT_ID
from martes.contracts.visuals import VisualRegion
from martes.parse import protocol as spool
from martes.parse.resegment import (
    ABBREVIATIONS,
    PageLines,
    SourceLine,
    failed_evidence,
    segment_document,
    union_bbox,
)

__all__ = [
    "ABBREVIATIONS",
    "PARSER_VERSION",
    "SPLITTER_VERSION",
    "ParseFailure",
    "Span",
    "assemble_markdown",
    "build_sidecar",
    "make_spans",
    "parse_document",
    "run_once",
    "split_sentences",
    "span_id",
    "union_bbox",
]

log = logging.getLogger("martes.parse.worker")

PARSER_VERSION: Final = "pymupdf-2.2+m3.3"
SPLITTER_VERSION: Final = "martes.split/2"

# Pinned defaults (the request carries them; these are the values the image ships).
DEFAULT_CAPS: Final = ParseCaps(
    pdf_bytes=16_777_216,
    pages=500,
    wall_clock_s=spool.PARSER_WALL_CLOCK_S,
    spans=200_000,
    decoded_px_per_page=40_000_000,
    decompression_ratio=200,
    out_bytes=67_108_864,
    crops=256,
)
CROP_DPI: Final = 150
CROP_MIN_PAGE_FRACTION: Final = 0.05
IMAGE_PAGE_FRACTION: Final = 0.25
MIN_TEXT_CHARS: Final = 40
MAX_SENTENCE_CHARS: Final = 4000
_EMPTY_SHA256: Final = hashlib.sha256(b"").hexdigest()

Origin = Literal["text", "table", "figure"]
Line = tuple[str, tuple[float, float, float, float], Origin]

_SENTENCE_BREAK: Final = re.compile(r"(?<=[.!?])\s+")
# ``ABBREVIATIONS`` is promoted from :mod:`martes.parse.resegment` (design §12) so the splitter
# and the T6 join test share one set and cannot drift.
_ABSTRACT_HEADING: Final = re.compile(r"^abstract\b[:.\s]*", re.IGNORECASE)
_SECTION_HEADING: Final = re.compile(
    r"^(?:\d+\.?\s*)?(?:introduction|methods?|results?|discussion|conclusions?|"
    r"references|acknowledg|appendix|supplementary)\b",
    re.IGNORECASE,
)


class ParseFailure(Exception):
    """A terminal parser failure carrying one closed ``PARSER_REASON_CODES`` member."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in PARSER_REASON_CODES:  # a typo cannot become a status value
            raise ValueError(reason_code)
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True)
class Span:
    """One sentence: its page, the union box of the segments it came from, its origin and text.

    The box is the union of exactly the visual-row segment boxes the sentence's text spans
    (design §6), not one extracted line's box: a sentence re-assembled from several rows carries
    the box that contains all of them.
    """

    page: int
    bbox: tuple[float, float, float, float]
    origin: Origin
    text: str


@dataclass
class PageCapture:
    """What the PDF layer extracted for one page before the contract is built."""

    number: int
    page_class: str
    reason_code: str | None
    lines: list[Line] = field(default_factory=list)
    # ``lines`` is the raw PyMuPDF-order ``(text, bbox, origin)`` list and must not be reordered
    # (``_title_and_abstract`` reads ``captures[0].lines``). ``blocks`` repeats the same lines as
    # geometry-complete ``SourceLine`` records, in the same order, for the re-segmentation stage.
    blocks: list[SourceLine] = field(default_factory=list)
    width: float = 0.0
    image_boxes: list[tuple[float, float, float, float]] = field(default_factory=list)
    figure_regions: list[VisualRegion] = field(default_factory=list)
    text_chars: int = 0
    decoded_px: int = 0


# --------------------------------------------------------------------------------------------
# Pure helpers: normalisation, sentence splitting, ids, markdown assembly.
# --------------------------------------------------------------------------------------------


def normalise(text: str) -> str:
    """NFC, then every whitespace run collapsed to one space and the ends stripped."""
    return " ".join(unicodedata.normalize("NFC", text).split())


def split_sentences(text: str) -> list[str]:
    """Split one line into sentences deterministically (design: sentences one per line).

    A break needs terminal punctuation, whitespace and a following uppercase letter, digit or
    opening bracket. A known abbreviation, a single letter, or a lowercase continuation does not
    end a sentence, so ``Fig. 2``, ``e.g. the`` and ``0.5 C`` stay whole.
    """
    cleaned = normalise(text)
    if not cleaned:
        return []
    sentences: list[str] = []
    start = 0
    for match in _SENTENCE_BREAK.finditer(cleaned):
        head = cleaned[start : match.start()].strip()
        following = cleaned[match.end() : match.end() + 1]
        if not head:
            start = match.end()
            continue
        token = head.split()[-1].rstrip(".,;:()[]").casefold() if head.split() else ""
        previous = head.split()[-2].rstrip(".,;:()[]") if len(head.split()) > 1 else ""
        if head.endswith(".") and (token in ABBREVIATIONS or _is_initial(token, previous)):
            continue
        if following and not (following.isupper() or following.isdigit() or following in "([{\"'"):
            continue
        sentences.append(head)
        start = match.end()
    tail = cleaned[start:].strip()
    if tail:
        sentences.append(tail)
    return [sentence for sentence in sentences if sentence]


def _is_initial(token: str, previous: str) -> bool:
    """A single letter is a name initial, except after a number, where it is a unit (``0.5 C``)."""
    if len(token) != 1 or not token.isalpha():
        return False
    return not (previous and previous[-1].isdigit())


def sentence_hash(sentence: str) -> str:
    """``sha256`` of the normalised sentence: the value a provenance check recomputes."""
    return hashlib.sha256(normalise(sentence).encode("utf-8")).hexdigest()


def span_id(publication_id: str, page: int, bbox: Sequence[float], hashed_sentence: str) -> str:
    """A span id recomputable from the record alone (design §B.1)."""
    payload = json.dumps(
        {
            "publication_id": publication_id,
            "page": page,
            "bbox": [round(float(value), 3) for value in bbox],
            "sentence_hash": hashed_sentence,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "spn_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def make_spans(publication_id: str, page: int, lines: Iterable[Line]) -> list[Span]:
    """One :class:`Span` per distinct sentence of each input line, carrying that line's box.

    This is the low-level producer retained for callers that already hold one line per sentence.
    The parse lane now feeds it the re-segmented units, whose ``bbox`` is the union of the
    segments a sentence spans, so a sentence rebuilt from several visual rows keeps one box.
    """
    spans, _dropped, _overlong = _make_spans_counted(publication_id, page, lines)
    return spans


def _make_spans_counted(
    publication_id: str, page: int, lines: Iterable[Line]
) -> tuple[list[Span], int, int]:
    """The spans of one page, plus the collapsed-record and dropped-over-long counts.

    ``span_id`` hashes ``(page, round(bbox, 3), sentence_hash)`` and excludes ``origin``, so two
    records sharing those inputs and the same origin would share an id and ``Parse`` would refuse
    the whole document (``parse_span_id_repeated``). Emitting one span per distinct identity is
    the producer's job. An origin-different collision is deliberately **not** collapsed: both
    spans survive and the contract refuses loudly rather than this helper silently picking one.
    The scan is per call, so an identical record on another page is a distinct span. First
    occurrence wins and input order is preserved. The rounding matches :func:`span_id`.

    A sentence longer than ``MAX_SENTENCE_CHARS`` is dropped and counted in the third element
    (the ``dropped_overlong`` witness round2 §7.1/§10 requires), never silently discarded.
    """
    seen: set[tuple[int, tuple[float, ...], str, Origin]] = set()
    spans: list[Span] = []
    dropped = 0
    overlong = 0
    for text, bbox, origin in lines:
        for sentence in split_sentences(text):
            if len(sentence) > MAX_SENTENCE_CHARS:
                overlong += 1
                continue
            key = (
                page,
                tuple(round(float(value), 3) for value in bbox),
                sentence_hash(sentence),
                origin,
            )
            if key in seen:
                dropped += 1
                continue
            seen.add(key)
            spans.append(Span(page=page, bbox=bbox, origin=origin, text=sentence))
    return spans, dropped, overlong


def assemble_markdown(page_count: int, spans: Sequence[Span]) -> tuple[bytes, list[PageOffset]]:
    """The canonical body: a page marker per page, then one sentence per line, NFC.

    Every page gets a marker even when it yields no sentence, so a page offset exists for each
    page the contract requires (``page_offsets`` covers ``1..page_count``).
    """
    by_page: dict[int, list[Span]] = {}
    for span in spans:
        by_page.setdefault(span.page, []).append(span)
    buffer = bytearray()
    offsets: list[PageOffset] = []
    for number in range(1, page_count + 1):
        offsets.append(PageOffset(page=number, byte_offset=len(buffer)))
        buffer += f"<!-- page: {number} -->\n".encode()
        for span in by_page.get(number, ()):
            buffer += (normalise(span.text) + "\n").encode("utf-8")
    return bytes(buffer), offsets


def build_sidecar(
    *,
    publication_id: str,
    pdf_sha256: str,
    pages: Sequence[ParsedPage],
    spans: Sequence[Span],
    markdown: bytes,
    page_offsets: Sequence[PageOffset],
    title: str,
    abstract: str,
    transcription_applied: Sequence[int] = (),
) -> Parse:
    """Validate and return the ``martes.parse/1`` record for one publication."""
    parse_spans = [
        ParseSpan(
            span_id=span_id(publication_id, span.page, span.bbox, sentence_hash(span.text)),
            page=span.page,
            section=None,
            origin=span.origin,
            bbox=[float(value) for value in span.bbox],
            sentence_hash=sentence_hash(span.text),
        )
        for span in spans
    ]
    return Parse(
        publication_id=publication_id,
        pdf_sha256=pdf_sha256,
        parser_version=PARSER_VERSION,
        splitter_version=SPLITTER_VERSION,
        markdown_sha256=hashlib.sha256(markdown).hexdigest(),
        page_count=len(pages),
        transcription_applied=list(transcription_applied),
        pages=list(pages),
        page_offsets=list(page_offsets),
        sections=[],
        sentence_count=len(spans),
        span_count=len(parse_spans),
        title_sha256=hashlib.sha256(normalise(title).encode("utf-8")).hexdigest(),
        abstract_sha256=hashlib.sha256(normalise(abstract).encode("utf-8")).hexdigest(),
        spans=parse_spans,
    )


# --------------------------------------------------------------------------------------------
# The PDF layer (PyMuPDF lives only in the parser image; imported inside the function).
# --------------------------------------------------------------------------------------------


def parse_document(
    path: Path,
    *,
    publication_id: str,
    pdf_sha256: str,
    caps: ParseCaps,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[Parse, bytes, dict[str, bytes]]:
    """Parse one PDF into ``(sidecar, markdown, {image_sha256: png})``.

    Raises :class:`ParseFailure` with a closed reason code on any cap breach. ``clock`` is a
    monotonic callable, injected so the wall-clock cap is testable.
    """
    sidecar, markdown, crops, _deduplicated, _visuals = _parse_document_with_counts(
        path, publication_id=publication_id, pdf_sha256=pdf_sha256, caps=caps, clock=clock
    )
    return sidecar, markdown, crops


def _parse_document_with_counts(
    path: Path,
    *,
    publication_id: str,
    pdf_sha256: str,
    caps: ParseCaps,
    clock: Callable[[], float] = time.monotonic,
    evidence_path: Path | None = None,
    tree_sha256: str | None = None,
    tree_files: int | None = None,
    image_build: str | None = None,
    image_running: str | None = None,
    images_rebuilt: bool = False,
) -> tuple[Parse, bytes, dict[str, bytes], int, dict[str, object]]:
    """The counting form of :func:`parse_document`: it also returns the collapsed-record count
    and the ``visuals.json`` document the writer puts beside the sidecar.

    ``parse_document`` keeps its public three-tuple so every caller outside this module is
    untouched; the spool loop alone needs the count (to put it on ``parse_job_ok``) and the
    visuals document (to write it).

    ``evidence_path`` is the design §7.4 hook: when supplied (the host probe / a test), the
    ``martes.resegment/1`` evidence document is written there in a ``finally`` -- the complete
    document on success, ``failed_evidence`` on a caught failure -- so a hard kill leaves no
    file and its absence is a hard failure. The production spool loop leaves it ``None``: the
    engine's closed output set (``orchestrate/ingest.py``) refuses any extra file in the job out
    directory, so the evidence is the host probe's output, not a spool artefact. ``tree_sha256``
    and the image digests are likewise the probe's (design §11: computed host-side, never here).
    """
    import pymupdf  # the parser image's dependency; never present in the engine image

    started = clock()
    page_count = 0
    captures: list[PageCapture] = []
    evidence: dict[str, Any] | None = None
    try:
        deadline = started + min(caps.wall_clock_s, spool.PARSER_WALL_CLOCK_S)
        size = path.stat().st_size
        if size > caps.pdf_bytes:
            raise ParseFailure("pdf_bytes_over_budget")
        try:
            document = pymupdf.open(str(path))
        except Exception as error:  # noqa: BLE001 - any PyMuPDF failure is unreadable input
            raise ParseFailure("pdf_unreadable") from error
        try:
            if document.needs_pass or document.is_encrypted:
                raise ParseFailure("pdf_encrypted")
            page_count = len(document)
            if page_count == 0:
                raise ParseFailure("pdf_unreadable")
            if page_count > caps.pages:
                raise ParseFailure("pages_over_budget")
            crops: dict[str, bytes] = {}
            decoded_bytes = 0
            for index in range(page_count):
                if clock() > deadline:
                    raise ParseFailure("wall_clock_exceeded")
                capture, page_crops, page_decoded = _capture_page(document[index], index + 1, caps)
                captures.append(capture)
                for image_sha, blob in page_crops.items():
                    if image_sha not in crops:
                        crops[image_sha] = blob
                decoded_bytes += page_decoded
                if len(crops) > caps.crops:
                    raise ParseFailure("crops_over_budget")
                if decoded_bytes > caps.decompression_ratio * max(size, 1):
                    raise ParseFailure("decompression_ratio_exceeded")
        finally:
            document.close()

        result = segment_document(
            [
                PageLines(
                    page=capture.number,
                    lines=capture.blocks,
                    width=capture.width if capture.width > 0 else None,
                )
                for capture in captures
            ],
            normalise=normalise,
            split_sentences=split_sentences,
            parser_version=PARSER_VERSION,
            splitter_version=SPLITTER_VERSION,
            tree_sha256=tree_sha256,
            tree_files=tree_files,
            image_build=image_build,
            image_running=image_running,
            images_rebuilt=images_rebuilt,
        )
        evidence = result.evidence
        units_by_page: dict[int, list[Line]] = {}
        for unit in result.units:
            units_by_page.setdefault(unit.page, []).append(
                (unit.text, unit.bbox, cast(Origin, unit.origin))
            )

        spans: list[Span] = []
        deduplicated = 0
        for capture in captures:
            page_spans, dropped, _truncated = _make_spans_counted(
                publication_id, capture.number, units_by_page.get(capture.number, ())
            )
            spans.extend(page_spans)
            deduplicated += dropped
            if len(spans) > caps.spans:
                raise ParseFailure("spans_over_budget")
        if clock() > deadline:
            raise ParseFailure("wall_clock_exceeded")

        markdown, offsets = assemble_markdown(page_count, spans)
        if not spans:
            raise ParseFailure("markdown_empty")
        pages = [
            ParsedPage.model_validate(
                {
                    "page": capture.number,
                    "class": capture.page_class,
                    "reason_code": capture.reason_code,
                }
            )
            for capture in captures
        ]
        title, abstract = _title_and_abstract(captures)
        sidecar = build_sidecar(
            publication_id=publication_id,
            pdf_sha256=pdf_sha256,
            pages=pages,
            spans=spans,
            markdown=markdown,
            page_offsets=offsets,
            title=title,
            abstract=abstract,
        )
        out_bytes = (
            len(sidecar.model_dump_json().encode("utf-8"))
            + len(markdown)
            + sum(len(blob) for blob in crops.values())
        )
        if out_bytes > caps.out_bytes:
            raise ParseFailure("out_bytes_over_budget")
        return sidecar, markdown, crops, deduplicated, _visuals_document(captures)
    finally:
        if evidence_path is not None:
            document_evidence = (
                evidence
                if evidence is not None
                else failed_evidence(
                    pages_expected=page_count,
                    pages=len(captures),
                    duration_ms=int((clock() - started) * 1000),
                    tree_sha256=tree_sha256,
                    tree_files=tree_files,
                    parser_version=PARSER_VERSION,
                    splitter_version=SPLITTER_VERSION,
                    image_build=image_build,
                    image_running=image_running,
                    images_rebuilt=images_rebuilt,
                )
            )
            spool.write_json_atomic(evidence_path, document_evidence)


def _visuals_document(captures: Sequence[PageCapture]) -> dict[str, object]:
    """The ``visuals.json`` document: the document's version and every rendered region.

    It is built from each page's ``figure_regions`` and is **not** validated as a whole here:
    a duplicate ``(page, bbox)`` is refused by the engine's closed parse
    (``parser_output_unexpected_extra``), so the writer emits what the PDF layer produced rather
    than crashing on it (8c §1; the parser is the trusted writer, the engine the validator).
    """
    figures = [
        region.model_dump(mode="json") for capture in captures for region in capture.figure_regions
    ]
    return {"schema": VISUALS_CONTRACT_ID, "figures": figures}


def _capture_page(
    page: Any, number: int, caps: ParseCaps
) -> tuple[PageCapture, dict[str, bytes], int]:
    """Extract one page's lines and figure regions, rendering figures under the caps."""
    raw = page.get_text("dict")
    width = float(raw.get("width") or 0.0)
    height = float(raw.get("height") or 0.0)
    page_area = max(width * height, 1.0)
    capture = PageCapture(number=number, page_class="digital", reason_code=None)
    capture.width = width
    crops: dict[str, bytes] = {}
    decoded = 0
    image_area = 0.0
    for block_index, block in enumerate(raw.get("blocks", ())):
        bbox = _bbox(block.get("bbox"))
        if bbox is None:
            continue
        if block.get("type") == 0:
            for line in block.get("lines", ()):
                line_box = _bbox(line.get("bbox")) or bbox
                spans = line.get("spans", ())
                text = normalise("".join(str(span.get("text", "")) for span in spans))
                if not text:
                    continue
                capture.lines.append((text, line_box, "text"))
                capture.blocks.append(
                    SourceLine(
                        block=block_index,
                        text=text,
                        bbox=line_box,
                        size=_line_size(spans),
                        baseline=_line_baseline(spans),
                        wmode=_line_wmode(line),
                    )
                )
                capture.text_chars += len(text)
        elif block.get("type") == 1:
            area = (bbox[2] - bbox[0]) * (bbox[3] - bbox[1])
            if area <= 0:
                continue
            image_area += area
            capture.image_boxes.append(bbox)
            if area / page_area < CROP_MIN_PAGE_FRACTION:
                continue
            pixels = _render_region(page, number, bbox, crops, capture, caps)
            decoded += pixels * 3
    has_text = capture.text_chars >= MIN_TEXT_CHARS
    has_image = image_area / page_area >= IMAGE_PAGE_FRACTION
    if has_text and has_image:
        capture.page_class = "mixed"
    elif has_text:
        capture.page_class = "digital"
    elif has_image:
        capture.page_class = "scanned"
        capture.reason_code = "scanned_page"
    else:
        capture.page_class = "digital"
        capture.reason_code = "sparse_text"
    if capture.page_class == "scanned" and not capture.figure_regions and capture.image_boxes:
        # A tiled scan: every block is below the crop floor, so nothing was rendered. Render the
        # union so the page that needs transcription still has one figure (8c §3; F84).
        union = union_bbox(capture.image_boxes)
        pixels = _render_region(page, number, union, crops, capture, caps)
        decoded += pixels * 3
    return capture, crops, decoded


def _render_region(
    page: Any,
    number: int,
    bbox: tuple[float, float, float, float],
    crops: dict[str, bytes],
    capture: PageCapture,
    caps: ParseCaps,
) -> int:
    """Render one figure region, record its crop and region, and return the pixels it decoded.

    The pixels are added to ``capture.decoded_px`` (the per-page cap) here; the caller adds
    ``pixels * 3`` to its cumulative ``decoded`` (the decompression-ratio budget at
    ``:376-377``). Both budgets must see a region's bytes (8e §2; SEC-A24-5).
    """
    blob, pixel_width, pixel_height = _render(page, bbox)
    pixels = pixel_width * pixel_height
    capture.decoded_px += pixels
    if capture.decoded_px > caps.decoded_px_per_page:
        raise ParseFailure("decoded_px_over_budget")
    image_sha = hashlib.sha256(blob).hexdigest()
    crops[image_sha] = blob
    capture.figure_regions.append(
        VisualRegion(
            page=number,
            bbox=bbox,
            image_sha256=image_sha,
            pixel_width=pixel_width,
            pixel_height=pixel_height,
            dpi=CROP_DPI,
        )
    )
    return pixels


def _line_size(spans: Sequence[Any]) -> float | None:
    """A line's font size: the largest span size, or ``None`` when no span carries one.

    ``None`` (like a missing baseline or writing mode) is what makes the re-segmentation stage
    treat the line as ``ambiguous``: it is emitted but never joined, never defaulted into a join.
    """
    sizes = [float(span["size"]) for span in spans if isinstance(span.get("size"), (int, float))]
    return max(sizes) if sizes else None


def _line_baseline(spans: Sequence[Any]) -> float | None:
    """A line's baseline: the ``origin`` y of its first span, or ``None`` when absent."""
    for span in spans:
        origin = span.get("origin")
        if isinstance(origin, (list, tuple)) and len(origin) == 2:
            try:
                return float(origin[1])
            except (TypeError, ValueError):  # pragma: no cover - PyMuPDF gives floats
                return None
    return None


def _line_wmode(line: dict[str, Any]) -> int | None:
    """A line's writing mode, or ``None`` when it is missing (the line then never joins)."""
    value = line.get("wmode")
    return value if isinstance(value, int) else None


def _render(page: Any, bbox: tuple[float, float, float, float]) -> tuple[bytes, int, int]:
    """Render a figure region to PNG at ``CROP_DPI``; return the bytes and the pixel size."""
    import pymupdf

    clip = pymupdf.Rect(*bbox)
    pixmap = page.get_pixmap(clip=clip, dpi=CROP_DPI, alpha=False)
    return pixmap.tobytes("png"), pixmap.width, pixmap.height


def _bbox(value: object) -> tuple[float, float, float, float] | None:
    if not isinstance(value, (list, tuple)) or len(value) != 4:
        return None
    try:
        x0, y0, x1, y1 = (float(part) for part in value)
    except (TypeError, ValueError):
        return None
    if not (x0 < x1 and y0 < y1):
        return None
    return (x0, y0, x1, y1)


def _title_and_abstract(captures: Sequence[PageCapture]) -> tuple[str, str]:
    """Page 1's **first line** as the title; the abstract runs from its heading to a section.

    The first line is a layout fact, not a promise that it is the paper's title: a journal's
    running header sits above a wrapped title (measured on a real MDPI page, 2026-12-11), so this
    field can name the header. The admission compare does **not** trust it — it re-derives
    candidate windows from the markdown in memory (`orchestrate/ingest.py`) — and no ingestion
    consumer reads it. Keep the meaning honest here for any future reader (FU-M3-127).
    """
    if not captures:
        return "", ""
    lines = [text for text, _, _ in captures[0].lines]
    title = lines[0] if lines else ""
    abstract: list[str] = []
    collecting = False
    for line in lines:
        if not collecting:
            if _ABSTRACT_HEADING.match(line):
                collecting = True
                remainder = _ABSTRACT_HEADING.sub("", line).strip()
                if remainder:
                    abstract.append(remainder)
            continue
        if _SECTION_HEADING.match(line):
            break
        abstract.append(line)
    return title, " ".join(abstract)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --------------------------------------------------------------------------------------------
# The spool loop.
# --------------------------------------------------------------------------------------------


def _status_document(
    request: ParseJob,
    *,
    state: str,
    reason_code: str | None,
    sidecar_sha256: str,
    markdown_sha256: str,
    markdown_bytes: int,
    crop_count: int,
    span_count: int,
    sentence_count: int,
    page_count: int,
    duration_ms: int,
) -> ParseJob:
    """A status document. The closed contract requires the hash fields non-null even on a
    failure, so a failure names the empty-bytes digest and zero counts rather than an output."""
    return ParseJob(
        kind="status",
        parse_job_id=request.parse_job_id,
        publication_id=request.publication_id,
        state=state,  # type: ignore[arg-type]
        reason_code=reason_code,  # type: ignore[arg-type]
        sidecar_sha256=sidecar_sha256,
        markdown_sha256=markdown_sha256,
        markdown_bytes=markdown_bytes,
        crop_count=crop_count,
        span_count=span_count,
        sentence_count=sentence_count,
        page_count=page_count,
        duration_ms=duration_ms,
    )


def _process(request_file: Path, admit_root: Path, out_root: Path) -> None:
    """Handle one request: parse, publish the outputs atomically, then write the status last."""
    try:
        request = spool.read_request(request_file)
    except (OSError, ValueError, ContractInvalid) as error:
        log.warning("parse_request_skipped reason=%s", type(error).__name__)
        return
    paths = spool.JobPaths(
        parse_job_id=request.parse_job_id,
        admit=spool.admit_dir(admit_root, request.parse_job_id),
        out=spool.out_dir(out_root, request.parse_job_id),
    )
    if paths.status.exists():
        return  # an earlier pass already answered this job
    started = time.monotonic()
    if request.pdf_filename is None:  # pragma: no cover - the request validator requires it
        return
    pdf_path = paths.admit / request.pdf_filename
    caps = request.caps or DEFAULT_CAPS
    try:
        pdf_sha256 = _sha256_file(pdf_path)
        if pdf_sha256 != request.pdf_sha256:
            raise ParseFailure("pdf_sha256_mismatch")
        sidecar, markdown, crops, deduplicated, visuals = _parse_document_with_counts(
            pdf_path,
            publication_id=request.publication_id,
            pdf_sha256=pdf_sha256,
            caps=caps,
        )
        sidecar_bytes = sidecar.model_dump_json().encode("utf-8")
        temporary = out_root / f"{request.parse_job_id}.tmp"
        _clear(temporary)
        temporary.mkdir(mode=0o700, parents=False)
        spool.write_bytes_atomic(temporary / spool.SIDECAR_NAME, sidecar_bytes)
        spool.write_bytes_atomic(temporary / spool.MARKDOWN_NAME, markdown)
        spool.write_json_atomic(temporary / spool.VISUALS_NAME, visuals)
        if crops:
            crop_dir = temporary / spool.CROPS_DIRNAME
            crop_dir.mkdir(mode=0o700)
            for image_sha, blob in crops.items():
                spool.write_bytes_atomic(crop_dir / f"{image_sha}.png", blob)
        spool.publish_output_dir(temporary, paths.out)
        spool.write_status(
            paths,
            _status_document(
                request,
                state="ok",
                reason_code=None,
                sidecar_sha256=hashlib.sha256(sidecar_bytes).hexdigest(),
                markdown_sha256=sidecar.markdown_sha256,
                markdown_bytes=len(markdown),
                crop_count=len(crops),
                span_count=sidecar.span_count,
                sentence_count=sidecar.sentence_count,
                page_count=sidecar.page_count,
                duration_ms=int((time.monotonic() - started) * 1000),
            ),
        )
        log.info(
            "parse_job_ok pages=%d sentences=%d spans=%d crops=%d deduplicated=%d",
            sidecar.page_count,
            sidecar.sentence_count,
            sidecar.span_count,
            len(crops),
            deduplicated,
        )
    except ParseFailure as failure:
        spool.write_status(
            paths,
            _failed_status(request, failure.reason_code, started),
        )
        if failure.reason_code == "parser_crashed":
            _parser_counter("parser_crash_count")
        _log_resegment_failure(failure.reason_code, started)
    except Exception:  # noqa: BLE001 - a crash is a terminal status, never a traceback
        spool.write_status(paths, _failed_status(request, "parser_crashed", started))
        _parser_counter("parser_crash_count")
        _log_resegment_failure("parser_crashed", started)


def _parser_counter(name: str) -> None:
    """Increment one M3 counter from the lane (function-local: the package stays SDK-free)."""
    from martes.obs.counters import counter

    counter(name).add()


def _log_resegment_failure(reason_code: str, started: float) -> None:
    """The failure path's one admitted ``parse_resegment_summary`` line (design §7.2/§7.4).

    ``error_type`` is the literal ``ParseFailure`` every parser reason code maps to in
    ``m3_events.json`` -- never ``type(error).__name__``. ``m3_event_issues`` refuses a line whose
    ``error_type`` is not the class its ``reason_code`` maps to, and the sink would swap it for
    ``fallback_record``; the mapped literal is what makes the crash line admissible (D-1).
    """
    from martes.obs.log import get_logger

    get_logger("martes.parse.resegment").error(
        "parse_resegment_summary",
        duration_ms=int((time.monotonic() - started) * 1000),
        reason_code=reason_code,
        error_type="ParseFailure",
    )


def _failed_status(request: ParseJob, reason_code: str, started: float) -> ParseJob:
    return _status_document(
        request,
        state="failed",
        reason_code=reason_code,
        sidecar_sha256=_EMPTY_SHA256,
        markdown_sha256=_EMPTY_SHA256,
        markdown_bytes=0,
        crop_count=0,
        span_count=0,
        sentence_count=0,
        page_count=0,
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def _clear(path: Path) -> None:
    """Empty a stale ``.tmp`` directory; a no-op when it does not exist."""
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
        return
    if not path.is_dir():
        return
    for child in sorted(path.iterdir(), key=lambda item: item.name):
        if child.is_dir() and not child.is_symlink():
            _clear(child)
            child.rmdir()
        else:
            child.unlink(missing_ok=True)


def run_once(admit_root: Path = spool.SPOOL_ADMIT, out_root: Path = spool.SPOOL_OUT) -> int:
    """One scan of the admit root; returns how many requests were handled."""
    handled = 0
    for request_file in spool.iter_requests(admit_root):
        _process(request_file, admit_root, out_root)
        handled += 1
    return handled


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="martes parser sidecar (design §B.2)")
    parser.add_argument("--once", action="store_true", help="scan once and exit")
    parser.add_argument("--admit-root", type=Path, default=spool.SPOOL_ADMIT)
    parser.add_argument("--out-root", type=Path, default=spool.SPOOL_OUT)
    arguments = parser.parse_args(argv)
    # C-23 owns every log path in this process (design §7.6): the root handler is
    # the container sink (stdout, no file surface). ``install_logging`` also installs the process
    # excepthooks (``sys.excepthook``, ``threading.excepthook``, ``sys.unraisablehook``) and the
    # warnings hook -- scoped to this parser process, so an uncaught crash emits one admitted
    # ``error_type``/``reason_code`` line instead of a bare traceback.
    from martes.obs import install_logging

    install_logging(deployment="container")
    if arguments.once:
        run_once(arguments.admit_root, arguments.out_root)
        return 0
    while True:
        run_once(arguments.admit_root, arguments.out_root)
        time.sleep(spool.POLL_INTERVAL_S)


if __name__ == "__main__":  # pragma: no cover - the image's entrypoint
    raise SystemExit(main())
