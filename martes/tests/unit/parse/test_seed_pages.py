"""The tracked seed fixture: its construction facts (F77, F90) and DoD 6 as a regression.

The fixture is shipped under ``tests/fixtures/seed`` — the generator, the byte-identical PDF
and the provenance record — so these tests run wherever PyMuPDF is installed instead of
skipping on an absent ``artifacts/`` path. DoD 6 says a merge of two authored seed sentences
is a false join and a fused table row is a failure; both are asserted directly against the
authored source, with the frozen 597-span / ``markdown_sha256`` identity as the stronger
control.

The construction facts are two claims, each with the mutation that would make it false:

* **F77** — page 12 is a scanned page: its only text is the authored 38-character line, which
  is below the parser's 40-character text threshold, and it carries a page-sized image. Adding
  two characters to that line pushes it to 40 and the page classifies ``mixed``.
* **F90** — the seed cannot manufacture a caption. The first caption-predicate line in body
  order is the authored ``Figure 1.`` caption, no prose line opens ``Table N``/``Figure N``
  before it, page 12 contributes none, the caption enumerates no ``(a)``-``(h)`` panels, and it
  binds to the real figure region — so it is a true caption, not a line that looks like one.

PyMuPDF is installed only in the parser image; where it is absent the test skips with a reason
instead of passing vacuously. The fixture itself is tracked, so absence is a defect, not the
normal case.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from martes.contracts.parse import Parse
from martes.markdown.canonical import read_body
from martes.markdown.crops import (
    CAPTION_PATTERN,
    RenderedFigure,
    caption_lines,
    detect_crops,
)
from martes.parse import worker
from martes.parse.worker import normalise, sentence_hash

pymupdf = pytest.importorskip("pymupdf")

# tests/unit/parse/test_seed_pages.py -> martes/tests is two parents up.
TESTS_DIR = Path(__file__).resolve().parents[2]
SEED_DIR = TESTS_DIR / "fixtures" / "seed"
SEED_PDF = SEED_DIR / "martes_seed_paper.pdf"
SEED_GENERATOR = SEED_DIR / "make_seed_paper.py"
SEED_PROVENANCE = SEED_DIR / "seed_provenance.json"
DOCUMENTS = TESTS_DIR.parent / "evals" / "d4_corpus_v1" / "documents.json"

# DoD 6's frozen identity: the seed parses to 597 spans and the same body bytes.
SEED_SHA256 = "27874433e8272b1a4f9abbb5647f762f17bb53b785970797e80420e86a836dfd"
SEED_BYTES = 160_375
SEED_SPANS = 597
SEED_MARKDOWN_SHA256 = "cc26269bd934e905bb9f6bf29ebe78e8c570dba93cc71a64ec7e45d79cb6a0aa"

PUBLICATION = "pub_" + "e" * 32
SCANNED_PAGE = 12
SCANNED_LINE = "Retention: 91.2 88.7 84.1 (100 cycles)"
_PANEL_ENUMERATION = re.compile(r"\([a-h]\)", re.IGNORECASE)


def _seed_pdf() -> Path:
    if not SEED_DIR.is_dir():
        pytest.skip(f"seed fixture directory is absent: {SEED_DIR}")
    if not SEED_PDF.is_file():
        pytest.skip(f"seed fixture PDF is absent: {SEED_PDF}")
    return SEED_PDF


def _parse(path: Path) -> tuple[Parse, bytes, dict[str, bytes]]:
    return worker.parse_document(
        path,
        publication_id=PUBLICATION,
        pdf_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        caps=worker.DEFAULT_CAPS,
    )


def _seed_generator() -> ModuleType:
    """Load the tracked generator so the test reads the authored sentences and table rows."""
    if not SEED_GENERATOR.is_file():
        pytest.skip(f"seed generator fixture is absent: {SEED_GENERATOR}")
    spec = importlib.util.spec_from_file_location("martes_seed_make_paper", SEED_GENERATOR)
    if spec is None or spec.loader is None:
        pytest.fail(f"seed generator cannot be loaded: {SEED_GENERATOR}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _authored_body_sentences(module: Any) -> list[str]:
    sentences = [str(sentence) for sentence in module.ABSTRACT]
    for kind, payload in module.SECTIONS:
        if kind == "p":
            sentences.extend(str(sentence) for sentence in payload)
    return sentences


def _table_rows(module: Any) -> list[tuple[str, ...]]:
    rows: list[tuple[str, ...]] = []
    for kind, payload in module.SECTIONS:
        if kind == "table":
            rows.extend(tuple(str(cell) for cell in row) for row in payload["rows"])
    return rows


def _contains_run(sequence: list[str], run: list[str]) -> bool:
    width = len(run)
    return any(
        sequence[start : start + width] == run
        for start in range(len(sequence) - width + 1)
    )


def _rendered_figure(path: Path) -> RenderedFigure:
    """Rebuild the parser's view of the figure region from the PDF itself.

    The parser names a figure by the hash of the PNG it renders from the image block's box, so
    re-rendering at the same DPI reproduces that hash. The scanned page's image is page-sized;
    selecting the block under half the page keeps the figure distinct from it.
    """
    document = pymupdf.open(str(path))
    try:
        for index, page in enumerate(document, start=1):
            for block in page.get_text("dict")["blocks"]:
                if block.get("type") != 1:
                    continue
                bbox = (
                    float(block["bbox"][0]),
                    float(block["bbox"][1]),
                    float(block["bbox"][2]),
                    float(block["bbox"][3]),
                )
                fraction = ((bbox[2] - bbox[0]) * (bbox[3] - bbox[1])) / (
                    page.rect.width * page.rect.height
                )
                if not (worker.CROP_MIN_PAGE_FRACTION <= fraction < 0.5):
                    continue
                pixmap = page.get_pixmap(clip=pymupdf.Rect(*bbox), dpi=worker.CROP_DPI, alpha=False)
                return RenderedFigure(
                    page=index,
                    bbox=bbox,
                    image_sha256=hashlib.sha256(pixmap.tobytes("png")).hexdigest(),
                    pixel_width=pixmap.width,
                    pixel_height=pixmap.height,
                    dpi=worker.CROP_DPI,
                    panels=(),
                )
    finally:
        document.close()
    raise AssertionError("the seed carries no figure-sized image block")


def test_page_twelve_classifies_scanned_and_carries_the_38_character_line() -> None:
    path = _seed_pdf()
    sidecar, markdown, _crops = _parse(path)
    assert sidecar.page_count == SCANNED_PAGE
    page = sidecar.pages[SCANNED_PAGE - 1]
    assert page.page == SCANNED_PAGE
    assert page.page_class == "scanned"
    assert page.reason_code == "scanned_page"

    page_lines = [line.text for line in read_body(markdown)[1] if line.page == SCANNED_PAGE]
    assert page_lines == [SCANNED_LINE]
    assert len(SCANNED_LINE) == 38
    assert len(SCANNED_LINE) < worker.MIN_TEXT_CHARS

    document = pymupdf.open(str(path))
    try:
        extracted = document[SCANNED_PAGE - 1].get_text()
    finally:
        document.close()
    text_chars = sum(len(normalise(line)) for line in extracted.splitlines() if line.strip())
    assert text_chars == 38


def test_a_40_character_page_twelve_would_classify_mixed(tmp_path: Path) -> None:
    """The mutation that falsifies F77: two more characters cross the 40-character threshold."""
    path = _seed_pdf()
    mutated = tmp_path / "mutated.pdf"
    document = pymupdf.open(str(path))
    try:
        document[SCANNED_PAGE - 1].insert_text((80.0, 700.0), "00", fontsize=9.4)
        document.save(str(mutated))
    finally:
        document.close()
    sidecar, _markdown, _crops = _parse(mutated)
    page = sidecar.pages[SCANNED_PAGE - 1]
    assert page.page_class == "mixed"
    assert page.reason_code is None


def test_the_seed_cannot_manufacture_a_caption() -> None:
    path = _seed_pdf()
    sidecar, markdown, _crops = _parse(path)
    lines = read_body(markdown)[1]
    captions = caption_lines(lines)

    assert captions, "the seed must carry at least one captioned figure"
    first = captions[0]
    assert first.text == "Figure 1."
    # No prose line opens a caption predicate before the authored caption, so nothing can
    # steal the figure from it.
    earlier = [line for line in lines if line.byte_offset < first.byte_offset]
    assert [line.text for line in earlier if CAPTION_PATTERN.match(line.text)] == []
    # Page 12's single line is not a caption.
    assert all(line.page != SCANNED_PAGE for line in captions)
    # The caption does not enumerate panels it does not carry.
    following = next(
        (
            line.text
            for line in lines
            if line.page == first.page and line.byte_offset > first.byte_offset
        ),
        "",
    )
    assert _PANEL_ENUMERATION.search(first.text) is None
    assert _PANEL_ENUMERATION.search(following) is None
    # The caption binds to the real figure region: it is a true caption, not an orphan line.
    crops = detect_crops(PUBLICATION, markdown, sidecar.spans, [_rendered_figure(path)])
    parents = [crop for crop in crops if crop.kind == "figure_parent"]
    assert len(parents) == 1
    assert parents[0].caption_sha256 == sentence_hash(first.text)


def test_seed_fixture_is_byte_identical_and_provenance_resolves() -> None:
    """DoD 6: the tracked fixture is the recorded PDF, and its provenance resolves.

    Byte identity is the control the design record calls stronger than a span count: the
    generator, the PDF and the provenance record must agree on the same sha256, byte size,
    page count and authoring generator, and the document id must derive from the PDF's hash.
    A drifted copy fails here rather than silently changing the regression's subject.
    """
    path = _seed_pdf()
    blob = path.read_bytes()
    assert len(blob) == SEED_BYTES
    assert hashlib.sha256(blob).hexdigest() == SEED_SHA256

    provenance = json.loads(SEED_PROVENANCE.read_text(encoding="utf-8"))
    assert provenance["pdf"]["sha256"] == SEED_SHA256
    assert provenance["pdf"]["bytes"] == SEED_BYTES
    assert provenance["pdf"]["pages"] == SCANNED_PAGE
    assert Path(provenance["pdf"]["path"]).name == SEED_PDF.name
    assert provenance["generator"]["sha256"] == hashlib.sha256(
        SEED_GENERATOR.read_bytes()
    ).hexdigest()
    assert Path(provenance["generator"]["path"]).name == SEED_GENERATOR.name
    # document_id = "doc_" + the first 32 lowercase hex characters of the PDF's sha256.
    assert provenance["document_id"] == "doc_" + SEED_SHA256[:32]
    assert provenance["synthetic"] is True


def test_seed_corpus_record_resolves_claim_and_point_counts() -> None:
    """DoD 6: the tracked corpus record resolves the seed to claims and points.

    The landed figures are asserted as exact values, not only as positive: a movement must be
    attributed span by span and disclosed (G1 amendment 7, DoD 6), never absorbed by loosening
    an assertion.
    """
    _seed_pdf()
    documents = json.loads(DOCUMENTS.read_text(encoding="utf-8"))
    matches = [row for row in documents["documents"] if row.get("pdf_sha256") == SEED_SHA256]
    assert len(matches) == 1
    seed = matches[0]
    assert seed["document_id"] == "doc_" + SEED_SHA256[:32]
    assert seed["qualifies"] is True
    assert seed["state"] == "committed"
    assert seed["claim_count"] == 10 and seed["claim_count"] > 0
    assert seed["point_count"] == 11 and seed["point_count"] > 0
    assert seed["value_count"] == 4
    assert seed["crop_count"] == 1


def test_seed_parse_matches_the_frozen_body_and_no_two_authored_sentences_share_a_span() -> None:
    """DoD 6: the seed parses to the frozen 597 lines; no span merges two authored sentences.

    The seed authors one sentence per visual line, so a span holding two authored sentences is
    a false join. Three independent checks: the body bytes and span count match the frozen
    identity, every authored body sentence survives as its own line, and no line carries more
    than one authored sentence (nor one plus extra text).
    """
    path = _seed_pdf()
    sidecar, markdown, _crops = _parse(path)
    assert sidecar.parser_version == worker.PARSER_VERSION
    assert sidecar.splitter_version == worker.SPLITTER_VERSION
    assert sidecar.span_count == SEED_SPANS
    assert sidecar.sentence_count == SEED_SPANS
    assert sidecar.markdown_sha256 == SEED_MARKDOWN_SHA256
    assert len({span.span_id for span in sidecar.spans}) == SEED_SPANS

    _markers, lines = read_body(markdown)
    assert len(lines) == SEED_SPANS
    line_texts = [normalise(line.text) for line in lines]

    authored = [normalise(sentence) for sentence in _authored_body_sentences(_seed_generator())]
    authored_set = set(authored)
    absent = [sentence for sentence in authored if sentence not in line_texts]
    assert absent == []
    for text in line_texts:
        carried = [sentence for sentence in authored_set if sentence in text]
        assert len(carried) <= 1, f"span carries {len(carried)} authored sentences: {text!r}"
        if carried:
            assert text in authored_set, f"span is an authored sentence plus extra: {text!r}"
    # A false join of sentence-terminated prose also splits into more than one unit.
    assert all(len(worker.split_sentences(text)) == 1 for text in line_texts)


def test_seed_table_rows_are_not_fused() -> None:
    """DoD 6: every authored table row keeps one cell per span, in authored order.

    The 8.0 pt cell spacing is the trap a paper-tuned join falls into: a row fused into one
    span has no contiguous run of single-cell lines. The frozen body identity above is the
    stronger control; this check names the row that would break it.
    """
    path = _seed_pdf()
    _sidecar, markdown, _crops = _parse(path)
    _markers, lines = read_body(markdown)
    line_texts = [normalise(line.text) for line in lines]

    rows = _table_rows(_seed_generator())
    assert len(rows) == 15
    for row in rows:
        cells = [normalise(cell) for cell in row]
        assert _contains_run(line_texts, cells), f"table row is fused or reordered: {cells!r}"
