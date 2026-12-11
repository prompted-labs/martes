"""The tiled-scan union render (F84; 8c §3, 8e §3) — six sub-floor blocks on one scanned page.

A ``scanned`` page can carry six image blocks each below ``CROP_MIN_PAGE_FRACTION`` (0.05) whose
total image area still clears ``IMAGE_PAGE_FRACTION`` (0.25). No block renders on its own, so the
parser renders the union of the page's image boxes as one figure. This asserts all three
accounting statements 8e §2 names: the union's pixels reach ``capture.decoded_px``, the
cumulative ``decoded`` (the decompression-ratio budget) and ``crops``.

PyMuPDF only: the whole file skips in the engine lane and runs under
``uv run --with pymupdf==2.2 pytest tests/unit/parse/test_union_render.py``.
"""

from __future__ import annotations

import hashlib

import pytest

from martes.contracts.parse_job import ParseCaps
from martes.parse import worker

pymupdf = pytest.importorskip("pymupdf")


def _caps() -> ParseCaps:
    return ParseCaps(
        pdf_bytes=16_777_216,
        pages=500,
        wall_clock_s=300,
        spans=200_000,
        decoded_px_per_page=40_000_000,
        decompression_ratio=200,
        out_bytes=67_108_864,
        crops=256,
    )


def _six_tile_page() -> tuple[object, object]:
    """A scanned page with six 4.34% image blocks (26% total) and five characters of text."""
    document = pymupdf.open()
    page = document.new_page(width=612, height=792)
    page.insert_text((72, 60), "Fig 1", fontsize=11)  # 5 chars < MIN_TEXT_CHARS (40)
    pixmap = pymupdf.Pixmap(pymupdf.csRGB, pymupdf.IRect(0, 0, 10, 10), 0)
    pixmap.clear_with(128)
    for x in (20, 230, 440):
        for y in (100, 400):
            page.insert_image(pymupdf.Rect(x, y, x + 145, y + 145), pixmap=pixmap)
    return document, page


def test_a_tiled_scanned_page_renders_one_union_region() -> None:
    document, page = _six_tile_page()
    try:
        capture, crops, decoded = worker._capture_page(page, 1, _caps())
    finally:
        document.close()  # type: ignore[attr-defined]

    assert capture.page_class == "scanned"
    assert len(capture.image_boxes) == 6
    assert len(capture.figure_regions) == 1

    region = capture.figure_regions[0]
    boxes = capture.image_boxes
    expected = (
        min(box[0] for box in boxes),
        min(box[1] for box in boxes),
        max(box[2] for box in boxes),
        max(box[3] for box in boxes),
    )
    assert region.bbox == expected  # the union of the six
    assert region.page == 1 and region.dpi == worker.CROP_DPI

    # F84's three accounting statements.
    pixels = region.pixel_width * region.pixel_height
    assert capture.decoded_px == pixels
    assert decoded == pixels * 3  # the term that feeds the decompression-ratio guard
    assert region.image_sha256 in crops
    assert hashlib.sha256(crops[region.image_sha256]).hexdigest() == region.image_sha256
    assert len(crops) == 1
