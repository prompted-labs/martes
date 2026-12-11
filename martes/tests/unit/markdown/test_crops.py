"""Captioned figures into ``martes.crop/1`` rows: D2's predicate and its pinned ids (S09).

The criterion this file exists for is "every captioned figure yields exactly one parent crop and no
crop row exists without a hash". Each test states the input that would make it false: two captions
on one figure (a second parent), a caption with no figure (a row invented by proximity), a region
with no hash (a row without a CAS object), a panel caption with no panel render (a silently
childless parent).
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from martes.contracts.crop import Crop
from martes.contracts.parse import Parse, ParsedPage
from martes.markdown.canonical import read_body
from martes.markdown.crops import (
    CAPTION_PATTERN,
    DETECTOR_VERSION,
    CropError,
    RenderedFigure,
    RenderedPanel,
    caption_lines,
    crop_id,
    crop_iri,
    detect_crops,
)
from martes.parse import worker

PUBLICATION = "pub_" + "a" * 32
CAPTION_BOX = (72.0, 400.0, 520.0, 412.0)
FIGURE_BOX = (60.0, 150.0, 530.0, 390.0)
PANEL_A = (60.0, 150.0, 290.0, 390.0)
PANEL_B = (300.0, 150.0, 530.0, 390.0)
HASH_A = "1" * 64
HASH_B = "2" * 64
HASH_C = "3" * 64
HASH_PANEL_A = "4" * 64
HASH_PANEL_B = "5" * 64


def _sidecar(
    sentences: list[tuple[int, str, tuple[float, float, float, float]]],
) -> tuple[Parse, bytes]:
    """A sidecar and body whose spans carry the given page, text and box."""
    spans = [
        worker.Span(page=page, bbox=box, origin="text", text=text)
        for page, text, box in sentences
    ]
    count = max((page for page, _, _ in sentences), default=1)
    body, offsets = worker.assemble_markdown(count, spans)
    sidecar = worker.build_sidecar(
        publication_id=PUBLICATION,
        pdf_sha256="b" * 64,
        pages=[
            ParsedPage.model_validate({"page": page, "class": "digital"})
            for page in range(1, count + 1)
        ],
        spans=spans,
        markdown=body,
        page_offsets=offsets,
        title="A title",
        abstract="An abstract.",
    )
    return sidecar, body


def _figure(**over: object) -> RenderedFigure:
    values: dict[str, object] = {
        "page": 2,
        "bbox": FIGURE_BOX,
        "image_sha256": HASH_A,
        "pixel_width": 1410,
        "pixel_height": 720,
        "dpi": 216,
        "panels": (),
    }
    values.update(over)
    return RenderedFigure(**values)  # type: ignore[arg-type]


def _panels() -> tuple[RenderedPanel, RenderedPanel]:
    return (
        RenderedPanel(
            bbox=PANEL_A, image_sha256=HASH_PANEL_A, pixel_width=690, pixel_height=720, dpi=216
        ),
        RenderedPanel(
            bbox=PANEL_B, image_sha256=HASH_PANEL_B, pixel_width=690, pixel_height=720, dpi=216
        ),
    )


@pytest.mark.parametrize(
    ("line", "matches"),
    [
        ("Figure 1: the unit cell.", True),
        ("Fig. 2 shows the result.", True),
        ("Fig 3 - a plot.", True),
        ("Table 4. Composition.", True),
        ("see Fig. 2 for details.", False),
        ("Figures are shown below.", False),
        ("The figure 7 is not a caption.", False),
    ],
)
def test_the_caption_predicate_is_anchored_at_the_line_start(line: str, matches: bool) -> None:
    assert bool(CAPTION_PATTERN.match(line)) is matches


def test_one_captioned_figure_yields_exactly_one_parent_crop() -> None:
    sidecar, body = _sidecar(
        [
            (2, "Body text.", (10.0, 20.0, 110.0, 32.0)),
            (2, "Figure 1: the unit cell.", CAPTION_BOX),
        ]
    )
    crops = detect_crops(PUBLICATION, body, sidecar.spans, [_figure()])
    parents = [crop for crop in crops if crop.kind == "figure_parent"]
    assert len(parents) == 1
    parent = parents[0]
    assert parent.page == 2
    assert parent.caption_bbox == list(CAPTION_BOX)
    assert parent.image_sha256 == HASH_A
    assert parent.detector_version == DETECTOR_VERSION
    assert parent.graph_node_id.endswith(f"/crop/{parent.crop_id}")


def test_no_crop_row_exists_without_a_hash() -> None:
    sidecar, body = _sidecar([(2, "Figure 1: the unit cell.", CAPTION_BOX)])
    with pytest.raises(CropError) as caught:
        detect_crops(PUBLICATION, body, sidecar.spans, [_figure(image_sha256="")])
    assert caught.value.reason_code == "crop_hash_absent"
    with pytest.raises(CropError):
        detect_crops(PUBLICATION, body, sidecar.spans, [_figure(image_sha256="A" * 64)])
    # the contract refuses the row too, so a caller cannot construct one around the detector
    with pytest.raises(ValidationError):
        Crop(
            crop_id="crp_" + "0" * 32,
            publication_id=PUBLICATION,
            kind="figure_parent",
            page=2,
            bbox=list(FIGURE_BOX),
            caption_sha256=HASH_A,
            caption_page=2,
            caption_bbox=list(CAPTION_BOX),
            image_sha256="",
            pixel_width=1,
            pixel_height=1,
            dpi=216,
            detector_version=DETECTOR_VERSION,
            graph_node_id=crop_iri(PUBLICATION, "crp_" + "0" * 32),
        )


def test_a_caption_with_no_figure_on_its_page_yields_no_crop() -> None:
    sidecar, body = _sidecar([(1, "Figure 1: the unit cell.", CAPTION_BOX)])
    assert detect_crops(PUBLICATION, body, sidecar.spans, []) == []


def test_a_caption_with_no_span_cannot_anchor_a_crop() -> None:
    sidecar, body = _sidecar([(2, "Body text.", (10.0, 20.0, 110.0, 32.0))])
    orphan_body = body + b"Figure 1: an anchored line with no span.\n"
    with pytest.raises(CropError) as caught:
        detect_crops(PUBLICATION, orphan_body, sidecar.spans, [_figure()])
    assert caught.value.reason_code == "caption_anchor_absent"


def test_panel_children_name_their_parent_when_the_caption_enumerates_them() -> None:
    sidecar, body = _sidecar([(2, "Figure 1: (a) before, (b) after.", CAPTION_BOX)])
    crops = detect_crops(PUBLICATION, body, sidecar.spans, [_figure(panels=_panels())])
    parent = next(crop for crop in crops if crop.kind == "figure_parent")
    children = [crop for crop in crops if crop.kind == "panel_child"]
    assert len(children) == 2
    assert {child.parent_crop_id for child in children} == {parent.crop_id}
    assert {child.image_sha256 for child in children} == {HASH_PANEL_A, HASH_PANEL_B}


def test_an_enumerated_caption_without_panel_renders_is_refused() -> None:
    sidecar, body = _sidecar([(2, "Figure 1: (a) before, (b) after.", CAPTION_BOX)])
    with pytest.raises(CropError) as caught:
        detect_crops(PUBLICATION, body, sidecar.spans, [_figure(panels=())])
    assert caught.value.reason_code == "crop_panels_missing"


def test_a_panel_count_that_disagrees_with_the_caption_is_refused() -> None:
    sidecar, body = _sidecar([(2, "Figure 1: (a) before, (b) after, (c) later.", CAPTION_BOX)])
    with pytest.raises(CropError) as caught:
        detect_crops(PUBLICATION, body, sidecar.spans, [_figure(panels=_panels())])
    assert caught.value.reason_code == "crop_panel_count_mismatch"


def test_one_caption_takes_one_figure_and_the_nearest_one() -> None:
    sidecar, body = _sidecar([(2, "Figure 1: the unit cell.", CAPTION_BOX)])
    nearer = _figure(bbox=(60.0, 200.0, 530.0, 390.0), image_sha256=HASH_B)
    farther = _figure(bbox=(60.0, 60.0, 530.0, 120.0), image_sha256=HASH_C)
    crops = detect_crops(PUBLICATION, body, sidecar.spans, [farther, nearer])
    assert len(crops) == 1
    assert crops[0].image_sha256 == HASH_B


def test_a_figure_beyond_the_adjacency_distance_is_not_paired() -> None:
    sidecar, body = _sidecar([(2, "Figure 1: the unit cell.", CAPTION_BOX)])
    distant = _figure(bbox=(60.0, 10.0, 530.0, 40.0))  # 360 pt above the caption
    assert detect_crops(PUBLICATION, body, sidecar.spans, [distant]) == []


def test_a_crop_id_is_recomputable_from_the_designs_six_fields() -> None:
    first = crop_id(PUBLICATION, 2, "figure_parent", FIGURE_BOX, HASH_A, None)
    assert first == crop_id(PUBLICATION, 2, "figure_parent", FIGURE_BOX, HASH_A, None)
    assert first != crop_id(PUBLICATION, 2, "figure_parent", PANEL_A, HASH_A, None)
    assert first != crop_id(PUBLICATION, 3, "figure_parent", FIGURE_BOX, HASH_A, None)
    assert first != crop_id(PUBLICATION, 2, "panel_child", FIGURE_BOX, HASH_A, "crp_" + "0" * 32)
    assert first != crop_id("pub_" + "b" * 32, 2, "figure_parent", FIGURE_BOX, HASH_A, None)
    assert first.startswith("crp_") and len(first) == 36


def test_the_crop_iri_is_the_contract_shape() -> None:
    identifier = crop_id(PUBLICATION, 2, "figure_parent", FIGURE_BOX, HASH_A, None)
    iri = crop_iri(PUBLICATION, identifier)
    assert len(iri) == 113
    assert iri == f"https://martes.invalid/publication/{PUBLICATION}/crop/{identifier}"


def test_caption_lines_reads_the_body_not_a_second_copy_of_it() -> None:
    sidecar, body = _sidecar(
        [
            (1, "Not a caption.", (10.0, 20.0, 110.0, 32.0)),
            (2, "Figure 1: one.",
             CAPTION_BOX),
            (2, "Table 2. Two.", (72.0, 420.0, 520.0, 432.0)),
        ]
    )
    _, lines = read_body(body)
    assert [line.text for line in caption_lines(lines)] == ["Figure 1: one.", "Table 2. Two."]
    assert sidecar.sentence_count == 3
