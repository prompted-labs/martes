"""``parse_visuals`` and the writer's ``visuals.json`` (S84; F93 structural, M3 typed path).

The closed-parse tests need no PyMuPDF, so they run in the engine lane. The writer test drives
``run_once`` over a synthetic PDF and skips where PyMuPDF is absent (the parser lane):

    uv run --with pymupdf==2.2 pytest tests/unit/parse/test_visuals_writer.py
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from martes.contracts._base import ContractInvalid
from martes.contracts.parse_job import ParseCaps, ParseJob
from martes.contracts.visuals import VisualRegion, Visuals, parse_visuals
from martes.parse import protocol as spool
from martes.parse import worker

SHA = "a" * 64
PUBLICATION = "pub_" + "a" * 32
JOB = "job_" + "b" * 32


def _document(figures: list[dict[str, object]]) -> bytes:
    return json.dumps({"schema": "martes.visuals/1", "figures": figures}).encode("utf-8")


def _region(**overrides: object) -> dict[str, object]:
    region: dict[str, object] = {
        "page": 1,
        "bbox": [0.0, 0.0, 10.0, 10.0],
        "image_sha256": SHA,
        "pixel_width": 10,
        "pixel_height": 10,
        "dpi": 150,
    }
    region.update(overrides)
    return region


def test_a_well_formed_document_parses() -> None:
    document = parse_visuals(_document([_region()]))
    assert document.schema == "martes.visuals/1"
    assert document.figures[0].bbox == (0.0, 0.0, 10.0, 10.0)
    assert document.figures[0].image_sha256 == SHA


def test_the_module_and_model_carry_the_contract_id() -> None:
    assert Visuals.contract_id == "martes.visuals/1"


def test_the_entry_key_set_is_exact() -> None:
    assert set(VisualRegion.model_fields) == {
        "page",
        "bbox",
        "image_sha256",
        "pixel_width",
        "pixel_height",
        "dpi",
    }


@pytest.mark.parametrize("value", ["Infinity", "1e400", "NaN"])
def test_a_non_finite_bbox_raises_finite_number(value: str) -> None:
    # F93 is structural: ``bbox`` is ``tuple[float, ...]`` and ``ContractModel`` sets
    # ``allow_inf_nan=False``. The mutation is "set ``allow_inf_nan=True``"; a hand-written
    # ``math.isfinite`` is not written and its removal would prove nothing (M3 asserts the
    # typed path here, not only a terminal ``parser_failed``).
    raw = (
        '{"schema":"martes.visuals/1","figures":[{"page":1,'
        f'"bbox":[0,0,{value},10],"image_sha256":"{SHA}",'
        '"pixel_width":10,"pixel_height":10,"dpi":150}]}'
    ).encode()
    with pytest.raises(ContractInvalid) as caught:
        parse_visuals(raw)
    assert caught.value.reason_code == "finite_number"


@pytest.mark.parametrize(
    ("region", "reason"),
    [
        (_region(bbox=[-1.0, 0.0, 5.0, 5.0]), "bbox_negative_origin"),
        (_region(bbox=[0.0, -1.0, 5.0, 5.0]), "bbox_negative_origin"),
        (_region(bbox=[5.0, 0.0, 5.0, 5.0]), "bbox_not_positive_area"),
        (_region(page=0), "greater_than_equal"),
        (_region(image_sha256="Z" * 64), "string_pattern_mismatch"),
        (_region(pixel_width=0), "greater_than_equal"),
        (_region(pixel_height=0), "greater_than_equal"),
        (_region(dpi=0), "greater_than_equal"),
        (_region(panels=[]), "extra_forbidden"),
    ],
)
def test_an_invalid_region_raises_contract_invalid(
    region: dict[str, object], reason: str
) -> None:
    with pytest.raises(ContractInvalid) as caught:
        parse_visuals(_document([region]))
    assert caught.value.reason_code == reason


def test_a_duplicate_page_and_box_raises() -> None:
    with pytest.raises(ContractInvalid) as caught:
        parse_visuals(_document([_region(), _region(pixel_width=11)]))
    assert caught.value.reason_code == "visuals_duplicate_region"


def test_a_wrong_schema_raises() -> None:
    raw = json.dumps({"schema": "martes.visuals/2", "figures": []}).encode("utf-8")
    with pytest.raises(ContractInvalid) as caught:
        parse_visuals(raw)
    assert caught.value.reason_code == "literal_error"


def _caps() -> ParseCaps:
    # A high decompression ratio: this test's synthetic PDF is tiny but renders a real figure,
    # so the default 200x budget would refuse it. The ratio guard is not what this test exercises.
    return ParseCaps(
        pdf_bytes=16_777_216,
        pages=500,
        wall_clock_s=300,
        spans=200_000,
        decoded_px_per_page=40_000_000,
        decompression_ratio=1_000_000,
        out_bytes=67_108_864,
        crops=256,
    )


def _figure_pdf(tmp_path: Path) -> Path:
    pymupdf = pytest.importorskip("pymupdf")
    document = pymupdf.open()
    page = document.new_page(width=612, height=792)
    page.insert_text(
        (72, 100), "Capacity retention was 150 mAh/g across one hundred cycles.", fontsize=11
    )
    pixmap = pymupdf.Pixmap(pymupdf.csRGB, pymupdf.IRect(0, 0, 10, 10), 0)
    pixmap.clear_with(128)
    page.insert_image(pymupdf.Rect(100, 200, 450, 650), pixmap=pixmap)
    path = tmp_path / "paper.pdf"
    path.write_bytes(document.tobytes())
    document.close()
    return path


def test_run_once_writes_visuals_beside_the_sidecar(tmp_path: Path) -> None:
    admit = tmp_path / "admit"
    out = tmp_path / "out"
    out.mkdir()
    pdf = _figure_pdf(tmp_path)
    directory = spool.admit_dir(admit, JOB)
    directory.mkdir(parents=True)
    pdf_bytes = pdf.read_bytes()
    (directory / "paper.pdf").write_bytes(pdf_bytes)
    request = ParseJob(
        kind="request",
        parse_job_id=JOB,
        publication_id=PUBLICATION,
        pdf_filename="paper.pdf",
        pdf_sha256=hashlib.sha256(pdf_bytes).hexdigest(),
        pdf_bytes=len(pdf_bytes),
        caps=_caps(),
        splitter_version=worker.SPLITTER_VERSION,
    )
    spool.write_json_atomic(spool.request_path(admit, JOB), json.loads(request.model_dump_json()))

    assert worker.run_once(admit, out) == 1
    paths = spool.JobPaths(JOB, directory, spool.out_dir(out, JOB))
    visuals_path = paths.out / spool.VISUALS_NAME
    assert visuals_path.is_file()

    document = parse_visuals(visuals_path.read_bytes())
    assert document.schema == "martes.visuals/1"
    assert len(document.figures) == 1
    region = document.figures[0]
    assert region.page == 1
    assert region.dpi == worker.CROP_DPI
    blob = (paths.out / spool.CROPS_DIRNAME / f"{region.image_sha256}.png").read_bytes()
    assert hashlib.sha256(blob).hexdigest() == region.image_sha256
    assert (region.pixel_width, region.pixel_height) != (0, 0)
