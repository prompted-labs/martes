"""The re-segmentation test matrix (design record §9, tests 1-16).

The subject is :mod:`martes.parse.resegment`: visual rows first, then the seven join tests, then
the unchanged :func:`martes.parse.worker.split_sentences`. Each test names, in its docstring, the
mutation that reddens it -- a test no mutation can fail proves nothing (the same convention as
``test_worker_dedupe.py``).

Fixtures. The seed PDF is tracked under ``tests/fixtures/seed`` and is parsed for the geometry
tests. The two member PDFs are **not** in this repo (they live in the run's CAS evidence), so the
design's measured member geometry -- 1440639's band edges 290.6/304.72 (§4.1, §4.3), its p9 rows'
40.75-94.49 pt cell gaps (§9 test 5) -- is reproduced as in-code ``SourceLine`` fixtures. That is
the same construction N1 requires for test 12's synthetic single-column witness: a synthetic page
whose geometry is the measured one. Every measurement encoded here is cited to the design section
it comes from, so a reviewer can check the number against the frozen artifact.

No paper text is read, printed or written: the synthetic fixtures carry invented sentences, the
seed is synthetic by construction, and the evidence assertions are counts, geometry and digests.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import textwrap
from collections.abc import Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

import pytest

import martes
from martes.markdown.canonical import assemble_body
from martes.parse import worker
from martes.parse.resegment import (
    MAX_RUN_CHARS,
    PageLines,
    SourceLine,
    segment_document,
)

PUBLICATION = "pub_" + "a" * 32
TESTS_DIR = Path(__file__).resolve().parents[2]
SEED_PDF = TESTS_DIR / "fixtures" / "seed" / "martes_seed_paper.pdf"
# The measured band edges the design's test 2 pins (design §4.1, §4.3).
LEFT_COLUMN_END = 290.6
RIGHT_COLUMN_START = 304.72


# --------------------------------------------------------------------------------------------
# Fixture helpers
# --------------------------------------------------------------------------------------------


def _clock() -> float:
    """A fixed clock, so two runs of the same input give byte-identical evidence."""
    return 0.0


def _line(
    block: int,
    text: str,
    x0: float,
    y0: float,
    x1: float,
    y1: float,
    *,
    size: float = 10.0,
    baseline: float | None = None,
    wmode: int = 0,
) -> SourceLine:
    """One geometry-complete source line (the baseline defaults to the box's bottom edge)."""
    return SourceLine(
        block=block,
        text=text,
        bbox=(x0, y0, x1, y1),
        size=size,
        baseline=y1 if baseline is None else baseline,
        wmode=wmode,
    )


def _segment(lines: Sequence[SourceLine], *, width: float = 612.0, page: int = 1) -> Any:
    return segment_document(
        [PageLines(page=page, lines=list(lines), width=width)],
        normalise=worker.normalise,
        split_sentences=worker.split_sentences,
        clock=_clock,
    )


def _captures(path: Path) -> list[worker.PageCapture]:
    """Extract every page's lines through the lane's own PDF layer."""
    pymupdf = pytest.importorskip("pymupdf")
    document = pymupdf.open(str(path))
    captures: list[worker.PageCapture] = []
    try:
        for index, page in enumerate(document):
            capture, _crops, _decoded = worker._capture_page(page, index + 1, worker.DEFAULT_CAPS)
            captures.append(capture)
    finally:
        document.close()
    return captures


def _seed_pages() -> list[PageLines]:
    return [
        PageLines(page=capture.number, lines=capture.blocks, width=capture.width or None)
        for capture in _captures(SEED_PDF)
    ]


@lru_cache(maxsize=1)
def _seed_result() -> Any:
    """The seed segmented once, shared by the geometry tests (the PDF is immutable)."""
    return segment_document(
        _seed_pages(),
        normalise=worker.normalise,
        split_sentences=worker.split_sentences,
        parser_version=worker.PARSER_VERSION,
        splitter_version=worker.SPLITTER_VERSION,
        clock=_clock,
    )


def _make_pdf(tmp_path: Path, page_lines: Sequence[Sequence[str]]) -> Path:
    """A synthetic PDF: one page per sequence, one inserted text line per string."""
    pymupdf = pytest.importorskip("pymupdf")
    document = pymupdf.open()
    try:
        for lines in page_lines:
            page = document.new_page(width=612, height=792)
            for index, text in enumerate(lines):
                page.insert_text((72, 100 + 16 * index), text, fontsize=11)
        path = tmp_path / "paper.pdf"
        path.write_bytes(document.tobytes())
    finally:
        document.close()
    return path


def _declines(result: Any) -> dict[str, int]:
    return dict(result.evidence["page_records"][0]["declines"])


# --------------------------------------------------------------------------------------------
# Test 1 -- regroup, join, union bbox (design §3, §5, §6)
# --------------------------------------------------------------------------------------------


def test_words_at_one_baseline_regroup_and_two_rows_join_with_content_intact() -> None:
    """Mutation: refuse every pair (``_join_reason`` returns ``leading``) -> no join, box not union.

    DoD 5(i)'s material+value+unit content (``85 mAh g-1`` at ``0.1 degC``) must survive the
    join as one sentence, and the sentence's box must be the union of exactly the two row boxes.
    """
    first = (72.0, 100.0, 300.0, 112.0)
    second = (72.0, 114.0, 320.0, 126.0)
    result = _segment(
        [
            _line(0, "The electrode delivered a reversible capacity of", *first),
            _line(0, "85 mAh g−1 at 0.1 °C, which is high.", *second),
        ]
    )
    evidence = result.evidence
    assert evidence["joins"] == 1
    assert evidence["join_candidates"] == 1
    assert len(result.units) == 1
    unit = result.units[0]
    assert "85 mAh g−1 at 0.1 °C" in unit.text
    assert unit.bbox == (72.0, 100.0, 320.0, 126.0)
    assert unit.bbox == (
        min(first[0], second[0]),
        min(first[1], second[1]),
        max(first[2], second[2]),
        max(first[3], second[3]),
    )


# --------------------------------------------------------------------------------------------
# Test 2 -- false cross-column (design §4.2 membership, §5 T4)
# --------------------------------------------------------------------------------------------


def test_false_cross_column_is_refused_by_membership_and_by_t4() -> None:
    """Mutation A: strict ``cluster.x0 > hi`` -> the line at ``x0 == hi`` is not ``right``.

    Mutation B: delete the T4 x-overlap test -> the short-row/far-indent pair joins.

    Arm A pins design §4.2: classification is by cluster *membership*, so a line whose ``x0`` is
    exactly the band's right edge (1440639's float knife-edge) is ``right``, never ``ambiguous``.
    Arm B pins §5 T4 on a bandless page: two rows 10 pt apart horizontally but x-disjoint (the
    following row starts past the previous row's end) may not join even though ``gap_max`` permits
    the row break.
    """
    # Arm A: 1440639's measured geometry -- left text to 290.6, right column from 304.72.
    lines: list[SourceLine] = []
    for index in range(6):
        offset = 14 * index
        lines.append(
            _line(
                0,
                f"Left column sentence number {index} here",
                49.6,
                100 + offset,
                LEFT_COLUMN_END,
                112 + offset,
            )
        )
        # The last right-column line starts at the band edge exactly (the float knife-edge).
        start = RIGHT_COLUMN_START if index == 0 else RIGHT_COLUMN_START + 0.001 * index
        lines.append(
            _line(
                1,
                f"Right column sentence number {index} here",
                start,
                100 + offset,
                545.6,
                112 + offset,
            )
        )
    banded = _segment(lines)
    record = banded.evidence["page_records"][0]
    assert record["band_class"] == "banded"
    assert record["band"] == [LEFT_COLUMN_END, RIGHT_COLUMN_START]
    assert record["left_lines"] == 6
    assert record["right_lines"] == 6
    assert banded.evidence["joins"] == 0
    for unit in banded.units:
        # A left unit never reaches past the left cluster's edge; a right unit never starts left
        # of the band. A fused cross-column union would fail both branches.
        if unit.bbox[0] > 49.6:
            assert unit.bbox[0] >= RIGHT_COLUMN_START
        else:
            assert unit.bbox[2] <= LEFT_COLUMN_END
        assert not ("Left column" in unit.text and "Right column" in unit.text)

    # Arm B: T4 alone, on a bandless single-column page.
    pair = _segment(
        [
            _line(0, "The cell delivered a capacity of", 72.0, 100.0, 160.0, 112.0),
            _line(0, "whereas the control faded quickly", 170.0, 114.0, 300.0, 126.0),
        ]
    )
    assert pair.evidence["joins"] == 0
    assert _declines(pair)["crossband"] == 1


# --------------------------------------------------------------------------------------------
# Test 3 -- strict terminal (design §5 T6)
# --------------------------------------------------------------------------------------------


def test_a_row_ending_in_a_decimal_terminal_does_not_join() -> None:
    """Mutation: delete the T6 terminal check -> ``declines["terminal"]`` is 0 and the rows fuse.

    A row ending ``0.1C.`` or ``4.69 A.`` is a sentence end; the abbreviation list does not
    exempt a number, so both pairs decline as ``terminal``.
    """
    result = _segment(
        [
            _line(0, "The discharge rate was measured at 0.1C.", 72.0, 100.0, 320.0, 112.0),
            _line(0, "The next rate was 4.69 A.", 72.0, 114.0, 320.0, 126.0),
        ]
    )
    assert result.evidence["joins"] == 0
    assert _declines(result)["terminal"] == 1
    assert [unit.text for unit in result.units] == [
        "The discharge rate was measured at 0.1C.",
        "The next rate was 4.69 A.",
    ]


# --------------------------------------------------------------------------------------------
# Test 4 -- size (design §5 T3)
# --------------------------------------------------------------------------------------------


def test_a_title_and_body_in_one_block_do_not_join() -> None:
    """Mutation: delete T3 -> ``declines["size"]`` is 0 and the title joins its body."""
    result = _segment(
        [
            _line(
                0, "Zeta retention study of layered oxides", 72.0, 100.0, 400.0, 116.0, size=14.0
            ),
            _line(0, "The capacity was measured at 0.1 C.", 72.0, 118.0, 340.0, 128.0, size=9.0),
        ]
    )
    assert result.evidence["joins"] == 0
    assert _declines(result)["size"] == 1
    assert len(result.units) == 2


# --------------------------------------------------------------------------------------------
# Test 5 -- a table row is cells (design §3.2 arity, §9)
# --------------------------------------------------------------------------------------------


def test_a_table_row_is_cells_on_the_seed_and_a_single_baseline_member_row() -> None:
    """Mutation: remove the arity rule -> the seed's 8 pt cells fuse into one segment.

    The seed's p5 b1 and p6 b3/b16 sit on one baseline with every gap <= 13 pt, so only arity
    separates the cells. The member half reproduces 1440639 p9's measured 40.75-94.49 pt gaps:
    widening ``gap_max`` past them would fuse that row, so the cells are pinned individually.
    """
    result = _seed_result()
    pages = {page.page: page for page in _seed_pages()}
    for number, blocks in ((5, (1,)), (6, (3, 16))):
        line_boxes = {line.bbox for line in pages[number].lines}
        unit_boxes = {unit.bbox for unit in result.units if unit.page == number}
        # Every cell keeps its own box: no union across cells, no cell lost.
        assert unit_boxes == line_boxes
        for block in blocks:
            cells = [line for line in pages[number].lines if line.block == block]
            assert len(cells) >= 4
            assert {line.bbox for line in cells} <= unit_boxes
    # The arity path is the one that fired: one table-like row per single-baseline block.
    assert any(page["table_like_rows"] for page in result.evidence["page_records"])

    # The member half: one baseline, five cells, gaps 40.75/50.0/60.0/94.49 pt (design §9).
    starts = [(66.5, 97.01), (137.76, 168.0), (218.0, 250.0), (310.0, 340.0), (434.49, 470.0)]
    member_row = [
        _line(0, f"Cell{index}", x0, 100.0, x1, 112.0) for index, (x0, x1) in enumerate(starts)
    ]
    member = _segment(member_row)
    assert member.evidence["page_records"][0]["table_like_rows"] == 1
    assert len(member.units) == len(member_row)
    assert {unit.bbox for unit in member.units} == {line.bbox for line in member_row}


# --------------------------------------------------------------------------------------------
# Test 6 -- splitter idempotency (design §6.2)
# --------------------------------------------------------------------------------------------


def test_split_sentences_is_idempotent_over_every_emitted_unit() -> None:
    """Mutation: emit each piece unsplit (``for sentence in [text]``) -> units are not fixed points.

    Every emitted unit is already one sentence, so re-splitting it returns exactly itself. A
    cursor that drops or merges a sentence shows up as a unit the splitter breaks again.
    """
    result = _seed_result()
    assert len(result.units) == 597  # the frozen seed identity (design §10)
    offenders = [
        unit.text for unit in result.units if worker.split_sentences(unit.text) != [unit.text]
    ]
    assert offenders == []


# --------------------------------------------------------------------------------------------
# Test 7 -- captions (design §5 T10, §8)
# --------------------------------------------------------------------------------------------


def test_caption_anchors_never_join_and_a_continuation_stays_inside_its_block() -> None:
    """Mutation: delete the anchor test and the caption-block test -> both pairs join.

    Three rows at 7.0 pt in one caption block: pair 1 starts at the anchor (the anchor rule) and
    pair 2 is an ordinary continuation pair inside the block (the document-wide size class: body
    9.0, threshold 7.65, so 7.0 stays inside). The separate 9.0 pt body pair still joins.
    """
    result = _segment(
        [
            _line(1, "Figure 2. Rate capability measured", 72.0, 200.0, 300.0, 212.0, size=7.0),
            _line(1, "across five materials and rates", 72.0, 207.0, 300.0, 219.0, size=7.0),
            _line(1, "of charge and discharge.", 72.0, 214.0, 300.0, 226.0, size=7.0),
            _line(
                0, "The capacity retention of the sample was", 72.0, 100.0, 300.0, 112.0, size=9.0
            ),
            _line(0, "measured at 0.1 C after 100 cycles.", 72.0, 114.0, 300.0, 126.0, size=9.0),
            _line(
                2,
                "A second body paragraph adds character weight to the modal size.",
                72.0,
                140.0,
                400.0,
                152.0,
                size=9.0,
            ),
            _line(
                3,
                "Another body line with plenty of characters in it for weighting.",
                72.0,
                160.0,
                400.0,
                172.0,
                size=9.0,
            ),
        ]
    )
    evidence = result.evidence
    assert evidence["body_size"] == 9.0
    assert evidence["caption"]["rows"] == 3
    assert evidence["caption"]["anchors"] == 1
    assert evidence["caption"]["blocks"] == 1
    assert _declines(result)["caption"] == 2
    assert evidence["joins"] == 1  # the 9.0 pt prose pair still joins
    assert "The capacity retention of the sample was measured at 0.1 C after 100 cycles." in [
        unit.text for unit in result.units
    ]
    assert "across five materials and rates" in [unit.text for unit in result.units]


# --------------------------------------------------------------------------------------------
# Test 8 -- over-long run (design §5, §7.3 overlong)
# --------------------------------------------------------------------------------------------


def test_an_overlong_run_is_declined_with_exact_reconcatenation() -> None:
    """Mutation: delete the prospective-length guard -> one unit far over ``MAX_RUN_CHARS``.

    Both pieces are emitted separately, every character of the post-transform run text is still
    carried (sum of unit lengths equals the pieces), and the decline is recorded.
    """
    first = "word " + "alpha " * 480
    second = "and " + "beta " * 700
    first, second = first.strip(), second.strip()
    assert len(first) + len(second) > MAX_RUN_CHARS
    result = _segment(
        [
            _line(0, first, 72.0, 100.0, 550.0, 112.0),
            _line(0, second, 72.0, 114.0, 550.0, 126.0),
        ]
    )
    evidence = result.evidence
    assert _declines(result)["overlong"] == 1
    assert evidence["overlong"]["rejoin"] == [[1, 0, 0]]
    assert len(result.units) == 2
    assert sum(len(unit.text) for unit in result.units) == len(first) + len(second)
    assert all(len(unit.text) <= MAX_RUN_CHARS for unit in result.units)


# --------------------------------------------------------------------------------------------
# Test 9 -- the crash path (design §7.2, §7.4, §7.5)
# --------------------------------------------------------------------------------------------

_CHILD_CRASH = """
import json
import sys
import time
from pathlib import Path

from martes.obs import install_logging
from martes.obs.counters import m3_counter
from martes.parse import worker

work = Path(sys.argv[1])
pdf = work / "tiny.pdf"
pdf.write_bytes(b"%PDF-1.4 not a real pdf")
evidence = work / "evidence.json"

# The C-23 handler owns the process's log path: the crash line is admitted only through it.
install_logging(deployment="container")
caps = worker.DEFAULT_CAPS.model_copy(update={"pdf_bytes": 1})
reason = None
try:
    worker._parse_document_with_counts(
        pdf,
        publication_id="pub_" + "a" * 32,
        pdf_sha256="b" * 64,
        caps=caps,
        evidence_path=evidence,
    )
except worker.ParseFailure as failure:
    reason = failure.reason_code
    worker._log_resegment_failure(reason, time.monotonic())

admitted_total = m3_counter("log_record_invalid_count").total()

# The negative control: a raw class name is not the mapped literal, so the sink must refuse it.
from martes.obs.log import get_logger

before_raw = m3_counter("log_record_invalid_count").total()
get_logger("martes.parse.resegment").error(
    "parse_resegment_summary",
    duration_ms=1,
    reason_code="parser_crashed",
    error_type="RuntimeError",
)
raw_delta = m3_counter("log_record_invalid_count").total() - before_raw

(work / "result.json").write_text(
    json.dumps(
        {
            "reason": reason,
            "evidence": json.loads(evidence.read_text()),
            "admitted_invalid_total": admitted_total,
            "raw_delta": raw_delta,
        }
    )
)
"""


def _child_env() -> dict[str, str]:
    """A child environment with telemetry switches scrubbed and ``src`` importable."""
    scrubbed = ("LOGFIRE_", "OTEL_", "MARTES_")
    env = {key: value for key, value in os.environ.items() if not key.startswith(scrubbed)}
    env["PYTHONPATH"] = str(Path(martes.__file__).resolve().parents[1])
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _run_child(code: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - the test's own interpreter
        [sys.executable, "-c", textwrap.dedent(code), *arguments],
        env=_child_env(),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _stdout_records(completed: subprocess.CompletedProcess[str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line in completed.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            records.append(json.loads(line))
    return records


def test_the_crash_path_writes_failed_evidence_and_an_admitted_line(tmp_path: Path) -> None:
    """Mutation: log a real class name instead of the mapped ``ParseFailure`` -> counter increments.

    With the C-23 handler installed, a forced ``ParseFailure`` writes ``status="failed"`` evidence
    and one admitted error line (``log_record_invalid_count`` unchanged). The negative control --
    the same event with ``error_type="RuntimeError"`` -- is refused and re-emitted as the fixed
    fallback, which is why the mapped literal is load-bearing (design §7.2, §7.4).
    """
    completed = _run_child(_CHILD_CRASH, str(tmp_path))
    assert completed.returncode == 0, completed.stderr
    result = json.loads((tmp_path / "result.json").read_text(encoding="utf-8"))

    assert result["reason"] == "pdf_bytes_over_budget"
    assert result["evidence"]["schema"] == "martes.resegment/1"
    assert result["evidence"]["status"] == "failed"
    assert result["admitted_invalid_total"] == 0
    assert result["raw_delta"] == 1

    records = _stdout_records(completed)
    admitted = [record for record in records if record.get("event") == "parse_resegment_summary"]
    assert len(admitted) == 1
    assert admitted[0]["level"] == "error"
    assert admitted[0]["error_type"] == "ParseFailure"
    assert admitted[0]["reason_code"] == "pdf_bytes_over_budget"
    assert admitted[0]["schema"] == "martes.log/1"
    # The raw-class line was refused before it was written, not written with a bad type.
    assert not any(record.get("error_type") == "RuntimeError" for record in records)
    assert any(record.get("event") == "log_record_invalid" for record in records)


# --------------------------------------------------------------------------------------------
# Test 10 -- one body layout (design §6, worker.assemble_markdown)
# --------------------------------------------------------------------------------------------


def test_the_engine_assembly_is_byte_identical_on_a_resegmented_span_sequence() -> None:
    """Mutation: change the page marker or the line order in either assembler -> bytes differ."""
    result = _segment(
        [
            _line(0, "The electrode delivered a reversible capacity of", 72.0, 100.0, 300.0, 112.0),
            _line(0, "85 mAh g−1 at 0.1 °C, which is high.", 72.0, 114.0, 320.0, 126.0),
        ]
    )
    spans = [
        worker.Span(page=unit.page, bbox=unit.bbox, origin="text", text=unit.text)
        for unit in result.units
    ]
    markdown, offsets = worker.assemble_markdown(1, spans)
    body, body_offsets = assemble_body(1, {1: [span.text for span in spans]})
    assert body == markdown
    assert [offset.model_dump() for offset in body_offsets] == [
        offset.model_dump() for offset in offsets
    ]


# --------------------------------------------------------------------------------------------
# Test 11 -- determinism (design §2, §7.1)
# --------------------------------------------------------------------------------------------


def test_the_same_pdf_twice_yields_identical_sidecar_bytes_ids_and_evidence(
    tmp_path: Path,
) -> None:
    """Mutation: let a set or dict ordering reach the output -> the two runs differ."""
    path = _make_pdf(tmp_path, [["The capacity was 150 mAh/g.", "It held for 100 cycles."]])
    sidecars = []
    markdowns = []
    evidences = []
    for name in ("first", "second"):
        evidence_path = tmp_path / f"{name}.json"
        sidecar, markdown, _crops, _dropped, _visuals = worker._parse_document_with_counts(
            path,
            publication_id=PUBLICATION,
            pdf_sha256=worker._sha256_file(path),
            caps=worker.DEFAULT_CAPS,
            clock=_clock,
            evidence_path=evidence_path,
        )
        sidecars.append(sidecar.model_dump_json().encode("utf-8"))
        markdowns.append(markdown)
        evidences.append(evidence_path.read_bytes())
    assert sidecars[0] == sidecars[1]
    assert markdowns[0] == markdowns[1]
    assert evidences[0] == evidences[1]
    first = json.loads(evidences[0])
    assert first["tree_sha256"] is None


# --------------------------------------------------------------------------------------------
# Test 12 -- the per-page band record (design §4.1, §4.4, §4.5)
# --------------------------------------------------------------------------------------------


def test_the_page_records_carry_band_class_margin_and_cell_merge_candidates() -> None:
    """Mutation: make ``_bandless_class`` always return ``no_band_single_column`` -> the seed's
    p5/p6 assertion reds; deleting the margin or the candidate record reds the other assertions.

    The seed's prose pages attempt joins (``join_candidates > 0``) and make none; its table pages
    are ``no_band_no_join`` with the bandless null shape. The synthetic banded page records its
    edges and the gutter margin, and the synthetic single-column page produces a positive join.
    """
    result = _seed_result()
    records = {page["page"]: page for page in result.evidence["page_records"]}
    prose = (1, 2, 3, 4, 7, 8, 9, 10)
    for number in prose:
        assert records[number]["band_class"] == "no_band_single_column"
        assert records[number]["join_candidates"] > 0
        assert records[number]["joins"] == 0
    for number in (5, 6):
        record = records[number]
        assert record["band_class"] == "no_band_no_join"
        assert record["band"] is None
        assert record["clusters"] == []
        assert record["column_width"] is None
        assert record["join_candidates"] == 0
        assert record["joins"] == 0
    candidates = {tuple(item) for item in result.evidence["candidate_cell_merge"]["blocks"]}
    assert {(5, 1), (6, 3), (6, 16)} <= candidates
    assert result.evidence["candidate_cell_merge"]["count"] == len(
        result.evidence["candidate_cell_merge"]["blocks"]
    )

    # A banded page records both edges and the measured same-baseline gutter margin.
    banded_lines: list[SourceLine] = []
    for index in range(6):
        offset = 14 * index
        banded_lines.append(
            _line(
                0,
                f"Left column sentence number {index} here",
                49.6,
                100 + offset,
                LEFT_COLUMN_END,
                112 + offset,
            )
        )
        banded_lines.append(
            _line(
                1,
                f"Right column sentence number {index} here",
                RIGHT_COLUMN_START,
                100 + offset,
                545.6,
                112 + offset,
            )
        )
    banded = _segment(banded_lines).evidence["page_records"][0]
    assert banded["band_class"] == "banded"
    assert banded["band"] == [LEFT_COLUMN_END, RIGHT_COLUMN_START]
    assert banded["cross_gutter_margin"] == pytest.approx(RIGHT_COLUMN_START - LEFT_COLUMN_END)

    # The synthetic single-column witness: the band test does not fire and a join is attempted.
    single = _segment(
        [
            _line(0, "The electrode delivered a reversible capacity of", 72.0, 100.0, 300.0, 112.0),
            _line(0, "85 mAh g−1 at 0.1 °C, which is high.", 72.0, 114.0, 320.0, 126.0),
        ]
    )
    assert single.evidence["page_records"][0]["band_class"] == "no_band_single_column"
    assert single.evidence["joins"] == 1


# --------------------------------------------------------------------------------------------
# Test 13 -- version stamps (design §11, interop condition 4)
# --------------------------------------------------------------------------------------------


def test_the_host_tree_entrypoint_emits_both_new_stamps(tmp_path: Path) -> None:
    """Mutation: revert either constant -> the emitted record carries the old stamp."""
    assert worker.PARSER_VERSION == "pymupdf-2.2+m3.3"
    assert worker.SPLITTER_VERSION == "martes.split/2"
    path = _make_pdf(tmp_path, [["The capacity was 150 mAh/g."]])
    evidence_path = tmp_path / "evidence.json"
    sidecar, _markdown, _crops, _dropped, _visuals = worker._parse_document_with_counts(
        path,
        publication_id=PUBLICATION,
        pdf_sha256=worker._sha256_file(path),
        caps=worker.DEFAULT_CAPS,
        clock=_clock,
        evidence_path=evidence_path,
        tree_sha256="c" * 64,
        tree_files=42,
    )
    assert sidecar.parser_version == "pymupdf-2.2+m3.3"
    assert sidecar.splitter_version == "martes.split/2"
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert evidence["parser_version"] == "pymupdf-2.2+m3.3"
    assert evidence["splitter_version"] == "martes.split/2"
    assert evidence["tree_sha256"] == "c" * 64
    assert evidence["tree_files"] == 42


# --------------------------------------------------------------------------------------------
# Test 14 -- the title/abstract control reads raw line order
# --------------------------------------------------------------------------------------------


def test_the_title_and_abstract_control_reads_capture_lines_in_raw_order(tmp_path: Path) -> None:
    """Mutation: sort ``capture.lines`` before the control -> the title becomes another line.

    The first inserted line is ``Zeta ...``; an alphabetically earlier line sits beneath it, so a
    sort would pick that line and the pinned title hash would move.
    """
    title = "Zeta retention of layered oxides"
    abstract = "We measured capacity at 0.1 C."
    path = _make_pdf(
        tmp_path,
        [[title, "Abstract", abstract, "1. Introduction", "Body text follows here."]],
    )
    captures = _captures(path)
    assert captures[0].lines[0][0] == title
    sidecar, _markdown, _crops, _dropped, _visuals = worker._parse_document_with_counts(
        path,
        publication_id=PUBLICATION,
        pdf_sha256=worker._sha256_file(path),
        caps=worker.DEFAULT_CAPS,
        clock=_clock,
    )
    assert (
        sidecar.title_sha256 == hashlib.sha256(worker.normalise(title).encode("utf-8")).hexdigest()
    )
    assert (
        sidecar.abstract_sha256
        == hashlib.sha256(worker.normalise(abstract).encode("utf-8")).hexdigest()
    )


# --------------------------------------------------------------------------------------------
# Test 15 -- the 7a C17 controls survive the joined model
# --------------------------------------------------------------------------------------------

# G1 amendment 7a, C17: the line-per-sentence tests named by the amendment. None may be deleted
# or skipped; each still pins a fact the joined model must not move.
C17_TESTS: tuple[tuple[str, str], ...] = (
    ("tests/unit/parse/test_worker_pure.py", "test_span_id_is_recomputable_and_shaped_like_an_id"),
    (
        "tests/unit/parse/test_worker_pure.py",
        "test_assemble_markdown_has_one_marker_per_page_and_one_sentence_per_line",
    ),
    (
        "tests/unit/parse/test_worker_pure.py",
        "test_build_sidecar_validates_and_matches_the_markdown",
    ),
    (
        "tests/unit/parse/test_worker_dedupe.py",
        "test_make_spans_collapses_a_line_split_twice",
    ),
    (
        "tests/unit/parse/test_worker_dedupe.py",
        "test_make_spans_keeps_a_repeated_sentence_at_a_different_bbox",
    ),
    ("tests/unit/parse/test_worker_dedupe.py", "test_span_id_is_byte_stable"),
    (
        "tests/unit/markdown/test_canonical.py",
        "test_the_engine_assembly_is_byte_identical_to_the_parsers",
    ),
    (
        "tests/unit/extraction/test_passages.py",
        "test_the_body_and_sidecar_pair_one_sentence_to_one_span",
    ),
    ("tests/unit/extraction/test_passages.py", "test_a_body_that_lost_a_sentence_is_refused"),
    ("tests/unit/claims/test_sentences.py", "test_candidates_carry_their_page_hash_and_span"),
    (
        "tests/unit/claims/test_sentences.py",
        "test_context_is_the_preceding_sentences_on_the_same_page",
    ),
    ("tests/unit/claims/test_sentences.py", "test_context_is_bounded"),
    (
        "tests/unit/claims/test_sentences.py",
        "test_a_line_holding_two_sentences_splits_into_two_units",
    ),
    (
        "tests/unit/claims/test_claim_stage.py",
        "test_a_re_run_on_the_same_outputs_yields_the_same_claim_ids",
    ),
)


def _is_skipped(source: str, name: str) -> bool:
    """Whether the named test function carries a skip marker in its decorator block."""
    match = re.search(rf"^def {re.escape(name)}\(", source, re.MULTILINE)
    if match is None:
        return True  # absent is the same failure: the control was not kept
    block_start = source.rfind("\n\n", 0, match.start())
    decorators = source[block_start + 2 : match.start()]
    return "skip" in decorators


def test_the_c17_line_per_sentence_controls_are_revised_not_deleted() -> None:
    """Mutation: delete or skip any named C17 test -> this control reds.

    The joined model keeps one sentence per span and one span per sentence; the C17 tests pin
    exactly that fact downstream of the splitter, so they are revised, never removed.
    """
    repo_martes = TESTS_DIR.parent
    for relative, name in C17_TESTS:
        path = repo_martes / relative
        assert path.is_file(), relative
        source = path.read_text(encoding="utf-8")
        assert f"def {name}(" in source, f"{relative}: {name} was deleted"
        assert not _is_skipped(source, name), f"{relative}: {name} is skipped"

    # The joined-model invariant those controls pin, asserted on a resegmented unit.
    result = _segment(
        [
            _line(0, "The electrode delivered a reversible capacity of", 72.0, 100.0, 300.0, 112.0),
            _line(0, "85 mAh g−1 at 0.1 °C, which is high.", 72.0, 114.0, 320.0, 126.0),
        ]
    )
    spans = worker.make_spans(
        PUBLICATION,
        1,
        [(unit.text, unit.bbox, "text") for unit in result.units],
    )
    assert len(spans) == len(result.units)
    assert [span.text for span in spans] == [unit.text for unit in result.units]
    assert all(len(worker.split_sentences(span.text)) == 1 for span in spans)


# --------------------------------------------------------------------------------------------
# Test 16 -- the SDK-free seam (design §7.6)
# --------------------------------------------------------------------------------------------

_CHILD_SEAM = """
import sys


class _BlockOpenTelemetry:
    \"\"\"Refuse every OpenTelemetry import, so an eager SDK import fails loudly.\"\"\"

    def find_spec(self, name, path=None, target=None):
        if name == "opentelemetry" or name.startswith("opentelemetry."):
            raise ImportError("opentelemetry is blocked by the seam test")
        return None


sys.meta_path.insert(0, _BlockOpenTelemetry())

import martes.obs.counters  # noqa: E402
import martes.obs.log  # noqa: E402
import martes.parse.resegment  # noqa: E402

assert "opentelemetry" not in sys.modules, "the obs package imported the SDK eagerly"
assert "martes.obs.spans" not in sys.modules, "the obs package imported the span helper eagerly"
print("seam-ok")
"""


def test_the_obs_seam_imports_with_opentelemetry_blocked() -> None:
    """Mutation: make ``obs/__init__.py`` import ``spans`` at module import -> the child fails.

    The parse lane has no SDK: ``import martes.obs.counters`` and ``martes.obs.log`` must succeed
    with ``opentelemetry`` absent (design §7.6, test 16).
    """
    completed = _run_child(_CHILD_SEAM)
    assert completed.returncode == 0, completed.stderr
    assert "seam-ok" in completed.stdout
