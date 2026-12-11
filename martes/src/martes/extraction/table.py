"""The one table-scope derivation: a cell's column header and row label from persisted bbox.

The extraction and claims lanes both read a value's *table scope* so a cell whose property lives in
its column header, and whose material lives in its row label, is not dropped for stating neither in
its own sentence (V14r). This module is the **single** derivation both lanes consume (one
derivation site, one predicate site):

* :func:`geometric_participation` — the pinned, ``origin``-blind predicate deciding whether a span
  can be a table candidate at all;
* :func:`derive_table_geometry` — called once per publication per lane, mapping a participating
  span's id to the same-column rows above it and the label to its left;
* :func:`resolve_table_scope` — the only place the "nearest declaring header" and "nearest left
  label" selection rules live, evaluated per **item** (the row side is item-aware).

Geometry is read from the persisted ``martes.parse/1`` bbox only: ``origin`` is never read (no
producer emits ``origin="table"``; the sidecar is ``text`` on every span) and no sentence text is
interpreted here beyond the caller-supplied ``declares`` / ``material_check`` callables. The
material check stays the consumer's **existing** one (limb 5c in extraction); this module
introduces no tokeniser, lexicon or new material test.

Coordinates are PDF points from ``ParseSpan.bbox = [x0, y0, x1, y1]``; ``y`` increases downward,
so "above" is a smaller ``y``. The constants below are the ``V14r-S2``-pinned values and must not
drift.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from martes.contracts.parse import Parse, ParseSpan
from martes.extraction.passages import Sentence

__all__ = [
    "AMBIGUOUS_HEADER",
    "AMBIGUOUS_ROW_LABEL",
    "LEFT_TOLERANCE_POINTS",
    "LINE_HEIGHT_FACTOR",
    "MAX_HEADER_ROWS_ABOVE",
    "NO_HEADER_ABOVE",
    "NO_ROW_LABEL",
    "NO_SCOPE",
    "TableGeometry",
    "TableScope",
    "X_COLUMN_TOLERANCE_POINTS",
    "Y_BASELINE_TOLERANCE_POINTS",
    "Y_ROW_TOLERANCE_POINTS",
    "derive_table_geometry",
    "geometric_participation",
    "resolve_table_scope",
    "row_scope_text",
]

# --- pinned constants (V14r-S2 §1.1; do not change silently) -----------------------------------
LINE_HEIGHT_FACTOR: Final = 1.5  # single-line ceiling: height <= factor * page line height
Y_BASELINE_TOLERANCE_POINTS: Final = 4.0  # max |dy0| of a baseline-aligned row sibling
X_COLUMN_TOLERANCE_POINTS: Final = 1.0  # min x-overlap for "same column"
MAX_HEADER_ROWS_ABOVE: Final = 3  # depth of the declaring header block (see derive_table_geometry)
Y_ROW_TOLERANCE_POINTS: Final = 1.0  # min y-overlap for "same row" (row-label side)
LEFT_TOLERANCE_POINTS: Final = 1.0  # above/left slack

# --- closed resolution codes (V14r-S2 §1.5; no other string may appear) -------------------------
NO_HEADER_ABOVE: Final = "no_header_above"
AMBIGUOUS_HEADER: Final = "ambiguous_header"
NO_ROW_LABEL: Final = "no_row_label"
AMBIGUOUS_ROW_LABEL: Final = "ambiguous_row_label"
NO_SCOPE: Final = "no_scope"


@dataclass(frozen=True)
class TableGeometry:
    """One participating span's table geometry; ``row_code is None`` means its (3a) label resolved.

    ``header_rows`` are the same-column rows above the cell, clustered into bands and ordered
    nearest-first. ``row_label`` is the nearest left label in the same row (``None`` when the row
    side does not resolve under the row-label route). The row side's sentence route (3b) is
    evaluated per item by :func:`resolve_table_scope`, so it is not part of this span-level record.
    """

    header_rows: tuple[tuple[Sentence, ...], ...]
    row_label: Sentence | None
    row_code: str | None


@dataclass(frozen=True)
class TableScope:
    """One item's resolved scope: the header it is under and the label to its left, or closed codes.

    ``header_code is None`` and ``row_code is None`` together mean the span is a table cell for
    this item; either code names the fail-closed cause on that side. ``row_code is None`` covers
    **both** routes (3a row label and 3b sentence), so ``row_label`` is ``None`` on the (3b) route.
    """

    column_header: Sentence | None
    row_label: Sentence | None
    header_code: str | None
    row_code: str | None


def derive_table_geometry(
    sentences: Sequence[Sentence],
    sidecar: Parse,
    *,
    participates: Callable[[Sentence, ParseSpan], bool] | None = None,
) -> Mapping[str, TableGeometry]:
    """One publication's table geometry, keyed by ``Sentence.span_id``; absent = no table scope.

    ``sentences`` must be the publication's **full** paired list (every sidecar span), because
    header and row-label candidates are drawn from it — not only the cells that will read the map.
    A span outside the map does not participate geometrically, so the consumer keeps today's
    cited-sentence-only behaviour for it. ``participates`` defaults to
    :func:`geometric_participation` over the span's page: the page's span set and its lower-median
    line height are precomputed here, so the pinned predicate is called from exactly one place.

    **``MAX_HEADER_ROWS_ABOVE`` semantics (V14r-S2 §1.1, load-bearing).** The constant bounds the
    *declaring header block* (at most three contiguous bands), **not** a scan cap on the bands above
    the cell. The same-column bands are walked nearest-first to the first declaring band, even when
    more than three data rows sit above the cell; a literal three-band scan reproduces only three of
    the seven measured pre-fix members and is the reading this module must not implement.
    """
    spans_by_page: dict[int, list[ParseSpan]] = {}
    span_by_id: dict[str, ParseSpan] = {}
    for span in sidecar.spans:
        spans_by_page.setdefault(span.page, []).append(span)
        span_by_id[span.span_id] = span
    line_heights = {page: _line_height(spans) for page, spans in spans_by_page.items()}
    sentence_by_span = {sentence.span_id: sentence for sentence in sentences}

    participating: dict[str, bool] = {}
    for page, spans in spans_by_page.items():
        for span in spans:
            if participates is None:
                participating[span.span_id] = geometric_participation(
                    span, spans, line_heights[page]
                )
            else:
                sentence = sentence_by_span.get(span.span_id)
                participating[span.span_id] = sentence is not None and participates(sentence, span)

    geometry: dict[str, TableGeometry] = {}
    for sentence in sentences:
        cell_span = span_by_id.get(sentence.span_id)
        if cell_span is None or not participating.get(cell_span.span_id, False):
            continue
        geometry[sentence.span_id] = _geometry_for(
            cell_span, spans_by_page[cell_span.page], participating, sentence_by_span
        )
    return geometry


def geometric_participation(
    span: ParseSpan, page_spans: Sequence[ParseSpan], line_height: float
) -> bool:
    """The pinned participation predicate (``origin`` is never read).

    (a) the span is single-line; (b) a baseline-aligned sibling sits in a different column; and
    (c) a column sibling sits in a different row. Candidates are evaluated on (a)-(c) alone; the
    header/row resolution rules govern *cell admission*, not candidate eligibility.
    """
    if _height(span) > LINE_HEIGHT_FACTOR * line_height:
        return False
    row_sibling = any(
        other.span_id != span.span_id
        and abs(other.bbox[1] - span.bbox[1]) <= Y_BASELINE_TOLERANCE_POINTS
        and _x_overlap(span, other) < X_COLUMN_TOLERANCE_POINTS
        for other in page_spans
    )
    if not row_sibling:
        return False
    return any(
        other.span_id != span.span_id
        and _x_overlap(span, other) >= X_COLUMN_TOLERANCE_POINTS
        and abs(other.bbox[1] - span.bbox[1]) >= line_height
        for other in page_spans
    )


def resolve_table_scope(
    geometry: TableGeometry,
    *,
    declares: Callable[[str], bool],
    material_check: Callable[[], bool] | None,
) -> TableScope:
    """Resolve one item's header and row side; the only place the selection rules live.

    ``declares`` receives a candidate sentence's text and returns whether it declares the item's
    property (the caller binds ``surface_verdict(property_id, text).matches``). ``material_check``
    is the item-aware sentence route (3b), a zero-argument predicate the caller binds to the cited
    sentence and the item's **non-empty** material mention using the lane's existing material
    check; ``None`` when the item carries no non-empty mention. The vacuity pin (an absent material
    is not "stated") is the caller's: it must pass ``None`` rather than an always-true callable.
    """
    column_header: Sentence | None = None
    header_code: str | None = NO_HEADER_ABOVE
    for band in geometry.header_rows:
        accepting = [candidate for candidate in band if declares(candidate.text)]
        if not accepting:
            continue
        if len(accepting) == 1:
            column_header = accepting[0]
            header_code = None
        else:
            header_code = AMBIGUOUS_HEADER
        break

    if geometry.row_label is not None:
        row_label: Sentence | None = geometry.row_label
        row_code: str | None = None
    elif material_check is not None and material_check():
        row_label = None
        row_code = None
    else:
        row_label = None
        row_code = geometry.row_code if geometry.row_code is not None else NO_ROW_LABEL

    return TableScope(
        column_header=column_header,
        row_label=row_label,
        header_code=header_code,
        row_code=row_code,
    )


def row_scope_text(scope: TableScope | None) -> str | None:
    """The cell's own resolved row-label sentence text, or ``None`` (V14t).

    This is the one admission rule for the row-label operand the material and condition checks
    read: the text is supplied only when the row side resolved by its **own label** (3a) —
    ``row_code is None`` and ``row_label is not None``. The 3b sentence route also yields
    ``row_code is None`` but carries ``row_label is None``, and an unresolved row side carries a
    code; neither contributes a second text. The **header side is never read here**, so a cell
    whose column header fails to resolve still reads its own row label.
    """
    if scope is None or scope.row_code is not None or scope.row_label is None:
        return None
    return scope.row_label.text


def _geometry_for(
    cell: ParseSpan,
    page_spans: Sequence[ParseSpan],
    participating: Mapping[str, bool],
    sentence_by_span: Mapping[str, Sentence],
) -> TableGeometry:
    header_rows = _header_rows(cell, page_spans, participating, sentence_by_span)
    row_label, row_code = _row_resolution(cell, page_spans, participating, sentence_by_span)
    return TableGeometry(header_rows=header_rows, row_label=row_label, row_code=row_code)


def _header_rows(
    cell: ParseSpan,
    page_spans: Sequence[ParseSpan],
    participating: Mapping[str, bool],
    sentence_by_span: Mapping[str, Sentence],
) -> tuple[tuple[Sentence, ...], ...]:
    """Same-column participating spans above the cell, clustered into bands, nearest first."""
    candidates = [
        span
        for span in page_spans
        if span.span_id != cell.span_id
        and participating.get(span.span_id, False)
        and span.span_id in sentence_by_span
        and _x_overlap(cell, span) >= X_COLUMN_TOLERANCE_POINTS
        and span.bbox[3] <= cell.bbox[1] + LEFT_TOLERANCE_POINTS
    ]
    candidates.sort(key=lambda span: (span.bbox[1], span.bbox[3]))
    bands: list[list[ParseSpan]] = []
    for span in candidates:
        for band in bands:
            y0 = min(member.bbox[1] for member in band)
            y1 = max(member.bbox[3] for member in band)
            if min(y1, span.bbox[3]) - max(y0, span.bbox[1]) >= Y_ROW_TOLERANCE_POINTS:
                band.append(span)
                break
        else:
            bands.append([span])
    bands.sort(key=lambda band: max(member.bbox[3] for member in band), reverse=True)
    return tuple(tuple(sentence_by_span[member.span_id] for member in band) for band in bands)


def _row_resolution(
    cell: ParseSpan,
    page_spans: Sequence[ParseSpan],
    participating: Mapping[str, bool],
    sentence_by_span: Mapping[str, Sentence],
) -> tuple[Sentence | None, str | None]:
    """The nearest left label in the same row; fail-closed on none or ambiguity."""
    candidates = [
        span
        for span in page_spans
        if span.span_id != cell.span_id
        and participating.get(span.span_id, False)
        and span.span_id in sentence_by_span
        and _y_overlap(cell, span) >= Y_ROW_TOLERANCE_POINTS
        and span.bbox[2] <= cell.bbox[0] + LEFT_TOLERANCE_POINTS
    ]
    if not candidates:
        return None, NO_ROW_LABEL
    nearest = max(span.bbox[2] for span in candidates)
    tied = [span for span in candidates if span.bbox[2] >= nearest - LEFT_TOLERANCE_POINTS]
    if len(tied) == 1:
        return sentence_by_span[tied[0].span_id], None
    return None, AMBIGUOUS_ROW_LABEL


def _height(span: ParseSpan) -> float:
    return span.bbox[3] - span.bbox[1]


def _x_overlap(left: ParseSpan, right: ParseSpan) -> float:
    return min(left.bbox[2], right.bbox[2]) - max(left.bbox[0], right.bbox[0])


def _y_overlap(upper: ParseSpan, lower: ParseSpan) -> float:
    return min(upper.bbox[3], lower.bbox[3]) - max(upper.bbox[1], lower.bbox[1])


def _line_height(spans: Sequence[ParseSpan]) -> float:
    """The page's single-line height: the lower median of its span heights."""
    heights = sorted(_height(span) for span in spans)
    return heights[(len(heights) - 1) // 2]
