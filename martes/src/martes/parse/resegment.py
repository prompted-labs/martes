"""Sentence re-segmentation: visual rows first, then joins, then the unchanged splitter.

This module is the pure core of the parse-lane fix (the design record
``panel/g2a_resegmentation/round7_proposal.md`` §2-§9): it takes the text lines the PDF layer
extracted for each page, rebuilds the page's *visual rows* (words sharing a baseline), joins
consecutive row segments **within one paragraph/column block** under the seven join tests, and
returns one unit per sentence whose ``bbox`` is the union of exactly the segment boxes its text
came from. It runs *above* the unchanged :func:`martes.parse.worker.split_sentences`; it never
splits a sentence itself and it never rewrites the splitter.

What this module is not. It performs no I/O, makes no network call, has no model and imports no
PDF library — the PDF layer lives in :mod:`martes.parse.worker`. It imports only the standard
library so that importing it with ``opentelemetry`` absent is safe (design §7.6, test 16). The
lane's counters and its one summary log line are reached through **function-local** imports of
``martes.obs.counters`` / ``martes.obs.log``, never at module import, because the ``obs`` package
is made lazy for ``spans`` by the observability step. ``normalise`` and ``split_sentences`` are
injected by the caller for the same reason: the worker owns them and this module must not import
the worker back (that would be a cycle once the worker imports this module).

Determinism. Every set is sorted before it reaches the output, clusters are ordered by left edge,
blocks by index, sides ``left`` then ``right``, rows by baseline, and segments by ``x0``. The one
time-varying field is ``duration_ms``; :func:`segment_document` takes a ``clock`` callable (the
repo's testable-clock convention, ``worker.parse_document``) so a fixed clock gives byte-identical
evidence and units for the same input.

No paper text reaches a log line or an evidence field: evidence carries counts, geometry, integer
locators and SHA-256 digests only.

Join tests (design §5, in this order so the reason code is unambiguous): T1 leading, T2 writing
mode, T3 size, T4 x-overlap, T6 terminal, T7 tokens, T9 continuation (with ``heading`` and
``list_marker``), T10 caption. The C10 both-column block supplement is a structural guard
evaluated first; the run-length guard (``overlong``) is evaluated last, once all pairwise tests
pass. T8 stays removed (design §18).
"""

from __future__ import annotations

import hashlib
import math
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal

__all__ = [
    "ABBREVIATIONS",
    "CAPTION_PATTERN",
    "DECLINE_REASONS",
    "EmittedUnit",
    "PageLines",
    "ResegmentResult",
    "SourceLine",
    "failed_evidence",
    "segment_document",
    "union_bbox",
]

Bbox = tuple[float, float, float, float]
Side = Literal["left", "right", "single"]

SCHEMA_ID: Final = "martes.resegment/1"

# --- geometry and join thresholds (design §3-§5, §8) -----------------------------------------

GAP_MAX: Final = 13.0  # design §3.5: split a row where x0(next) - x1(prev) exceeds this
CLUSTER_TOLERANCE: Final = 2.0  # design §4.1: x0 values within this form one cluster
MIN_CLUSTER_MEMBERS: Final = 5  # design §4.1: only clusters with >=5 members are kept
MIN_BAND_GAP: Final = 10.0  # design §4.1: max(10 pt, 0.02 * page width)
BAND_GAP_FRACTION: Final = 0.02
COVERAGE_MAX: Final = 0.35  # design §4.1: the band is rejected above this ambiguous share

LEADING_MIN: Final = 0.80  # design §5 T1
LEADING_MAX: Final = 1.75
SIZE_TOLERANCE: Final = 0.6  # design §5 T3, in points
ROW_TOLERANCE_MIN: Final = 1.0  # design §3.4: max(1.0 pt, 0.25 * size)
ROW_TOLERANCE_FACTOR: Final = 0.25
BODY_SIZE_FACTOR: Final = 0.85  # design §8(b): caption lines are <= 0.85 * body size

MAX_RUN_CHARS: Final = 4000  # design §7.3: a run longer than this declines as ``overlong``
RIGHT_COLUMN_X0: Final = 304.0  # design §4.6 / delta 1: the strict right predicate
SUPPLEMENT_MIN_RIGHT_LINES: Final = 10  # delta 1: the supplement is active at >=10 such lines
SHORT_ROW_FILL: Final = 0.5  # observability only; see ``_emit_rows``/``join_after_short_row``

TERMINAL_CHARS: Final = ".!?"
CONTINUATION_ENDS: Final = ",;:-–—"
CONTINUATION_STARTS: Final = "([{'\"-–—"
SOFT_HYPHEN: Final = "­"

# The closed decline vocabulary (design §7.3). ``missing_geometry`` is deliberately absent: it
# increments ``ambiguous_lines`` and is never a join decline.
DECLINE_REASONS: Final[tuple[str, ...]] = (
    "terminal",
    "leading",
    "writing_mode",
    "size",
    "crossband",
    "tokens",
    "continuation",
    "heading",
    "list_marker",
    "caption",
    "overlong",
    "nonmonotonic",
)

# The worker's abbreviation set, promoted here so the join test and the splitter cannot disagree
# (design §12: the worker re-exports these names after integration).
ABBREVIATIONS: Final = frozenset(
    {
        "al", "approx", "ca", "cf", "e.g", "eq", "eqs", "et", "fig", "figs", "i.e", "no",
        "nos", "p", "pp", "ref", "refs", "sec", "suppl", "tab", "vol", "vs",
    }
)  # fmt: skip

# D2's caption predicate, line-start anchored (design §8). The canonical copy lives in
# ``markdown/crops.py``, which imports this package and so cannot be imported here without a
# cycle; the two definitions must stay identical, and the caption-set digest is what proves
# a run's captions are unchanged.
CAPTION_PATTERN: Final = re.compile(
    r"^(?:figure|fig\.?|table)\s*(?P<number>[0-9]+)(?![0-9])", re.IGNORECASE
)
_SECTION_HEADING: Final = re.compile(
    r"^(?:\d+\.?\s*)?(?:introduction|methods?|materials? and methods?|results?|discussion|"
    r"conclusions?|references|acknowledg|appendix|supplementary)\b",
    re.IGNORECASE,
)
_LIST_MARKER: Final = re.compile(r"^(?:\(?(?:\d{1,2}|[a-zA-Z])[.)]\s|[•·▪◦‣∙*]\s|[-–—]\s)")


# --- public data types ------------------------------------------------------------------------


@dataclass(frozen=True)
class SourceLine:
    """One text line as the PDF layer extracted it (design §3.1).

    ``size``, ``baseline`` and ``wmode`` are the PDF span's font size, baseline origin and
    writing mode. A line missing any of them (or without a positive-area ``bbox``) is
    ``ambiguous`` under ``missing_geometry``: it is never defaulted into a join. A line that has
    a box but is missing one of the other three is still emitted (text is never dropped); a line
    with no box cannot be emitted at all and is counted only. The worker's extraction path always
    supplies a box (it falls back to the block box), so in the lane this branch is defensive.
    """

    block: int
    text: str
    bbox: Bbox | None = None
    size: float | None = None
    baseline: float | None = None
    wmode: int | None = None


@dataclass(frozen=True)
class PageLines:
    """One page's lines plus its width in PDF points (``None`` when the caller has no width)."""

    page: int
    lines: Sequence[SourceLine] = ()
    width: float | None = None


@dataclass(frozen=True)
class EmittedUnit:
    """One sentence: its page, the union box of the segments its text came from, and the text."""

    page: int
    bbox: Bbox
    text: str
    origin: str = "text"


@dataclass(frozen=True)
class ResegmentResult:
    """The units in emission order plus the ``martes.resegment/1`` evidence document."""

    units: Sequence[EmittedUnit]
    evidence: dict[str, Any]


# --- internal data types ----------------------------------------------------------------------


@dataclass(frozen=True)
class _Line:
    """A geometry-complete line: the only kind that can be classified, grouped or joined."""

    index: int  # 0-based position in the page's input order
    block: int
    text: str
    bbox: Bbox
    size: float
    baseline: float
    wmode: int

    @property
    def x0(self) -> float:
        return self.bbox[0]

    @property
    def x1(self) -> float:
        return self.bbox[2]


@dataclass(frozen=True)
class _Cluster:
    """One x0 cluster: its left edge, its member line positions and its rightmost text edge."""

    x0: float
    members: tuple[int, ...]
    max_x1: float

    @property
    def count(self) -> int:
        return len(self.members)


@dataclass(frozen=True)
class _Segment:
    """One visual-row segment: consecutive words on one baseline, between gap splits."""

    page: int
    block: int
    side: Side
    row: int
    lines: tuple[_Line, ...]
    text: str
    bbox: Bbox
    baseline: float
    size: float
    is_anchor: bool
    in_caption_block: bool

    @property
    def x0(self) -> float:
        return self.bbox[0]

    @property
    def x1(self) -> float:
        return self.bbox[2]

    @property
    def tokens(self) -> int:
        return len(self.text.split())


@dataclass
class _Piece:
    """One run piece: the segment it came from, its post-transform text and its separator."""

    text: str
    segment: _Segment
    separator: str = ""


@dataclass
class _PageState:
    """The per-page counters the evidence document records."""

    page: int
    band_class: str
    clusters: list[list[float]] = field(default_factory=list)
    band: list[float] | None = None
    left_lines: int = 0
    right_lines: int = 0
    ambiguous_lines: int = 0
    column_width: float | None = None
    cross_gutter_margin: float | None = None
    rows: int = 0
    segments: int = 0
    spans: int = 0
    joins: int = 0
    join_candidates: int = 0
    table_like_rows: int = 0
    wide_gap_splits: list[list[int]] = field(default_factory=list)
    declines: dict[str, int] = field(
        default_factory=lambda: {reason: 0 for reason in DECLINE_REASONS}
    )
    units: list[EmittedUnit] = field(default_factory=list)
    caption_rows: int = 0
    caption_anchors: int = 0
    caption_blocks: int = 0
    caption_anchor_ids: list[str] = field(default_factory=list)
    caption_pairs: list[str] = field(default_factory=list)
    join_gaps: list[float] = field(default_factory=list)
    join_after_short_row: list[list[int]] = field(default_factory=list)
    cell_merge_blocks: list[list[int]] = field(default_factory=list)
    overlong_rejoin: list[list[int]] = field(default_factory=list)
    overlong_line: int = 0
    overlong_covered: int = 0
    duration_ms: int = 0


# --- small pure helpers -----------------------------------------------------------------------


def union_bbox(boxes: Sequence[Bbox]) -> Bbox:
    """The smallest box containing every box (design §6.2; the worker re-exports this)."""
    if not boxes:
        return (0.0, 0.0, 0.0, 0.0)
    return (
        min(box[0] for box in boxes),
        min(box[1] for box in boxes),
        max(box[2] for box in boxes),
        max(box[3] for box in boxes),
    )


def _valid_bbox(value: object) -> Bbox | None:
    """A positive-area four-tuple, or ``None`` (the missing-geometry branch)."""
    if not isinstance(value, tuple | list) or len(value) != 4:
        return None
    try:
        x0, y0, x1, y1 = (float(part) for part in value)
    except (TypeError, ValueError):
        return None
    if not (x0 < x1 and y0 < y1):
        return None
    return (x0, y0, x1, y1)


def _percentile(values: Sequence[float], fraction: float) -> float:
    """A linearly interpolated percentile over ``values`` (0.0 for an empty sequence)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * fraction
    low = int(math.floor(rank))
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


def _digest(ids: Sequence[str]) -> str:
    """SHA-256 over sorted ids joined by newlines; never text (design §7.1)."""
    return hashlib.sha256("\n".join(sorted(ids)).encode("utf-8")).hexdigest()


# --- clustering, band and classification (design §4) ------------------------------------------


def _cluster(lines: Sequence[_Line]) -> list[_Cluster]:
    """Group lines into single-linkage ``x0`` clusters at ``CLUSTER_TOLERANCE``.

    The cluster's ``max_x1`` is the right edge of its members' **boxes**, not of their left
    edges: the band gap is measured from ``C0``'s text extent (design §4.1), so a table's first
    cell column cannot masquerade as a page margin.
    """
    order = sorted(range(len(lines)), key=lambda position: (lines[position].x0, position))
    clusters: list[_Cluster] = []
    members: list[int] = []
    previous: float | None = None
    for position in order:
        value = lines[position].x0
        if previous is not None and value - previous > CLUSTER_TOLERANCE:
            clusters.append(_finish_cluster(lines, members))
            members = []
        members.append(position)
        previous = value
    if members:
        clusters.append(_finish_cluster(lines, members))
    return clusters


def _finish_cluster(lines: Sequence[_Line], members: list[int]) -> _Cluster:
    return _Cluster(
        x0=min(lines[position].x0 for position in members),
        members=tuple(members),
        max_x1=max(lines[position].x1 for position in members),
    )


def _detect_band(
    kept: Sequence[_Cluster], lines: Sequence[_Line], width: float | None
) -> tuple[_Cluster, _Cluster] | None:
    """The ``(C0, C1)`` pair, or ``None`` when no cluster satisfies the iterative skip.

    ``C1`` is the nearest kept cluster wholly right of ``C0``'s text extent whose left edge is at
    least ``max(10 pt, 0.02 * W)`` away from that extent (design §4.1). ``W`` is the page width
    when the caller supplies it, else the widest right edge on the page.
    """
    if len(kept) < 2:
        return None
    page_width = width if width is not None else max((line.x1 for line in lines), default=0.0)
    minimum_gap = max(MIN_BAND_GAP, BAND_GAP_FRACTION * page_width)
    c0 = min(kept, key=lambda cluster: cluster.x0)
    candidates = [
        cluster
        for cluster in kept
        if cluster.x0 > c0.max_x1 and cluster.x0 - c0.max_x1 >= minimum_gap
    ]
    if not candidates:
        return None
    return c0, min(candidates, key=lambda cluster: cluster.x0)


def _left_right_clusters(
    kept: Sequence[_Cluster], lo: float, hi: float
) -> tuple[list[_Cluster], list[_Cluster]]:
    """Kept clusters wholly left of ``lo`` and wholly right of ``hi`` (design §4.2)."""
    left = [cluster for cluster in kept if cluster.max_x1 <= lo]
    right = [cluster for cluster in kept if cluster.x0 >= hi]
    return left, right


def _row_groups(lines: Sequence[_Line]) -> list[list[_Line]]:
    """Group lines whose baselines differ by <= ``max(1.0, 0.25 * size)`` (design §3.4).

    The anchor is the group's first baseline; a line joins the group when it is within tolerance
    of that anchor, so a chain of near-misses cannot drift the group.
    """
    ordered = sorted(lines, key=lambda line: (line.baseline, line.x0, line.index))
    groups: list[list[_Line]] = []
    for line in ordered:
        if not groups:
            groups.append([line])
            continue
        anchor = groups[-1][0]
        tolerance = max(ROW_TOLERANCE_MIN, ROW_TOLERANCE_FACTOR * max(anchor.size, line.size))
        if abs(line.baseline - anchor.baseline) <= tolerance:
            groups[-1].append(line)
        else:
            groups.append([line])
    return [sorted(group, key=lambda line: (line.x0, line.index)) for group in groups]


def _split_row(group: Sequence[_Line]) -> list[list[_Line]]:
    """Split one baseline group where ``x0(next) - x1(prev) > GAP_MAX`` (design §3.5)."""
    segments: list[list[_Line]] = []
    current: list[_Line] = []
    previous_x1: float | None = None
    for line in group:
        if previous_x1 is not None and line.x0 - previous_x1 > GAP_MAX:
            segments.append(current)
            current = []
        current.append(line)
        previous_x1 = line.x1
    if current:
        segments.append(current)
    return segments


def _segment_from_lines(
    lines: Sequence[_Line],
    *,
    page: int,
    side: Side,
    row: int,
    caption_blocks: set[int],
    normalise: Callable[[str], str],
) -> _Segment:
    ordered = tuple(lines)
    return _Segment(
        page=page,
        block=ordered[0].block,
        side=side,
        row=row,
        lines=ordered,
        text=normalise(" ".join(line.text for line in ordered)),
        bbox=union_bbox([line.bbox for line in ordered]),
        baseline=ordered[0].baseline,
        size=max(line.size for line in ordered),
        is_anchor=any(CAPTION_PATTERN.match(line.text) for line in ordered),
        in_caption_block=ordered[0].block in caption_blocks,
    )


# --- the join tests (design §5) ---------------------------------------------------------------


def _abbreviation_ends(text: str) -> bool:
    tokens = text.split()
    token = tokens[-1].rstrip(".,;:()[]").casefold() if tokens else ""
    return token in ABBREVIATIONS


def _is_heading(text: str) -> bool:
    """A heading is never a continuation (design §5 T9).

    Three signals: a section keyword at line start (the worker's own heading vocabulary), an
    all-caps row of at most twelve tokens, or a title-cased row of at most twelve tokens with no
    digit and no terminal punctuation. The digit exclusion keeps a row such as ``NMC811
    Electrodes Show`` from reading as a heading; over-refusal only ever under-joins, which the
    design allows.
    """
    tokens = text.split()
    if not tokens:
        return False
    if _SECTION_HEADING.match(text):
        return True
    if text.isupper() and len(tokens) <= 12:
        return True
    stripped = text.rstrip()
    return (
        len(tokens) <= 12
        and not stripped.endswith((".", "!", "?", ":", ",", ";"))
        and not any(character.isdigit() for character in text)
        and all(token[0].isupper() for token in tokens)
    )


def _continues(previous: str, following: str) -> bool:
    """The T9 continuation predicate (design §5)."""
    first = following[:1]
    if first and (first.islower() or first.isdigit() or first in CONTINUATION_STARTS):
        return True
    tokens = following.split()
    first_token = tokens[0] if tokens else ""
    if len(first_token) > 1 and first_token.isupper():
        return True
    if any(character.isdigit() for character in first_token):
        return True
    tail = previous.rstrip()
    return bool(tail) and tail[-1] in CONTINUATION_ENDS


def _join_reason(
    previous: _Segment,
    following: _Segment,
    *,
    both_column: bool,
    supplement_active: bool,
) -> str | None:
    """The first failing test, or ``None`` when the pair may join (design §5 order)."""
    if supplement_active and both_column:
        return "crossband"  # C10 block supplement: this block carries lines in both columns
    if following.baseline <= previous.baseline:
        return "nonmonotonic"
    leading = (following.baseline - previous.baseline) / max(previous.size, following.size)
    if not LEADING_MIN <= leading <= LEADING_MAX:
        return "leading"
    if any(line.wmode != 0 for line in previous.lines) or any(
        line.wmode != 0 for line in following.lines
    ):
        return "writing_mode"
    if abs(following.size - previous.size) > SIZE_TOLERANCE:
        return "size"
    if min(previous.x1, following.x1) - max(previous.x0, following.x0) <= 0:
        return "crossband"
    final = previous.text[-1:] if previous.text else ""
    if final in TERMINAL_CHARS and not (final == "." and _abbreviation_ends(previous.text)):
        return "terminal"
    if previous.tokens < 3 or following.tokens < 3:
        return "tokens"
    if _LIST_MARKER.match(following.text):
        return "list_marker"
    if _is_heading(following.text):
        return "heading"
    if not _continues(previous.text, following.text):
        return "continuation"
    # The text-join rule: `-` before a non-lowercase start is non-joinable (design §5).
    if previous.text.endswith("-") and not following.text[:1].islower():
        return "continuation"
    if previous.is_anchor or following.is_anchor:
        return "caption"
    if previous.in_caption_block or following.in_caption_block:
        return "caption"
    return None


def _join_text(previous: str, following: str) -> tuple[str, str]:
    """``(separator, previous_after)`` for one accepted join (design §5 text-join rule)."""
    if previous.endswith(SOFT_HYPHEN):
        return "", previous[:-1]
    if previous.endswith("-") and following[:1].islower():
        return "", previous
    return " ", previous


# --- page segmentation ------------------------------------------------------------------------


def _segment_page(
    page_lines: PageLines,
    *,
    body_size: float,
    supplement_active: bool,
    normalise: Callable[[str], str],
    split_sentences: Callable[[str], list[str]],
    clock: Callable[[], float],
) -> _PageState:
    """Segment one page into units and counters (design §3-§8)."""
    started = clock()
    sources = list(page_lines.lines)
    geometry: list[_Line] = []
    emit_only: list[SourceLine] = []
    ambiguous = 0
    for index, source in enumerate(sources):
        bbox = _valid_bbox(source.bbox)
        if bbox is None:
            ambiguous += 1  # no box to emit: counted, never invented
            continue
        if source.size is None or source.baseline is None or source.wmode is None:
            emit_only.append(source)  # has a box: emit, never join
            ambiguous += 1
            continue
        geometry.append(
            _Line(
                index=index,
                block=source.block,
                text=normalise(source.text),
                bbox=bbox,
                size=float(source.size),
                baseline=float(source.baseline),
                wmode=int(source.wmode),
            )
        )

    all_clusters = _cluster(geometry)
    kept = [cluster for cluster in all_clusters if cluster.count >= MIN_CLUSTER_MEMBERS]
    band_pair = _detect_band(kept, geometry, page_lines.width)
    sides: dict[int, str] = {}
    band: list[float] | None = None
    if band_pair is not None:
        c0, c1 = band_pair
        left_clusters, right_clusters = _left_right_clusters(kept, c0.max_x1, c1.x0)
        left_members = {position for cluster in left_clusters for position in cluster.members}
        right_members = {position for cluster in right_clusters for position in cluster.members}
        for position, line in enumerate(geometry):
            if position in left_members:
                sides[line.index] = "left"
            elif position in right_members:
                sides[line.index] = "right"
        coverage = (ambiguous + sum(1 for line in geometry if line.index not in sides)) / max(
            len(sources), 1
        )
        if coverage <= COVERAGE_MAX:
            band = [c0.max_x1, c1.x0]
        else:
            sides = {}

    if band is not None:
        band_class = "banded"
    else:
        kept = []
        band_class = _bandless_class(geometry, page_lines.width)
        if band_class == "no_band_no_join":
            sides = {line.index: "ambiguous" for line in geometry}
        else:
            sides = {line.index: "single" for line in geometry}

    state = _PageState(page=page_lines.page, band_class=band_class)
    state.band = band
    state.clusters = [[cluster.x0, float(cluster.count)] for cluster in kept]
    state.ambiguous_lines = ambiguous + sum(
        1 for line in geometry if sides.get(line.index) in (None, "ambiguous")
    )
    state.left_lines = sum(1 for side in sides.values() if side == "left")
    state.right_lines = sum(1 for side in sides.values() if side == "right")

    blocks: dict[int, list[_Line]] = {}
    for line in geometry:
        blocks.setdefault(line.block, []).append(line)
    emit_only_by_block: dict[int, list[SourceLine]] = {}
    for source in emit_only:
        emit_only_by_block.setdefault(source.block, []).append(source)

    caption_blocks = _caption_blocks(blocks, body_size)
    state.caption_anchors = sum(
        1
        for block_lines in blocks.values()
        for line in block_lines
        if CAPTION_PATTERN.match(line.text)
    )
    state.caption_blocks = len(caption_blocks)
    state.caption_anchor_ids = [
        f"{page_lines.page}:{line.block}:{line.index}"
        for block_lines in blocks.values()
        for line in block_lines
        if CAPTION_PATTERN.match(line.text)
    ]
    both_column = {
        block: any(line.x0 >= RIGHT_COLUMN_X0 for line in block_lines)
        and any(line.x0 < RIGHT_COLUMN_X0 for line in block_lines)
        for block, block_lines in blocks.items()
    }
    for block, block_lines in blocks.items():
        state.cell_merge_blocks.extend(_cell_merge(block_lines, page_lines.page, block))

    state.column_width = _column_width(geometry, sides, band is not None)
    state.cross_gutter_margin = _cross_gutter_margin(geometry, sides, band is not None)

    for block in sorted(blocks):
        block_lines = blocks[block]
        groups = _row_groups(block_lines)
        if len(groups) == 1:
            # Arity first (design §3.2, N2 wording): a block on one baseline is a **table row**
            # or a one-line fragment, so every line is a cell and emits on its own. The counter
            # covers every such block; the seed's tables are the 18 rows of p5 b1-b6 and p6
            # b3-b8/b16-b21, alongside its headings, captions and footer, which are arity-1 too.
            state.table_like_rows += 1
            for line in groups[0]:
                state.segments += 1
                _emit(line.text, line.bbox, state, split_sentences)
            _emit_extra(emit_only_by_block.get(block, ()), state, split_sentences)
            continue
        for side in ("left", "single", "right"):
            side_lines = [line for line in block_lines if sides.get(line.index) == side]
            if not side_lines:
                continue
            row_groups = _row_groups(side_lines)
            state.rows += len(row_groups)
            rows: list[list[_Segment]] = []
            for row_index, group in enumerate(row_groups):
                parts = _split_row(group)
                if len(parts) > 1:
                    state.wide_gap_splits.append([page_lines.page, block, row_index])
                rows.append(
                    [
                        _segment_from_lines(
                            part,
                            page=page_lines.page,
                            side=side,
                            row=row_index,
                            caption_blocks=caption_blocks,
                            normalise=normalise,
                        )
                        for part in parts
                    ]
                )
            _emit_rows(
                rows,
                state,
                both_column[block],
                supplement_active,
                split_sentences,
            )
        for line in sorted(block_lines, key=lambda item: (item.baseline, item.x0, item.index)):
            if sides.get(line.index) in (None, "ambiguous"):
                state.segments += 1
                _emit(line.text, line.bbox, state, split_sentences)
        _emit_extra(emit_only_by_block.get(block, ()), state, split_sentences)

    _caption_counts(state, blocks, caption_blocks)
    state.duration_ms = int((clock() - started) * 1000)
    return state


def _bandless_class(geometry: Sequence[_Line], width: float | None) -> str:
    """The two-margin test (design §4.4): fires -> no join; does not fire -> single column."""
    if not geometry:
        return "no_band_single_column"
    midpoint = (
        width / 2.0
        if width is not None
        else (min(line.x0 for line in geometry) + max(line.x1 for line in geometry)) / 2.0
    )
    wholly_left = sum(1 for line in geometry if line.x1 <= midpoint)
    wholly_right = sum(1 for line in geometry if line.x0 >= midpoint)
    if wholly_left >= MIN_CLUSTER_MEMBERS and wholly_right >= MIN_CLUSTER_MEMBERS:
        return "no_band_no_join"
    return "no_band_single_column"


def _caption_blocks(blocks: dict[int, list[_Line]], body_size: float) -> set[int]:
    """Blocks that carry an anchor line and whose lines are all <= 0.85 * body size (§8(b))."""
    threshold = BODY_SIZE_FACTOR * body_size
    caption_blocks: set[int] = set()
    if body_size <= 0:
        return caption_blocks
    for block, block_lines in blocks.items():
        if not any(CAPTION_PATTERN.match(line.text) for line in block_lines):
            continue
        if all(line.size <= threshold for line in block_lines):
            caption_blocks.add(block)
    return caption_blocks


def _caption_counts(
    state: _PageState, blocks: dict[int, list[_Line]], caption_blocks: set[int]
) -> None:
    """Record the caption region's row count and the two sorted-id digests (design §7.1)."""
    if not caption_blocks:
        return
    rows = 0
    for block in sorted(caption_blocks):
        block_rows = _row_groups(blocks[block])
        rows += len(block_rows)
        anchor_lines = sorted(
            line.index for line in blocks[block] if CAPTION_PATTERN.match(line.text)
        )
        for anchor_line in anchor_lines:
            for row_index in range(len(block_rows)):
                state.caption_pairs.append(
                    f"{state.page}:{block}:{anchor_line}>{state.page}:{block}:{row_index}"
                )
    state.caption_rows = rows


def _cell_merge(block_lines: Sequence[_Line], page: int, block: int) -> list[list[int]]:
    """Record a block whose row gaps fit cells while its x-spread exceeds 2 * ``GAP_MAX``."""
    if len(block_lines) < 2:
        return []
    spread = max(line.x1 for line in block_lines) - min(line.x0 for line in block_lines)
    if spread <= 2 * GAP_MAX:
        return []
    for group in _row_groups(block_lines):
        for previous, following in zip(group, group[1:], strict=False):
            if following.x0 - previous.x1 <= GAP_MAX:
                return [[page, block]]
    return []


def _cross_gutter_margin(
    geometry: Sequence[_Line], sides: dict[int, str], banded: bool
) -> float | None:
    """The minimum same-baseline gap between left and right lines (design §4.5)."""
    if not banded:
        return None
    margins: list[float] = []
    for group in _row_groups(geometry):
        left = [line for line in group if sides.get(line.index) == "left"]
        right = [line for line in group if sides.get(line.index) == "right"]
        if left and right:
            margins.append(min(line.x0 for line in right) - max(line.x1 for line in left))
    return min(margins) if margins else None


def _column_width(geometry: Sequence[_Line], sides: dict[int, str], banded: bool) -> float | None:
    """The widest side extent on a banded page (design §4.4 round-2 form, gates nothing)."""
    if not banded:
        return None
    widths: list[float] = []
    for side in ("left", "right"):
        member = [line for line in geometry if sides.get(line.index) == side]
        if len(member) >= MIN_CLUSTER_MEMBERS:
            widths.append(max(line.x1 for line in member) - min(line.x0 for line in member))
    return max(widths) if widths else None


# --- emission and joins -----------------------------------------------------------------------


def _emit(
    text: str, bbox: Bbox, state: _PageState, split_sentences: Callable[[str], list[str]]
) -> None:
    """Split one isolated piece and emit one unit per sentence, each keeping the piece's box."""
    if len(text) > MAX_RUN_CHARS:
        # ``overlong.line`` counts single pieces over the guard; ``covered_chars`` is the text the
        # lane still carried, so the piece-level re-concatenation control (test 8) can prove no
        # text was lost when the run was declined rather than joined.
        state.overlong_line += 1
        state.overlong_covered += len(text)
    for sentence in split_sentences(text):
        if not sentence:
            continue
        state.units.append(EmittedUnit(page=state.page, bbox=bbox, text=sentence))
        state.spans += 1


def _emit_extra(
    lines: Sequence[SourceLine], state: _PageState, split_sentences: Callable[[str], list[str]]
) -> None:
    """Emit a line that had a box but was missing size/baseline/writing mode: never joined."""
    for line in lines:
        bbox = _valid_bbox(line.bbox)
        if bbox is None:  # pragma: no cover - filtered when ``lines`` was built
            continue
        state.segments += 1
        _emit(line.text, bbox, state, split_sentences)


def _emit_rows(
    rows: Sequence[Sequence[_Segment]],
    state: _PageState,
    both_column: bool,
    supplement_active: bool,
    split_sentences: Callable[[str], list[str]],
) -> None:
    """Emit each row: split rows stay separate; single-segment rows form join chains."""
    chain: list[_Segment] = []
    pieces: list[_Piece] = []
    run_length = 0
    for row in rows:
        if len(row) != 1:
            _flush_chain(pieces, state, split_sentences)
            chain = []
            pieces = []
            run_length = 0
            for segment in row:
                state.segments += 1
                _emit(segment.text, segment.bbox, state, split_sentences)
            continue
        segment = row[0]
        if not chain:
            chain = [segment]
            pieces = [_Piece(text=segment.text, segment=segment)]
            run_length = len(segment.text)
            continue
        state.join_candidates += 1
        previous = chain[-1]
        reason = _join_reason(
            previous, segment, both_column=both_column, supplement_active=supplement_active
        )
        separator = " "
        previous_after = pieces[-1].text
        prospective = run_length
        if reason is None:
            separator, previous_after = _join_text(pieces[-1].text, segment.text)
            prospective = (
                run_length
                - len(pieces[-1].text)
                + len(previous_after)
                + len(separator)
                + len(segment.text)
            )
            if prospective > MAX_RUN_CHARS:
                reason = "overlong"
        if reason is not None:
            state.declines[reason] += 1
            if reason == "overlong":
                state.overlong_rejoin.append([state.page, previous.block, chain[0].row])
                state.overlong_covered += sum(len(piece.text) for piece in pieces)
            _flush_chain(pieces, state, split_sentences)
            chain = [segment]
            pieces = [_Piece(text=segment.text, segment=segment)]
            run_length = len(segment.text)
            continue
        pieces[-1].text = previous_after
        pieces.append(_Piece(text=segment.text, segment=segment, separator=separator))
        run_length = prospective
        state.joins += 1
        # ``fills.join`` is the accepted-join x-gap in points; a negative value is the horizontal
        # overlap T4 required (``segment.x0 - previous.x1``), not a gap in the reading direction.
        state.join_gaps.append(segment.x0 - previous.x1)
        if state.column_width is not None:
            # ``fills.join_after_short_row`` lists every accepted join that starts from a row
            # occupying under ``SHORT_ROW_FILL`` of the page's widest side extent — the over-join
            # class the retired T8 gated (design §7.7). It gates nothing.
            extent = previous.x1 - previous.x0
            if extent < SHORT_ROW_FILL * state.column_width:
                state.join_after_short_row.append([state.page, previous.block, previous.row])
        chain.append(segment)
    _flush_chain(pieces, state, split_sentences)


def _flush_chain(
    pieces: Sequence[_Piece], state: _PageState, split_sentences: Callable[[str], list[str]]
) -> None:
    """Emit one chain: a single piece keeps its box; a joined run maps sentences to pieces."""
    if not pieces:
        return
    if len(pieces) == 1:
        state.segments += 1
        _emit(pieces[0].text, pieces[0].segment.bbox, state, split_sentences)
        return
    state.segments += len(pieces)
    bounds: list[tuple[int, int, _Segment]] = []
    position = 0
    for piece in pieces:
        position += len(piece.separator)
        start = position
        position += len(piece.text)
        bounds.append((start, position, piece.segment))
    run_text = "".join(piece.separator + piece.text for piece in pieces)
    search = 0
    for sentence in split_sentences(run_text):
        if not sentence:
            continue
        start = run_text.find(sentence, search)
        if start < 0:  # pragma: no cover - the splitter returns substrings of its input
            start = search
        end = start + len(sentence)
        overlapping = [segment for begin, stop, segment in bounds if begin < end and stop > start]
        if not overlapping:
            overlapping = [bounds[0][2]]
        state.units.append(
            EmittedUnit(
                page=state.page,
                bbox=union_bbox([segment.bbox for segment in overlapping]),
                text=sentence,
            )
        )
        state.spans += 1
        search = end


# --- evidence ---------------------------------------------------------------------------------


def _page_record(state: _PageState) -> dict[str, Any]:
    return {
        "page": state.page,
        "band_class": state.band_class,
        "clusters": state.clusters,
        "band": state.band,
        "left_lines": state.left_lines,
        "right_lines": state.right_lines,
        "ambiguous_lines": state.ambiguous_lines,
        "column_width": state.column_width,
        "cross_gutter_margin": state.cross_gutter_margin,
        "rows": state.rows,
        "segments": state.segments,
        "spans": state.spans,
        "joins": state.joins,
        "join_candidates": state.join_candidates,
        "table_like_rows": state.table_like_rows,
        "wide_gap_splits": state.wide_gap_splits,
        "declines": {reason: state.declines.get(reason, 0) for reason in DECLINE_REASONS},
        "caption": {
            "rows": state.caption_rows,
            "anchors": state.caption_anchors,
            "blocks": state.caption_blocks,
            "set_sha256": _digest(state.caption_anchor_ids),
            "pairing_sha256": _digest(state.caption_pairs),
        },
        "duration_ms": state.duration_ms,
    }


def _modal_body_size(geometry: Sequence[_Line]) -> float:
    """The modal line size weighted by characters over the whole document (design §8(b))."""
    weights: dict[float, int] = {}
    for line in geometry:
        weights[line.size] = weights.get(line.size, 0) + len(line.text)
    if not weights:
        return 0.0
    return max(weights.items(), key=lambda item: (item[1], item[0]))[0]


def _document_record(
    states: Sequence[_PageState],
    *,
    pages_expected: int,
    body_size: float,
    right_304_lines: int,
    images_rebuilt: bool,
    tree_sha256: str | None,
    tree_files: int | None,
    parser_version: str,
    splitter_version: str,
    image_build: str | None,
    image_running: str | None,
    duration_ms: int,
) -> dict[str, Any]:
    joins = sum(state.joins for state in states)
    caption_ids = [item for state in states for item in state.caption_anchor_ids]
    caption_pairs = [item for state in states for item in state.caption_pairs]
    overlong_rejoin = [item for state in states for item in state.overlong_rejoin]
    gaps = [gap for state in states for gap in state.join_gaps]
    cell_merge = [item for state in states for item in state.cell_merge_blocks]
    short_rows = [item for state in states for item in state.join_after_short_row]
    return {
        "schema": SCHEMA_ID,
        "images_rebuilt": images_rebuilt,
        "body_size": body_size,
        "page_records": [_page_record(state) for state in states],
        "status": "complete" if len(states) == pages_expected else "failed",
        "pages": len(states),
        "pages_expected": pages_expected,
        "spans": sum(state.spans for state in states),
        "units": sum(state.segments for state in states),
        "joins": joins,
        "join_candidates": sum(state.join_candidates for state in states),
        "declines_total": sum(sum(state.declines.values()) for state in states),
        "overlong": {
            "rejoin": overlong_rejoin,
            "line": sum(state.overlong_line for state in states),
            "covered_chars": sum(state.overlong_covered for state in states),
        },
        "caption": {
            "rows": sum(state.caption_rows for state in states),
            "anchors": sum(state.caption_anchors for state in states),
            "blocks": sum(state.caption_blocks for state in states),
            "set_sha256": _digest(caption_ids),
            "pairing_sha256": _digest(caption_pairs),
        },
        "block_supplement": {
            "active": right_304_lines >= SUPPLEMENT_MIN_RIGHT_LINES,
            "right_304_lines": right_304_lines,
        },
        "candidate_cell_merge": {"count": len(cell_merge), "blocks": cell_merge},
        "fills": {
            "join": {
                "p10": _percentile(gaps, 0.10),
                "p50": _percentile(gaps, 0.50),
                "p90": _percentile(gaps, 0.90),
            },
            "join_after_short_row": short_rows,
        },
        "nonmonotonic": sum(state.declines.get("nonmonotonic", 0) for state in states),
        "duration_ms": duration_ms,
        "tree_sha256": tree_sha256,
        "tree_files": tree_files,
        "parser_version": parser_version,
        "splitter_version": splitter_version,
        "image": {"build": image_build, "running": image_running},
    }


def failed_evidence(
    *,
    pages_expected: int,
    pages: int = 0,
    duration_ms: int = 0,
    tree_sha256: str | None = None,
    tree_files: int | None = None,
    parser_version: str = "",
    splitter_version: str = "",
    image_build: str | None = None,
    image_running: str | None = None,
    images_rebuilt: bool = False,
) -> dict[str, Any]:
    """The ``martes.resegment/1`` document for a caught failure (design §7.4, §7.5).

    A caught failure sets ``status = "failed"`` and writes the JSON in ``finally``; a hard kill
    writes no JSON, and its absence is a hard failure. The closed reason code rides the log line,
    never this document (design §7.2).
    """
    document = _document_record(
        [],
        pages_expected=pages_expected,
        body_size=0.0,
        right_304_lines=0,
        images_rebuilt=images_rebuilt,
        tree_sha256=tree_sha256,
        tree_files=tree_files,
        parser_version=parser_version,
        splitter_version=splitter_version,
        image_build=image_build,
        image_running=image_running,
        duration_ms=duration_ms,
    )
    document["status"] = "failed"
    document["pages"] = pages
    return document


def _report(document: dict[str, Any]) -> None:
    """Emit the lane's one admitted summary line and its two label-free counters.

    The imports are function-local on purpose: this module must import with ``opentelemetry``
    absent, and the ``obs`` package is lazy for ``spans`` only once the observability step lands.
    """
    from martes.obs.counters import counter
    from martes.obs.log import get_logger

    get_logger("martes.parse.resegment").info(
        "parse_resegment_summary", duration_ms=document["duration_ms"]
    )
    rows = sum(int(record["rows"]) for record in document["page_records"])
    if document["joins"] == 0 and document["join_candidates"] == 0 and rows > 0:
        counter("resegment_silent_nojoin_count").add(1)
    truncated = len(document["overlong"]["rejoin"]) + int(document["overlong"]["line"])
    if truncated:
        counter("resegment_truncated_span_count").add(truncated)


# --- entry point ------------------------------------------------------------------------------


def segment_document(
    pages: Sequence[PageLines],
    *,
    normalise: Callable[[str], str],
    split_sentences: Callable[[str], list[str]],
    parser_version: str = "",
    splitter_version: str = "",
    tree_sha256: str | None = None,
    tree_files: int | None = None,
    image_build: str | None = None,
    image_running: str | None = None,
    images_rebuilt: bool = False,
    clock: Callable[[], float] = time.monotonic,
) -> ResegmentResult:
    """Segment every page and return the units plus the evidence document.

    ``normalise`` and ``split_sentences`` are the worker's unchanged helpers, injected so this
    module never duplicates the splitter and the two cannot drift. The caller passes the
    versions, tree identity and image digests the evidence records; the module measures no tree
    and no image (design §11: ``tree_sha256`` is computed host-side).
    """
    started = clock()
    geometry: list[_Line] = []
    right_304_lines = 0
    for page_lines in pages:
        for source in page_lines.lines:
            bbox = _valid_bbox(source.bbox)
            if source.size is None or source.baseline is None or source.wmode is None:
                continue
            if bbox is None:
                continue
            line = _Line(
                index=0,
                block=source.block,
                text=normalise(source.text),
                bbox=bbox,
                size=float(source.size),
                baseline=float(source.baseline),
                wmode=int(source.wmode),
            )
            geometry.append(line)
            if line.x0 >= RIGHT_COLUMN_X0:
                right_304_lines += 1
    body_size = _modal_body_size(geometry)
    supplement_active = right_304_lines >= SUPPLEMENT_MIN_RIGHT_LINES
    states = [
        _segment_page(
            page_lines,
            body_size=body_size,
            supplement_active=supplement_active,
            normalise=normalise,
            split_sentences=split_sentences,
            clock=clock,
        )
        for page_lines in pages
    ]
    document = _document_record(
        states,
        pages_expected=len(pages),
        body_size=body_size,
        right_304_lines=right_304_lines,
        images_rebuilt=images_rebuilt,
        tree_sha256=tree_sha256,
        tree_files=tree_files,
        parser_version=parser_version,
        splitter_version=splitter_version,
        image_build=image_build,
        image_running=image_running,
        duration_ms=int((clock() - started) * 1000),
    )
    _report(document)
    return ResegmentResult(
        units=[unit for state in states for unit in state.units], evidence=document
    )
