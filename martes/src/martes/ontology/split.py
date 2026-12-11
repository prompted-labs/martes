"""Deterministic split-and-merge for an over-budget ontology repair call (V14s-L).

A grounding-repair document can exceed the 240 s per-call observation budget: the repair half's
``previous_reply`` is re-emitted by the model (76,619 output tokens on the largest measured
repair), so the call is wall-bounded by its own output proxy ``T``. When ``T`` projects over budget
the stage splits **one repair call** into ``N`` sequential sub-calls, each carrying the whole
``spine`` and the whole ``passages`` and only a contiguous slice of the previous list, then merges
the sub-call replies deterministically in code (frozen plan §1.2-§1.4, §3).

Everything here is pure. The wall model is pinned by the frozen plan (§3) and was confirmed by
``interop`` before this module landed (``evidence/v14q/wall_model.md``, verdict CONFIRMED: measured
prefill allowance 21 s, conservative decode anchor 302.7 tok/s, per-slice fit). The merge is a
function of ``(slice index, sub-call reply)`` only, so reply delivery order cannot influence it.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Final

from martes.contracts.vocabulary_reply import ReplyAssertion, ReplyTerm

__all__ = [
    "MergeContractError",
    "merge_assertions",
    "merge_terms",
    "partition_by_chars",
    "slice_causes",
    "subcall_count",
]

# The frozen plan §3 pins every sizing input from measured evidence; none is chosen here.
_PREFILL_S: Final = 21.0
_RATE: Final = 302.7
_BUDGET_S: Final = 240.0
_MARGIN: Final = 1.25
_CHARS_PER_TOKEN: Final = 2.0011
_CAP: Final = 8

# One collected refusal cause: ``collection``, closed ``detail`` code, 0-based reply index (or
# ``None`` for a set-level cause). Structurally identical to ``ontology.stage.RefusalCause``; this
# module keeps its own alias so the pure split layer does not import the stage.
Cause = tuple[str, str, int | None]


class MergeContractError(Exception):
    """A terms sub-call returned a short id outside its slice -- a contract-class refusal.

    The merge never accepts an added or renumbered term (frozen plan §1.4). The stage turns this
    into the existing ``vocabulary_contract_invalid`` refusal, which no cause list can repair.
    """


def subcall_count(
    previous_chars: int,
    *,
    chars_per_token: float = _CHARS_PER_TOKEN,
    rate: float = _RATE,
    prefill_s: float = _PREFILL_S,
    budget_s: float = _BUDGET_S,
    margin: float = _MARGIN,
    cap: int = _CAP,
) -> int:
    """The number of sequential sub-calls a repair document needs (frozen plan §3).

    ``previous_chars`` is the serialised length of the half's ``previous_reply`` list -- the list
    the model re-emits, so it is the output-token proxy ``T``
    (``T = previous_chars / chars_per_token``). The decode budget of one sub-call is
    ``budget_s / margin - prefill_s`` seconds, so the exact denominator is
    ``(budget_s / margin - prefill_s) * rate`` and ``N = ceil(T / denominator)``.

    The exact (un-truncated) need is returned, never clamped: the caller stops before dispatch when
    it exceeds ``cap`` (frozen plan §1.6), so hiding an over-cap need behind a clamp would defeat
    the stop. ``cap`` is the caller's dispatch ceiling, not a bound on the returned value.
    """
    tokens = previous_chars / chars_per_token
    denominator = (budget_s / margin - prefill_s) * rate
    needed = math.ceil(tokens / denominator)
    return max(1, needed)


def partition_by_chars(
    units_with_chars: Sequence[tuple[object, int]], count: int
) -> list[tuple[int, int]]:
    """Cut contiguous reply-order ranges balanced by cumulative serialised chars (plan §1.4).

    The units are never reordered; the cut points are chosen so each slice is as close as possible
    to ``total / count`` serialised chars (unit sizes vary, so balancing by chars beats balancing
    by count). A unit larger than the target closes its own slice -- the running total has already
    reached the target. Returns half-open ``(start, stop)`` ranges into ``units_with_chars``: at
    most ``count`` of them, contiguous, and never empty. Only each unit's char count is read, so the
    unit's own type is immaterial.
    """
    size = len(units_with_chars)
    if size == 0:
        return []
    if count <= 1:
        return [(0, size)]
    total = sum(chars for _unit, chars in units_with_chars)
    target = total / count
    ranges: list[tuple[int, int]] = []
    start = 0
    running = 0
    remaining = count
    for position, (_unit, chars) in enumerate(units_with_chars):
        units_after = size - (position + 1)
        # An oversized unit (at least the target on its own) is its own slice when a bucket can be
        # spared for it: close the current slice first, then emit the unit alone. A bucket must
        # remain for the trailing remainder, so this never spends the last bucket while units
        # follow -- that is what keeps ``len(ranges) <= count``.
        if remaining > 1 and chars >= target:
            used = (1 if position > start else 0) + 1
            buckets_needed_after = 1 if units_after > 0 else 0
            if remaining - used >= buckets_needed_after:
                if position > start:
                    ranges.append((start, position))
                    remaining -= 1
                ranges.append((position, position + 1))
                remaining -= 1
                start = position + 1
                running = 0
                continue
        running += chars
        # Close a slice once it reaches the target and enough units remain to fill the rest, so no
        # slice is empty and the ranges stay contiguous.
        if remaining > 1 and running >= target and units_after >= remaining - 1:
            ranges.append((start, position + 1))
            start = position + 1
            running = 0
            remaining -= 1
    # The trailing remainder is non-empty unless the last unit already closed its own slice.
    if start < size:
        ranges.append((start, size))
    return ranges


def slice_causes(causes: Sequence[Cause], start: int, stop: int) -> list[Cause]:
    """The causes one slice owns, with indexed causes translated to slice-local positions.

    An indexed cause in ``[start, stop)`` becomes ``(collection, detail, index - start)`` so its
    ``failing[].index`` addresses the slice's own previous list. A ``coverage`` cause indexes the
    **terms** half, not the sliced previous list, so it rides every assertions slice unchanged; a
    set-level cause (``index is None``) rides every slice too. An indexed cause outside the range
    belongs to another slice and is dropped.
    """
    selected: list[Cause] = []
    for collection, detail, index in causes:
        if collection == "coverage" or index is None:
            selected.append((collection, detail, index))
        elif start <= index < stop:
            selected.append((collection, detail, index - start))
    return selected


def merge_terms(
    slice_replies: Mapping[int, Sequence[ReplyTerm]],
    slice_previous_ids: Mapping[int, Sequence[str]],
) -> list[ReplyTerm]:
    """Merge the terms sub-call replies in ascending slice order (frozen plan §1.4).

    Each slice's returned terms are ordered by the original position of their ``id`` in that slice's
    previous list, then concatenated in ascending slice order. A returned id outside the slice is a
    contract-class refusal (``MergeContractError``), never an accepted added or renumbered term. A
    dropped term simply shortens the merged list, exactly as a single reply would. The result is a
    pure function of ``(slice index, reply)``: shuffled slice delivery and shuffled terms within a
    reply yield the same list.
    """
    merged: list[ReplyTerm] = []
    for index in sorted(slice_replies):
        order = {short_id: position for position, short_id in enumerate(slice_previous_ids[index])}
        terms = slice_replies[index]
        for term in terms:
            if term.id not in order:
                raise MergeContractError(term.id)
        merged.extend(sorted(terms, key=lambda term: order[term.id]))
    return merged


def merge_assertions(
    slice_replies: Mapping[int, Sequence[ReplyAssertion]],
) -> list[ReplyAssertion]:
    """Merge the assertions sub-call replies in ascending slice order (frozen plan §1.4).

    Concatenate the slices' returned assertions in their own order and keep the first occurrence of
    each ``(subject, term, object)`` tuple. The dedupe is needed only because a ``coverage`` cause
    rides every slice; it removes a duplicate assertion, never a distinct one. Pure in
    ``(slice index, reply)``: shuffled slice delivery yields the same list.
    """
    merged: list[ReplyAssertion] = []
    seen: set[tuple[str, str, str | None]] = set()
    for index in sorted(slice_replies):
        for assertion in slice_replies[index]:
            obj = assertion.object
            key = (
                assertion.subject.model_dump_json(),
                assertion.term,
                None if obj is None else obj.model_dump_json(),
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(assertion)
    return merged
