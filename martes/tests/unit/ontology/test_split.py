"""The bounded split-and-merge pure layer (V14s-L, frozen plan §3/§4).

Covers the sizing arithmetic (both boundaries and the exact denominator), the balanced contiguous
partition, the slice-local cause remap with the coverage-cause rule, and the two deterministic
merges. The stage integration (call counts, the over-240 stop, the exit pin) lives in
``test_ontology_repair.py`` and ``test_run_close.py``.
"""

from __future__ import annotations

import math
import random

import pytest

from martes.contracts.vocabulary_reply import ReplyAssertion, ReplyTerm
from martes.ontology.split import (
    MergeContractError,
    merge_assertions,
    merge_terms,
    partition_by_chars,
    slice_causes,
    subcall_count,
)

CHARS_PER_TOKEN = 2.0011
DENOMINATOR = (240.0 / 1.25 - 21.0) * 302.7  # 51,761.7 -- the pinned exact denominator
VALUE_ID = "val_" + "c" * 32


def _grounding() -> dict[str, str | int]:
    return {
        "sentence_hash": "0" * 64,
        "span_id": "spn_" + "a" * 32,
        "page": 1,
        "origin": "text",
    }


def _term(short_id: str) -> ReplyTerm:
    return ReplyTerm.model_validate(
        {
            "id": short_id,
            "kind": "unit",
            "applies_to": "claim",
            "canonical_label": f"Unit {short_id}",
            "canonical_surface_forms": ["mAh/g"],
            "definition": None,
            "grounding": _grounding(),
            "domain_class": None,
            "spine_anchor": None,
        }
    )


def _assertion(term: str, *, literal: str | None = None) -> ReplyAssertion:
    return ReplyAssertion.model_validate(
        {
            "triple": "predicate" if literal is not None else "type",
            "subject": {"kind": "value", "id": VALUE_ID},
            "term": term,
            "object": None
            if literal is None
            else {"type": "literal", "text": literal, "datatype": "xsd:string"},
            "evidence": _grounding(),
        }
    )


# --- sizing arithmetic -------------------------------------------------------------------------


def test_the_exact_denominator_is_51761_7_not_truncated() -> None:
    """The denominator is ``(B/M - P) * r`` = 51,761.7, never truncated to 51,761.

    A truncating implementation is invisible at the two boundary points alone
    (ceil(51,761/51,761)=1 and ceil(51,762/51,761)=2 both hold); the discriminator is a ``T``
    between 51,761 and 51,761.7 -- ``T = 103,580 / 2.0011 = 51,761.53`` -> N=1 with the exact
    denominator, N=2 if truncated.
    """
    assert DENOMINATOR == pytest.approx(51_761.7)
    discriminator = 103_580
    assert discriminator / CHARS_PER_TOKEN > 51_761
    assert discriminator / CHARS_PER_TOKEN < DENOMINATOR
    assert subcall_count(discriminator) == 1
    # A truncated denominator (51,761) would ceil this point up to 2 and redden the line above.
    assert math.ceil((discriminator / CHARS_PER_TOKEN) / 51_761) == 2


def test_the_two_boundaries_are_51761_and_51762_tokens() -> None:
    """``T = 51,761`` -> N=1; ``T = 51,762`` -> N=2 (chars = round(T * chars_per_token))."""
    chars_one = round(51_761 * CHARS_PER_TOKEN)  # 103,579
    chars_two = round(51_762 * CHARS_PER_TOKEN)  # 103,581
    assert subcall_count(chars_one) == 1
    assert subcall_count(chars_two) == 2


@pytest.mark.parametrize(
    ("tokens", "expected"),
    [
        (76_619, 2),  # the measured terms half (§3 worked example)
        (88_264, 2),  # the V14o conservative cross-check
        (51_762, 2),  # the first token over one slice of capacity
    ],
)
def test_the_worked_example_and_cross_check(tokens: int, expected: int) -> None:
    assert subcall_count(round(tokens * CHARS_PER_TOKEN)) == expected


def test_more_than_eight_is_reported_exactly_so_the_caller_stops() -> None:
    """The true need is returned: 8 slices fit, a 9th is reported as 9, never clamped."""
    eight = round(7.5 * DENOMINATOR * CHARS_PER_TOKEN)  # T ~ 7.5 slices -> N=8
    nine = round(9 * DENOMINATOR * CHARS_PER_TOKEN)  # T ~ 9 slices -> N=9
    assert subcall_count(eight) == 8
    assert subcall_count(nine) == 9


def test_empty_is_one_not_zero() -> None:
    assert subcall_count(0) == 1


# --- partition ---------------------------------------------------------------------------------


def test_partition_is_contiguous_and_covers_every_unit_once() -> None:
    units = [(index, 10) for index in range(10)]
    ranges = partition_by_chars(units, 3)
    assert ranges[0][0] == 0
    assert ranges[-1][1] == len(units)
    for (_start, stop), (next_start, _next_stop) in zip(ranges, ranges[1:], strict=False):
        assert stop == next_start  # contiguous, no gap, no overlap
    assert sum(stop - start for start, stop in ranges) == len(units)


def test_partition_balances_by_chars_within_one_unit_of_the_target() -> None:
    sizes = [10, 10, 10, 10, 10, 10, 10, 10]
    units = [(index, size) for index, size in enumerate(sizes)]
    target = sum(sizes) / 4
    for start, stop in partition_by_chars(units, 4):
        slice_chars = sum(size for _unit, size in units[start:stop])
        assert slice_chars <= target + max(sizes)


def test_an_oversized_unit_gets_its_own_slice() -> None:
    """A unit at least the target alone is a singleton slice, not padded with neighbours."""
    units = [(0, 5), (1, 500), (2, 5), (3, 5)]
    ranges = partition_by_chars(units, 4)
    huge_slice = next((start, stop) for start, stop in ranges if start <= 1 < stop)
    assert huge_slice == (1, 2)


def test_partition_rejects_no_unit_twice() -> None:
    units = [(index, index + 1) for index in range(7)]
    seen: list[int] = []
    for start, stop in partition_by_chars(units, 3):
        seen.extend(unit for unit, _size in units[start:stop])
    assert sorted(seen) == sorted(unit for unit, _size in units)


def _assert_partition_invariants(
    units: list[tuple[object, int]], count: int
) -> list[tuple[int, int]]:
    """Assert the documented partition invariant and return the ranges for further checks."""
    size = len(units)
    ranges = partition_by_chars(units, count)
    assert 1 <= len(ranges) <= count, ranges
    assert ranges[0][0] == 0, ranges
    assert ranges[-1][1] == size, ranges
    for start, stop in ranges:
        assert start < stop, ranges
    for (_start, stop), (next_start, _next_stop) in zip(ranges, ranges[1:], strict=False):
        assert stop == next_start, ranges
    assert sum(stop - start for start, stop in ranges) == size
    return ranges


def test_the_partition_invariant_holds_across_a_randomised_matrix() -> None:
    """Every input yields ``<= count`` non-empty, contiguous ranges covering all units.

    The matrix mixes small, balanced and oversized units, plants an oversized final unit in half
    the cases, and draws ``count`` close to the unit count -- so the two reproducer shapes (a mid
    oversized unit at ``count=2``, a final oversized unit) both fall inside it.
    """
    rng = random.Random(20261210)  # noqa: S311 - a deterministic test generator, not a secret
    sizes = (1, 2, 5, 10, 100, 500)
    for _ in range(500):
        size = rng.randint(1, 12)
        units = [(index, rng.choice(sizes)) for index in range(size)]
        if rng.random() < 0.5:
            units[-1] = (size - 1, rng.choice((100, 500)))  # a final oversized unit
        count = rng.randint(1, size)
        _assert_partition_invariants(units, count)


def test_count_two_with_a_mid_oversized_unit_never_exceeds_two_ranges() -> None:
    """Regression: an oversized unit mid-list spent both buckets and then added a third range."""
    units = [(0, 10), (1, 100), (2, 10)]
    assert partition_by_chars(units, 2) == [(0, 2), (2, 3)]


def test_count_two_with_a_final_oversized_unit_has_no_empty_trailing_range() -> None:
    """Regression: a final oversized unit closed at ``size`` and then appended ``(size, size)``."""
    units = [(0, 10), (1, 100)]
    assert partition_by_chars(units, 2) == [(0, 1), (1, 2)]


def test_a_genuinely_oversized_unit_is_isolated_when_buckets_are_available() -> None:
    """The oversized branch still gives a huge unit its own slice when a bucket can be spared."""
    units = [(0, 10), (1, 10), (2, 500), (3, 10), (4, 10)]
    ranges = _assert_partition_invariants(units, 5)
    assert (2, 3) in ranges


# --- slice_causes ------------------------------------------------------------------------------


def test_indexed_causes_are_remapped_to_slice_local_positions() -> None:
    causes = [
        ("terms", "term_grounding_unmatched", 0),
        ("terms", "term_grounding_unmatched", 3),
        ("terms", "term_grounding_unmatched", 7),
    ]
    assert slice_causes(causes, 0, 4) == [
        ("terms", "term_grounding_unmatched", 0),
        ("terms", "term_grounding_unmatched", 3),
    ]
    assert slice_causes(causes, 4, 8) == [("terms", "term_grounding_unmatched", 3)]


def test_a_coverage_cause_rides_every_slice_unchanged() -> None:
    """A coverage cause indexes the terms half, so it rides every slice with its index intact."""
    causes = [("coverage", "term_not_covered", 7)]
    assert slice_causes(causes, 0, 5) == [("coverage", "term_not_covered", 7)]
    assert slice_causes(causes, 5, 9) == [("coverage", "term_not_covered", 7)]


def test_a_set_level_cause_rides_every_slice_unchanged() -> None:
    causes = [("terms", "term_identity_duplicate", None)]
    assert slice_causes(causes, 0, 2) == [("terms", "term_identity_duplicate", None)]
    assert slice_causes(causes, 2, 4) == [("terms", "term_identity_duplicate", None)]


def test_an_indexed_cause_outside_the_range_is_dropped() -> None:
    causes = [("terms", "term_grounding_unmatched", 9)]
    assert slice_causes(causes, 0, 4) == []


# --- merge_terms -------------------------------------------------------------------------------


def _terms(*ids: str) -> list[ReplyTerm]:
    return [_term(short_id) for short_id in ids]


def test_merge_terms_orders_each_slice_by_its_previous_positions() -> None:
    """A sub-reply returned out of order is restored to the slice's original order."""
    replies = {0: [_term("t3"), _term("t1"), _term("t2")], 1: [_term("t5"), _term("t4")]}
    previous_ids = {0: ["t1", "t2", "t3"], 1: ["t4", "t5"]}
    assert [term.id for term in merge_terms(replies, previous_ids)] == [
        "t1",
        "t2",
        "t3",
        "t4",
        "t5",
    ]


def test_merge_terms_is_independent_of_slice_delivery_order() -> None:
    previous_ids = {0: ["t1", "t2"], 1: ["t3", "t4"], 2: ["t5", "t6"]}
    forward = {0: _terms("t1", "t2"), 1: _terms("t3", "t4"), 2: _terms("t5", "t6")}
    shuffled = {2: _terms("t5", "t6"), 0: _terms("t1", "t2"), 1: _terms("t3", "t4")}
    assert merge_terms(forward, previous_ids) == merge_terms(shuffled, previous_ids)


def test_merge_terms_is_independent_of_term_order_within_a_reply() -> None:
    previous_ids = {0: ["t1", "t2", "t3"]}
    ordered = {0: _terms("t1", "t2", "t3")}
    scrambled = {0: _terms("t2", "t3", "t1")}
    assert merge_terms(ordered, previous_ids) == merge_terms(scrambled, previous_ids)


def test_a_dropped_term_shortens_the_merge() -> None:
    previous_ids = {0: ["t1", "t2", "t3"]}
    replies = {0: _terms("t1", "t3")}  # the model dropped t2
    assert [term.id for term in merge_terms(replies, previous_ids)] == ["t1", "t3"]


def test_a_returned_id_outside_the_slice_is_refused() -> None:
    previous_ids = {0: ["t1", "t2"]}
    replies = {0: _terms("t1", "t9")}
    with pytest.raises(MergeContractError):
        merge_terms(replies, previous_ids)


def test_two_or_three_slices_merge_to_the_same_units() -> None:
    units = _terms("t1", "t2", "t3", "t4", "t5", "t6")
    sized = [(term, 10) for term in units]

    def merged_at(count: int) -> list[ReplyTerm]:
        replies: dict[int, list[ReplyTerm]] = {}
        previous_ids: dict[int, list[str]] = {}
        for index, (start, stop) in enumerate(partition_by_chars(sized, count)):
            slice_units = units[start:stop]
            replies[index] = slice_units  # each slice returns exactly its units
            previous_ids[index] = [term.id for term in slice_units]
        return merge_terms(replies, previous_ids)

    assert [term.id for term in merged_at(2)] == [term.id for term in merged_at(3)]


# --- merge_assertions --------------------------------------------------------------------------


def test_merge_assertions_concatenates_in_slice_order() -> None:
    replies = {0: [_assertion("t1")], 1: [_assertion("t2", literal="x")]}
    merged = merge_assertions(replies)
    assert [assertion.term for assertion in merged] == ["t1", "t2"]


def test_merge_assertions_dedupes_a_coverage_assertion_riding_every_slice() -> None:
    """A coverage cause rides every slice; the identical assertion it induces dedupes to one."""
    shared = _assertion("t2", literal="x")
    replies = {0: [_assertion("t1"), shared], 1: [_assertion("t3"), shared]}
    merged = merge_assertions(replies)
    assert len(merged) == 3
    assert sum(1 for assertion in merged if assertion.term == "t2") == 1


def test_merge_assertions_distinct_assertions_are_never_deduped() -> None:
    replies = {0: [_assertion("t1", literal="x")], 1: [_assertion("t1", literal="y")]}
    assert len(merge_assertions(replies)) == 2


def test_merge_assertions_is_independent_of_slice_delivery_order() -> None:
    forward = {0: [_assertion("t1")], 1: [_assertion("t2", literal="x")]}
    shuffled = {1: [_assertion("t2", literal="x")], 0: [_assertion("t1")]}
    assert merge_assertions(forward) == merge_assertions(shuffled)
