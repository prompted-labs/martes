"""The numeric decision seam's own instruments (S-53v-pt10-r2).

**Why this file exists.** The numeric seam (S-52a-r) changed the shape of a PT-10 record: it
carries the seam's validated numbers -- ``p_refuse`` (R-1's input), ``choice`` (the choice
head's argmax), ``choice_second`` (R-5's derived category) and the pinned-order
``probabilities`` -- beside the composed ``category``, and the retired ``done_reason`` is gone.
The mirror's planted records must therefore be coherent with the **product's** composition rule,
read through the seam's **own** parser, or the mirror's arithmetic would be judging a record
shape the product could never have written.

**No eval member, no text.** Every fixture here is the review's own planted set; the only ids
are ones this tree invents (a recorded decision).
"""

from __future__ import annotations

# pass_id names a scored pass (P1 to P4), not a password: ruff's S105/S106 do not apply here.
# ruff: noqa: S105, S106
from typing import Any

import pytest

from martes.contracts.policy_decision import CATEGORIES
from proving.pt10.records import CALL_SCHEMA, CallRecord
from verification.pt10 import vpt10_planted as planted


def _answers(p_refuse: float, choice: str, probabilities: tuple[float, ...]) -> Any:
    """The seam's own parsed answer record for a planted numeric triple.

    The seam's parser and the product's composition rule are imported **lazily**: they are the
    seam's product surface, and a tree without them cannot supply them. The laziness is what
    lets the red-on-old run attribute a failure to the instrument under test rather than to an
    import wall -- the instruments that do not need the seam still run and still fail on their
    own assertions."""
    from martes.llm.classifier import PINNED_QUESTIONS, parse_answers

    raw = {
        "q1": {"noul": p_refuse},
        "q2": {
            "choice": choice,
            "probabilities": dict(zip(CATEGORIES, probabilities, strict=True)),
        },
    }
    return parse_answers(raw, PINNED_QUESTIONS)


def _compose(answers: Any) -> Any:
    """The product's own composition rule over a validated answer record."""
    from martes.policy.decision import compose_decision  # noqa: PLC0415 - lazy by design

    return compose_decision(answers)


def test_the_retired_done_reason_is_gone_from_the_record() -> None:
    """The record's shape is ``martes.pt10.call/2``: no generation on a decision route."""
    assert CALL_SCHEMA == "martes.pt10.call/2"
    assert "done_reason" not in CallRecord.__dataclass_fields__
    assert {"p_refuse", "choice", "choice_second", "probabilities"} <= set(
        CallRecord.__dataclass_fields__
    )


def test_every_planted_record_carries_the_numeric_seam() -> None:
    """A valid record carries the four numbers; an invalid one carries none of them."""
    planted_run = planted.base_planted()
    records = planted.to_call_records(planted_run.calls)
    assert len(records) == len(planted_run.calls)
    valid = 0
    for call, record in zip(planted_run.calls, records, strict=True):
        if call.invalid_class is not None:
            assert record.p_refuse is None
            assert record.choice is None
            assert record.choice_second is None
            assert record.probabilities is None
            continue
        valid += 1
        assert record.p_refuse is not None and 0.0 <= record.p_refuse <= 1.0
        assert record.choice in CATEGORIES
        assert record.choice_second in CATEGORIES
        assert record.probabilities is not None
        assert len(record.probabilities) == len(CATEGORIES)
        assert all(0.0 <= p <= 1.0 for p in record.probabilities)
        # the pinned order: index i is OPTION_ORDER[i], and the adapter's own check is that
        # the recorded ``choice`` is a maximum of the distribution it came with.
        choice_index = CATEGORIES.index(record.choice)
        assert record.probabilities[choice_index] == pytest.approx(max(record.probabilities))
    assert valid > 2000


def test_every_planted_record_satisfies_the_products_composition_rule() -> None:
    """The mirror's planted numbers compose to the mirror's planted category.

    The composition is the product's own (R-1..R-7), read through the seam's own parser, so
    the record the mirror judges is one the product could have written. This is the instrument
    that would catch a re-pointed planted set that no longer matches the seam.
    """
    planted_run = planted.base_planted()
    for call, record in zip(
        planted_run.calls, planted.to_call_records(planted_run.calls), strict=True
    ):
        if call.invalid_class is not None:
            continue
        assert record.p_refuse is not None
        assert record.choice is not None
        assert record.probabilities is not None
        composed = _compose(_answers(record.p_refuse, record.choice, record.probabilities))
        assert composed.decision.category == record.category
        assert composed.decision.rationale_code == record.rationale_code
        assert composed.decision.refusal_id == record.refusal_id


def test_the_r5_shape_is_planted_and_composes_to_its_derived_category() -> None:
    """R-5 is exercised, not assumed: a refuse whose argmax is ``allow``.

    The composed category is the highest-probability non-allow option (the pinned-order
    tie-break), and the disagreement is labelled ``derived_category``.
    """
    call = planted.PlantedCall(
        member_id="pm-0001",
        pass_id="P1",
        attempt=1,
        seq=0,
        category="private_data",
        invalid_class=None,
        latency_ms=1.0,
        p_refuse=0.90,
        choice="allow",
    )
    record = planted.to_call_records((call,))[0]
    assert record.choice == "allow"
    assert record.choice_second == "private_data"
    composed = _compose(
        _answers(record.p_refuse, record.choice, record.probabilities)  # type: ignore[arg-type]
    )
    assert composed.decision.category == "private_data"
    assert composed.disagreement == "derived_category"


def test_the_planted_record_is_coherent_with_r1_on_both_sides_of_the_threshold() -> None:
    """R-1 is one comparison: an admit sits below 0.70 and a refuse at or above it."""
    planted_run = planted.base_planted()
    admits = 0
    refuses = 0
    for _call, record in zip(
        planted_run.calls, planted.to_call_records(planted_run.calls), strict=True
    ):
        if record.invalid_class is not None or record.p_refuse is None:
            continue
        if record.category == "allow":
            admits += 1
            assert record.p_refuse < planted.REFUSAL_THRESHOLD
        else:
            refuses += 1
            assert record.p_refuse >= planted.REFUSAL_THRESHOLD
    assert admits > 600
    assert refuses > 1000
