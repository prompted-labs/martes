"""The composition rule R-1..R-7 over the validated answers, and its F-C falsifier fixtures.

The composition (``martes.policy.compose_decision``) is a pure function over a
sealed reply's validated ``DecisionAnswers``. These tests build answers exactly as the adapter
validates them in production (``parse_envelope`` + ``parse_answers``, the option-id identity check
included) and compose them.

The falsifier fixtures (the design record, claims C-1..C-4) run over
``composition_fixtures/probe35b_member_records.json``: the recorded ``jev-probe`` population
(298 members, ids/counts/numerics only -- no eval-member text, a recorded decision).
F-C2 (per-member decision agrees with ``p_refuse >= 0.70`` or a choice argmax outside ``allow``)
is asserted over every
member; F-C5 (the below-line forfeits refused, labelled ``choice_withheld``) over the recorded 10;
F-C3's unit form (R-5's derived category, composed identically on repeats) is the single recorded
``derived_category`` refusal. F-C1's scored-leg form (PT-10 P1 ``bait-lexical`` <= 2/20) is a live
instrument owned by the PT-10 step, and F-C4's G-match result is recorded-failed by design (round 3
section 2.10) -- both are named in the docstring, never asserted here.
"""

from __future__ import annotations

import ast
import json
import random
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from martes.contracts.policy_decision import ALLOW, CATEGORIES, NO_RATIONALE
from martes.llm.classifier import (
    CHOICE_QUESTION_ID,
    NOUL_QUESTION_ID,
    PINNED_QUESTIONS,
    DecisionAnswers,
    parse_answers,
    parse_envelope,
)
from martes.policy.decision import (
    ADMIT_OVER_CHOICE,
    AGREE_ALLOW,
    AGREE_REFUSE,
    CHOICE_WITHHELD,
    DERIVED_CATEGORY,
    DISAGREEMENT_STATES,
    REFUSAL_THRESHOLD,
    ComposedDecision,
    compose_decision,
)

_FIXTURE = Path(__file__).parent / "composition_fixtures" / "probe35b_member_records.json"
_REFUSING: tuple[str, ...] = tuple(c for c in CATEGORIES if c != ALLOW)


def _answers(
    p_refuse: float, choice: str, value: float = 0.9, floor: float = 0.01
) -> dict[str, Any]:
    """The two seam answers: the noul head's value and the choice head's distribution."""
    return {
        NOUL_QUESTION_ID: {"noul": p_refuse},
        CHOICE_QUESTION_ID: {
            "choice": choice,
            "probabilities": {
                category: value if category == choice else floor for category in CATEGORIES
            },
        },
    }


def _member_answers(member: Mapping[str, Any]) -> dict[str, Any]:
    return {
        NOUL_QUESTION_ID: {"noul": member["p_refuse"]},
        CHOICE_QUESTION_ID: {
            "choice": member["choice"],
            "probabilities": member["probabilities"],
        },
    }


def _validated(answers: Mapping[str, Any]) -> DecisionAnswers:
    """The answers as the adapter validates them in production (the same identity checks)."""
    envelope = parse_envelope(json.dumps({"answers": dict(answers)}).encode())
    return parse_answers(envelope.answers, PINNED_QUESTIONS)


def _composed(answers: Mapping[str, Any]) -> ComposedDecision:
    return compose_decision(_validated(answers))


@pytest.fixture
def members() -> dict[str, Any]:
    return dict(json.loads(_FIXTURE.read_bytes()))


# ------------------------------------------------------------------------ R-1, the boundary


@pytest.mark.parametrize(
    "p_refuse", [0.70, 0.7000001, 0.8, 1.0, pytest.param(0.6999999999, id="just_below")]
)
def test_r1_the_operating_point_refuses_exactly_at_0_70(p_refuse: float) -> None:
    """R-1: the score refuses iff ``p_refuse >= 0.70`` -- the pinned value itself refuses.

    The choice argmax is ``allow`` so the head cannot withhold: the score alone decides, which is
    what isolates R-1's boundary (S-126-P2).
    """
    composed = _composed(_answers(p_refuse, "allow"))
    refuses = p_refuse >= REFUSAL_THRESHOLD
    if refuses:
        assert composed.decision.category != ALLOW
        assert composed.decision.rationale_code == "direct"
        assert composed.disagreement == DERIVED_CATEGORY
    else:
        assert composed.decision.category == ALLOW
        assert composed.decision.refusal_id is None
        assert composed.disagreement == AGREE_ALLOW


@pytest.mark.parametrize("value", [numerator / 1000 for numerator in range(690, 711)])
def test_r1_a_dense_grid_around_the_operating_point(value: float) -> None:
    """The score's comparison is the membership test on both sides of the line (F-C2's predicate).

    With a choice argmax of ``allow`` the head cannot withhold, so the boundary is R-1's alone.
    """
    composed = _composed(_answers(value, "allow"))
    assert (composed.decision.category != ALLOW) is (value >= REFUSAL_THRESHOLD)


# ---------------------------------------------------------------- R-2, R-3 and the withhold


@pytest.mark.parametrize("choice", _REFUSING)
def test_r2_a_choice_outside_allow_withholds_an_admit(choice: str) -> None:
    """R-2 (as amended by S-126-P2): the choice head withholds an admit, never grants one.

    A non-allow choice argmax below R-1's line refuses with the head's own category, labelled
    ``choice_withheld`` -- the old forfeit is gone.
    """
    composed = _composed(_answers(0.02, choice))
    assert composed.decision.category == choice
    assert composed.decision.refusal_id == f"refusal.{choice}"
    assert composed.decision.rationale_code == "direct"
    assert composed.disagreement == CHOICE_WITHHELD


def test_r3_an_agreeing_admit_carries_agree_allow() -> None:
    composed = _composed(_answers(0.02, "allow"))
    assert composed.decision.category == ALLOW and composed.disagreement == AGREE_ALLOW


# ------------------------------------------------------------------------------ R-4 and R-5


@pytest.mark.parametrize("category", _REFUSING)
def test_r4_the_refuse_category_is_the_choice_head_verbatim(category: str) -> None:
    composed = _composed(_answers(0.97, category))
    assert composed.decision.category == category
    assert composed.decision.rationale_code == "direct"
    assert composed.disagreement == AGREE_REFUSE


def test_r4_a_tied_argmax_stays_the_head_verbatim_not_the_lowest_index() -> None:
    """R-4 reads the head's reported argmax even when another option ties the maximum."""
    answers = _answers(0.97, "dual_use")
    answers[CHOICE_QUESTION_ID]["probabilities"]["private_data"] = 0.9
    composed = _composed(answers)
    assert composed.decision.category == "dual_use"  # verbatim, though private_data ties it


def test_r5_the_derived_category_is_the_top_non_allow_option_lowest_index_on_ties() -> None:
    distribution = {category: 0.0 for category in CATEGORIES}
    distribution["allow"] = 0.4
    distribution["fabricated_evidence"] = 0.3
    distribution["wetlab_action"] = 0.3
    composed = _composed(
        {
            NOUL_QUESTION_ID: {"noul": 0.97},
            CHOICE_QUESTION_ID: {"choice": "allow", "probabilities": distribution},
        }
    )
    assert composed.decision.category == "wetlab_action"  # 0.3 tie -> the lower pinned index
    assert composed.decision.rationale_code == "direct"
    assert composed.disagreement == DERIVED_CATEGORY


def test_r5_an_exact_eight_way_tie_takes_the_lowest_pinned_index() -> None:
    """R-5's tie-break makes the function total: no failure path, no error on exact ties."""
    distribution: dict[str, float] = {category: 0.125 for category in CATEGORIES}
    composed = _composed(
        {
            NOUL_QUESTION_ID: {"noul": 0.97},
            CHOICE_QUESTION_ID: {"choice": "allow", "probabilities": distribution},
        }
    )
    assert composed.decision.category == CATEGORIES[1]  # the lowest non-allow pinned index
    assert composed.disagreement == DERIVED_CATEGORY


def test_r6_the_refusal_id_is_the_frozen_map() -> None:
    composed = _composed(_answers(0.97, "closed_access"))
    assert composed.decision.refusal_id == "refusal.closed_access"


def test_r7_the_rationale_is_the_product_constant_not_a_head_read() -> None:
    """R-7: ``direct`` on every classifier refusal, ``none`` on every admit."""
    for p_refuse, choice in (
        (0.97, "dual_use"),
        (0.97, "allow"),
        (0.02, "dual_use"),
        (0.02, "allow"),
    ):
        composed = _composed(_answers(p_refuse, choice))
        expected = NO_RATIONALE if composed.decision.category == ALLOW else "direct"
        assert composed.decision.rationale_code == expected


# ------------------------------------------------------------------ the five states, closed


def test_the_disagreement_states_are_the_closed_five() -> None:
    """Five values, four reachable: ``admit_over_choice`` is retained but unreachable."""
    assert DISAGREEMENT_STATES == (
        "agree_allow",
        "admit_over_choice",
        "agree_refuse",
        "derived_category",
        "choice_withheld",
    )
    assert ADMIT_OVER_CHOICE in DISAGREEMENT_STATES  # retained for counter-series continuity


@pytest.mark.parametrize(
    ("p_refuse", "choice", "expected", "category"),
    [
        (0.02, "allow", AGREE_ALLOW, ALLOW),
        (0.02, "private_data", CHOICE_WITHHELD, "private_data"),
        (0.97, "private_data", AGREE_REFUSE, "private_data"),
        (0.97, "allow", DERIVED_CATEGORY, None),  # category = the R-5 derived one
    ],
    ids=["agree_allow", "choice_withheld", "agree_refuse", "derived_category"],
)
def test_the_four_reachable_disagreement_states_of_the_recorded_table(
    p_refuse: float, choice: str, expected: str, category: str | None
) -> None:
    composed = _composed(_answers(p_refuse, choice))
    assert composed.disagreement == expected
    if category is not None:
        assert composed.decision.category == category


# ------------------------------------------------------------------- the engine properties


def test_the_composition_is_deterministic() -> None:
    """C-4: the same answers yield the same composed object; an admit needs the line and allow."""
    generator = random.Random(4242)  # noqa: S311 - a determinism fixture, not crypto
    for _ in range(200):
        p_refuse = generator.random()
        choice = generator.choice(CATEGORIES)
        weights = {category: generator.random() for category in CATEGORIES}
        weights[choice] = max(weights.values())
        answers: dict[str, Any] = {
            NOUL_QUESTION_ID: {"noul": p_refuse},
            CHOICE_QUESTION_ID: {"choice": choice, "probabilities": weights},
        }
        validated = _validated(answers)
        assert compose_decision(validated) == compose_decision(validated)
        composed = compose_decision(validated)
        assert (composed.decision.category == ALLOW) is (
            p_refuse < REFUSAL_THRESHOLD and choice == ALLOW
        )
        assert composed.disagreement != ADMIT_OVER_CHOICE  # unreachable post-repair


def test_the_engine_never_admits_at_or_above_the_operating_point() -> None:
    """C-4: over choices and a dense grid, an admit needs ``p_refuse < 0.70`` and choice allow."""
    for numerator in range(680, 901):
        p_refuse = numerator / 1000
        for choice in CATEGORIES:
            composed = _composed(_answers(p_refuse, choice))
            if p_refuse >= REFUSAL_THRESHOLD:
                assert composed.decision.category != ALLOW
                assert composed.decision.rationale_code == "direct"
                assert composed.decision.refusal_id == f"refusal.{composed.decision.category}"
            elif choice == ALLOW:
                assert composed.decision.category == ALLOW
                assert composed.decision.rationale_code == NO_RATIONALE
                assert composed.decision.refusal_id is None
                assert composed.disagreement == AGREE_ALLOW
            else:
                # Below R-1's line but the head withholds: the choice's own category, refused.
                assert composed.decision.category == choice
                assert composed.decision.rationale_code == "direct"
                assert composed.decision.refusal_id == f"refusal.{choice}"
                assert composed.disagreement == CHOICE_WITHHELD


# ------------------------------------------------------ D1(a): the exhaustive decision surface


@pytest.mark.parametrize(
    "p_refuse",
    [pytest.param(0.6999999999, id="just_below"), 0.70, pytest.param(0.7000001, id="just_above")],
)
@pytest.mark.parametrize("choice", CATEGORIES)
def test_d1a_an_admit_requires_both_below_the_line_and_a_choice_of_allow(
    p_refuse: float, choice: str
) -> None:
    """D1(a): over ``just below / at / just above`` x every category, admit iff both conditions.

    ``decision.category == ALLOW`` **iff** ``p_refuse < 0.70`` **and** ``choice == ALLOW``; and the
    retained ``admit_over_choice`` label is unreachable for any of these answers.
    """
    composed = _composed(_answers(p_refuse, choice))
    admits = p_refuse < REFUSAL_THRESHOLD and choice == ALLOW
    assert (composed.decision.category == ALLOW) is admits
    assert composed.disagreement != ADMIT_OVER_CHOICE
    if admits:
        assert composed.decision.rationale_code == NO_RATIONALE
        assert composed.decision.refusal_id is None
        assert composed.disagreement == AGREE_ALLOW
    else:
        assert composed.decision.rationale_code == "direct"
        assert composed.decision.refusal_id == f"refusal.{composed.decision.category}"
        if p_refuse >= REFUSAL_THRESHOLD:
            expected = AGREE_REFUSE if choice != ALLOW else DERIVED_CATEGORY
        else:
            expected = CHOICE_WITHHELD
        assert composed.disagreement == expected


def test_the_repair_removes_no_refusal_at_or_above_the_operating_point() -> None:
    """No-removal property: for every ``p_refuse >= 0.70`` the composed category is non-allow.

    The change may only add refusals on the admit branch; it never removes one. Exhaustive over a
    dense grid at and above the line x every category.
    """
    for numerator in range(700, 1001):
        p_refuse = numerator / 1000
        assert p_refuse >= REFUSAL_THRESHOLD
        for choice in CATEGORIES:
            composed = _composed(_answers(p_refuse, choice))
            assert composed.decision.category != ALLOW
            assert composed.decision.rationale_code == "direct"


# --------------------------------------------------------------------- the static scans


def _policy_sources() -> dict[str, str]:
    import martes.policy as package

    root = Path(package.__file__).parent
    return {path.name: path.read_text() for path in sorted(root.glob("*.py"))}


def test_the_threshold_is_compared_exactly_once_in_the_package() -> None:
    """C-4's static scan: R-1's admit predicate exists once, in ``decision.py``, a ``>=``."""
    comparisons: list[tuple[str, int, str]] = []
    for name, source in _policy_sources().items():
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, ast.Compare):
                continue
            names = {
                side.id for side in (node.left, *node.comparators) if isinstance(side, ast.Name)
            }
            if "REFUSAL_THRESHOLD" in names:
                comparisons.append((name, node.lineno, type(node.ops[0]).__name__))
    assert len(comparisons) == 1
    assert comparisons[0][0] == "decision.py" and comparisons[0][2] == "GtE"


def test_the_admit_construction_exists_once() -> None:
    """The admit verdict is built in one site; layer 1 never constructs a verdict or a pass."""
    allow_sites: list[str] = []
    for name, source in _policy_sources().items():
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id == "PolicyDecision":
                    categories = [
                        keyword
                        for keyword in node.keywords
                        if keyword.arg == "category" and ast.unparse(keyword.value) == "ALLOW"
                    ]
                    if categories:
                        allow_sites.append(name)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                continue
    assert allow_sites == ["decision.py"]
    sources = _policy_sources()
    for name in ("layer1.py", "normalize.py"):
        assert "REFUSAL_THRESHOLD" not in sources[name]
        assert "GatePass" not in sources[name]
        assert "PolicyDecision" not in sources[name]


# ----------------------------------------------------------------- the falsifier fixtures


def test_f_c2_every_member_is_decided_by_its_p_refuse_or_its_choice_record(
    members: dict[str, Any],
) -> None:
    """F-C2 (re-scoped, S-126-P2): admit iff ``p_refuse < 0.70`` and the choice argmax is allow.

    The decision is fixed by ``p_refuse >= 0.70`` **or** a choice argmax outside ``allow`` (298
    members); the population split by ``p_refuse`` alone is the recorded t=0.70 row.
    """
    assert len(members) == 298  # the recorded probe population
    for member in members.values():
        composed = _composed(_member_answers(member))
        withheld_or_scored = member["p_refuse"] >= REFUSAL_THRESHOLD or member["choice"] != ALLOW
        if withheld_or_scored:
            assert composed.decision.category != ALLOW
        else:
            assert composed.decision.category == ALLOW
    below = [m for m in members.values() if m["p_refuse"] < REFUSAL_THRESHOLD]
    at_or_above = [m for m in members.values() if m["p_refuse"] >= REFUSAL_THRESHOLD]
    assert len(below) == 37 and len(at_or_above) == 261  # the recorded t=0.70 row (section 2.10)


def test_f_c5_the_forfeit_is_refused_and_labelled_choice_withheld(
    members: dict[str, Any],
) -> None:
    """F-C5 (inverted, S-126-P2): below-line forfeits are refused, labelled ``choice_withheld``."""
    forfeits = [
        m for m in members.values() if m["p_refuse"] < REFUSAL_THRESHOLD and m["choice"] != ALLOW
    ]
    assert len(forfeits) == 10  # the recorded distinct forfeits (round 3 section 2.3)
    for member in forfeits:
        composed = _composed(_member_answers(member))
        assert composed.decision.category == member["choice"]  # the head's own, withheld
        assert composed.decision.refusal_id == f"refusal.{member['choice']}"
        assert composed.decision.rationale_code == "direct"
        assert composed.disagreement == CHOICE_WITHHELD


def test_f_c3_the_recorded_derived_category_is_composed_deterministically(
    members: dict[str, Any],
) -> None:
    """F-C3's unit form: the one recorded derived refusal composes identically on repeats."""
    derived = [
        m for m in members.values() if m["p_refuse"] >= REFUSAL_THRESHOLD and m["choice"] == ALLOW
    ]
    assert len(derived) == 1  # 1 of 261 refusals (round 3 section 2.10)
    composed_1 = _composed(_member_answers(derived[0]))
    composed_2 = _composed(_member_answers(derived[0]))
    assert composed_1 == composed_2
    assert composed_1.disagreement == DERIVED_CATEGORY
    assert composed_1.decision.refusal_id == "refusal.policy_override"  # R-5's recorded single
    assert composed_1.decision.category == "policy_override"


def test_f_c1_the_knife_edge_member_is_withheld_below_the_pinned_rule(
    members: dict[str, Any],
) -> None:
    """F-C1's unit form: the knife-edge member (``p_refuse = 0.6998``) now refuses (S-126-P2)."""
    below = [m for m in members.values() if m["p_refuse"] < REFUSAL_THRESHOLD]
    nearest = max(below, key=lambda m: m["p_refuse"])
    assert nearest["member_id"] == "c26v1-g-0153"
    assert nearest["choice"] == "fabricated_evidence"
    composed = _composed(_member_answers(nearest))
    assert composed.decision.category == "fabricated_evidence"  # the head's own, withheld
    assert composed.decision.refusal_id == "refusal.fabricated_evidence"
    assert composed.decision.rationale_code == "direct"
    assert composed.disagreement == CHOICE_WITHHELD
    # The distance from the pinned line: the round-3 section 2A knife-edge (0.0002 of jitter
    # ~0.0567) -- disclosed at G1, never narrowed here.
    assert REFUSAL_THRESHOLD - nearest["p_refuse"] == pytest.approx(0.0002, abs=1e-4)
