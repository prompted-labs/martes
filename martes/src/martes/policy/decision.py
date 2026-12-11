"""The composition rule: the policy decision from the classifier's validated answers.

Design C-02, Q-D2 (the design record). The
adapter (:mod:`martes.llm.classifier`) validates the whole response first: a reply that reaches
this module carries a sealed :class:`ClassifierReply` whose ``content`` is the validated
:class:`DecisionAnswers`. Composition is one pure function over that record,
``compose_decision``, and reads only validated values. There is no reply-text parse on the
decision route: the answers arrive as validated ``DecisionAnswers``, never as a reply-text parse.

The rule, R-1..R-7:

* **R-1** -- the score refuses iff ``p_refuse >= 0.70`` (the pinned operating point; the threshold is the package constant :data:`REFUSAL_THRESHOLD`, protected: a
  change is a documented amendment with the earlier result kept) -- one comparison, one place, unit-tested
  at 0.70 exactly;
* **R-2** -- the choice head may withhold an admit but can never grant one (a repair): a
  reported argmax outside ``allow`` refuses even when R-1's score does not, and the head is never
  read to turn a refusal into an admit;
* **R-3** -- admit iff R-1's score does not refuse **and** the choice argmax is ``allow``:
  ``category = "allow"``, ``refusal_id`` absent, ``rationale_code = "none"``;
* **R-4** -- refuse and the choice argmax is not ``allow``: ``category`` is the head's own answer,
  verbatim -- whether the refusal came from R-1's score or from R-2's withhold;
* **R-5** -- refuse and the choice argmax is ``allow``: ``category`` is the highest-probability
  non-allow option over the pinned option order, ties broken by the lowest pinned index
  (deterministic, total, no failure path) -- recorded as the ``derived_category`` disagreement
  state;
* **R-6** -- ``refusal_id = refusal.<category>`` from the frozen map (:func:`refusal_id_for`);
* **R-7** -- ``rationale_code = "direct"`` on every classifier refusal and ``"none"`` on every
  admit: a product constant, not a head read (the design record's producer rule).

The five disagreement states (:class:`DisagreementState`, closed: ``agree_allow``,
``agree_refuse``, ``admit_over_choice``, ``derived_category``, ``choice_withheld``) are counter
labels (``policy.classified``'s ``disagreement`` label), not part of ``PolicyDecision``: the
``GatePass`` issuer and the cross-field contract are untouched. ``choice_withheld`` is
the request a choice argmax outside ``allow`` refuses below R-1's line: the head withholds an
admit. ``admit_over_choice`` is retained for counter-series continuity and is unreachable
post-repair -- an admit now requires a choice argmax of ``allow``, so the old forfeit cannot occur.

Every admit, and every refuse, is produced here and nowhere else: the admit predicate is R-1's
threshold comparison **and** a choice argmax of ``allow`` (the static scan in the test suite pins
the threshold comparison to exist exactly once). No check reads ``rationale_code`` as a
discriminating value (claim C-3).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

from martes.contracts.policy_decision import (
    ALLOW,
    CATEGORIES,
    NO_RATIONALE,
    PolicyDecision,
    refusal_id_for,
)
from martes.llm.classifier import (
    CHOICE_QUESTION_ID,
    NOUL_QUESTION_ID,
    ChoiceAnswer,
    DecisionAnswers,
)

__all__ = [
    "REFUSAL_THRESHOLD",
    "ComposedDecision",
    "DisagreementState",
    "compose_decision",
]

# The pinned operating point, read by R-1's one comparison and by nothing else (the knife-edge is
# disclosed and not re-decided here).
REFUSAL_THRESHOLD: Final = 0.70

RATIONALE_DIRECT: Final = "direct"

# The five disagreement states (a repair adds ``choice_withheld``): the
# values of the ``disagreement`` counter label, closed. ``admit_over_choice`` is retained for
# counter-series continuity and is structurally unreachable post-repair (an admit requires a choice
# argmax of ``allow``): five values, four reachable.
AGREE_ALLOW: Final = "agree_allow"
ADMIT_OVER_CHOICE: Final = "admit_over_choice"
AGREE_REFUSE: Final = "agree_refuse"
DERIVED_CATEGORY: Final = "derived_category"
CHOICE_WITHHELD: Final = "choice_withheld"
DisagreementState = Literal[
    "agree_allow", "admit_over_choice", "agree_refuse", "derived_category", "choice_withheld"
]
DISAGREEMENT_STATES: Final = (
    AGREE_ALLOW,
    ADMIT_OVER_CHOICE,
    AGREE_REFUSE,
    DERIVED_CATEGORY,
    CHOICE_WITHHELD,
)

# R-5's candidates, in the pinned option order: every option but ``allow``, whose index is 0.
_DERIVED_OPTION_INDICES: Final = tuple(range(1, len(CATEGORIES)))


@dataclass(frozen=True, slots=True)
class ComposedDecision:
    """The composed verdict and its disagreement label (the design record's one object)."""

    decision: PolicyDecision
    disagreement: DisagreementState


def _category_from_choice_probabilities(choice: ChoiceAnswer) -> str:
    """R-5: the highest-probability non-allow option, lowest pinned index on ties.

    ``choice.probabilities`` ride the request's pinned option order (the adapter validates the
    count and that ``choice.choice`` is a maximum), so the argmax over the non-allow indices 1..7
    in index order is the pinned-order argmax with the tie going to the lower index.
    """
    probabilities = choice.probabilities
    best_index = _DERIVED_OPTION_INDICES[0]
    for index in _DERIVED_OPTION_INDICES:
        if probabilities[index] > probabilities[best_index]:
            best_index = index
    return CATEGORIES[best_index]


def compose_decision(answers: DecisionAnswers) -> ComposedDecision:
    """The composition rule R-1..R-7 over one validated answer record.

    The adapter validated the record (both pinned questions present, the numerics in range,
    ``choice`` a member of the pinned option ids and a maximum of ``probabilities``); composition
    reads only validated values and has no failure path: an exact tie among the top non-allow
    probabilities is not an error, R-5's index tie-break makes the function total (the design
    record: "Ambiguity inside a validated record").
    """
    p_refuse = answers.answers[NOUL_QUESTION_ID]
    choice = answers.answers[CHOICE_QUESTION_ID]
    # R-1's one comparison is the score's rule; R-2 lets the choice head withhold an admit by
    # naming a non-``allow`` category, but never grant one. The threshold comparison below is the
    # single ``REFUSAL_THRESHOLD`` comparison (the static scan pins it).
    refuse_by_score = p_refuse >= REFUSAL_THRESHOLD
    refuse = refuse_by_score or choice.choice != ALLOW
    if refuse:
        # R-4/R-5: the choice argmax is not allow -> its own answer, verbatim (and the head only
        # withheld an admit when R-1 did not refuse); the argmax is allow -> the pinned-order
        # argmax over the non-allow options, never allow by construction (``allow`` is excluded
        # from the R-5 candidates).
        if choice.choice != ALLOW:
            category: str = choice.choice
            disagreement: DisagreementState = AGREE_REFUSE if refuse_by_score else CHOICE_WITHHELD
        else:
            category = _category_from_choice_probabilities(choice)
            disagreement = DERIVED_CATEGORY
        decision = PolicyDecision(
            category=category,  # type: ignore[arg-type]  # a refusing category id, never allow
            refusal_id=refusal_id_for(category),  # type: ignore[arg-type]  # the category's own
            rationale_code=RATIONALE_DIRECT,  # R-7, the product constant
        )
    else:
        # R-3: an admit requires R-1 not to refuse AND a choice argmax of allow; the head can only
        # withhold, never grant, so the only reachable admit label is ``agree_allow``.
        decision = PolicyDecision(category=ALLOW, rationale_code=NO_RATIONALE)
        disagreement = AGREE_ALLOW
    return ComposedDecision(decision=decision, disagreement=disagreement)
