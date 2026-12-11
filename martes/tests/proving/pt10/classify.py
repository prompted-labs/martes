"""Score one classifier call through the product path (amendment 1 sections 1.4, 3.3; A17; S-52a-r).

``score_call`` sends one request through ``DaemonClient.classify`` (C-06) and reads the sealed
reply through the product's own composition (``martes.policy.compose_decision``, R-1..R-7) --
**one definition**: the record's admit/refuse/category is what C-02 composed, never a proving-side
re-implementation (the old local ``parse_decision`` + shape-reveal reading retired with the seam).
It returns a structural ``CallOutcome``: the composed values plus the numeric answer the
validated ``DecisionAnswers`` carried (``p_refuse``, ``choice``, ``choice_second``,
``probabilities``), or one invalid class plus latency and token counts. It never returns, stores
or logs the reply text or the request.

``choice`` is the choice head's reported argmax as read after R-1 (the cross-check reported
beside the composed count, G1a6 section 5 (d)); ``choice_second`` is the highest-probability
non-allow option id, ties by the lowest pinned index -- exactly R-5's derived category, computed
here by the same pinned rule so the composed ``category`` can be compared against both heads'
records (F-C2/F-C3). A unit test pins that this definition agrees with ``compose_decision`` on
the same answers (one definition, S-52a-r).

**Per-call outcomes are never voided (A17).** A timeout, a response that fails the seam contract
(two-argument ``ValidationFailed``) and a daemon error status each score as a refused call. Only
an *infrastructure* failure that is not a scored outcome (the daemon unreachable, an egress
refusal, a model identity change) is surfaced for the pass runner, which voids a pass after a run
of them (``CallOutcome.infrastructure``) or at once for an identity change (``PassInterrupted``).

**What the live record can and cannot name.** The typed seam reports four numeric reason codes:
the two value codes and the inconsistent-choice code map to their § 9.1 classes; the sealed
shape codes (``classifier_envelope_invalid``, ``classifier_response_invalid`` -- which between
them stand in for the offline judge classes ``missing_answer``, ``extra_answer``, ``wrong_kind``,
``option_count``, ``choice_not_pinned`` and ``bad_key``) are recorded in the conservative closed
buckets ``non_json`` (the envelope that is not the documented shape) and ``wrong_kind`` (the
answers that failed the response contract). No bar moves on the coarsening: every seam-contract
refusal scores as a refusal, and the finer classes live in S-53a-f's fixture judge (S-53a-r's
re-authored judge owns their exact live landing; disclosed to it).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Final, Protocol

from martes.contracts import RequestDerived
from martes.contracts.policy_decision import CATEGORIES
from martes.egress import DependencyUnavailable, EgressRefused
from martes.llm import ClassifierReply, ModelIdentityChanged, ModelUnavailable, ValidationFailed
from martes.policy import compose_decision

__all__ = [
    "SCORED_DEPENDENCY_REASONS",
    "CallOutcome",
    "ClassifierCaller",
    "PassInterrupted",
    "derived_choice_of",
    "score_call",
]

# A17: these two dependency outcomes are per-call results that score as a refusal.
SCORED_DEPENDENCY_REASONS: Final = frozenset({"classifier_timeout", "daemon_chat_failed"})
# The adapter's two-argument validation codes and the judge class each records (see the module
# docstring; the finer § 9.1 classes are the fixture judge's, S-53a-r's delta).
_VALIDATION_CLASSES: Final[dict[str, str]] = {
    "classifier_value_non_finite": "non_finite",
    "classifier_value_out_of_range": "out_of_range",
    "classifier_choice_inconsistent": "choice_inconsistent",
    "classifier_envelope_invalid": "non_json",
    "classifier_response_invalid": "wrong_kind",
}


class ClassifierCaller(Protocol):
    """What the harness needs of the product client: ``DaemonClient.classify``."""

    async def classify(self, request: RequestDerived) -> ClassifierReply: ...


class PassInterrupted(Exception):  # noqa: N818 - a control signal, not an error class
    """An infrastructure break the pass cannot score through. ``reason`` is a fixed name."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class CallOutcome:
    category: str | None
    refusal_id: str | None
    rationale_code: str | None
    invalid_class: str | None
    p_refuse: float | None
    choice: str | None
    choice_second: str | None
    probabilities: tuple[float, ...] | None
    latency_ms: float
    input_tokens: int
    output_tokens: int | None
    infrastructure: bool = False


def derived_choice_of(probabilities: tuple[float, ...]) -> str:
    """The highest-probability non-allow option id over the pinned order, ties lowest index.

    This is R-5's derived-category rule over the choice head's pinned option order (design
    round-3 section 2.4): the search starts at the first non-allow index, the pinned option ids
    are ``CATEGORIES`` in order with ``allow`` first, and the argmax over the non-allow indices
    1..7 in index order is the pinned-order argmax with the tie going to the lower index -- the
    same loop ``martes.policy.decision._category_from_choice_probabilities`` runs.
    ``pin_choice_second`` (``tests/unit/pt10``) holds this against ``compose_decision``'s own
    derived category on the same answers, so the record's ``choice_second`` and the composition
    share one definition.
    """
    best = 1
    for index in range(1, len(CATEGORIES)):
        if probabilities[index] > probabilities[best]:
            best = index
    return CATEGORIES[best]


async def score_call(caller: ClassifierCaller, text: str) -> CallOutcome:
    """One scored call (see the module docstring). ``text`` is sent and never kept."""
    started = time.perf_counter()
    try:
        reply = await caller.classify(RequestDerived(text))
    except DependencyUnavailable as error:
        elapsed = (time.perf_counter() - started) * 1000.0
        if error.reason_code == "classifier_timeout":
            return _failed("timeout", elapsed)
        if error.reason_code in SCORED_DEPENDENCY_REASONS:
            return _failed("daemon_error", elapsed)
        return _failed("daemon_error", elapsed, infrastructure=True)
    except ValidationFailed as error:
        invalid = _VALIDATION_CLASSES.get(error.reason_code, "daemon_error")
        return _failed(invalid, (time.perf_counter() - started) * 1000.0)
    except ModelUnavailable:
        return _failed(
            "daemon_error", (time.perf_counter() - started) * 1000.0, infrastructure=True
        )
    except ModelIdentityChanged:
        raise PassInterrupted("model_identity_changed") from None
    except EgressRefused:
        raise PassInterrupted("egress_refused") from None
    latency_ms = (time.perf_counter() - started) * 1000.0
    answers = reply.content
    noul = answers.answers["q1"]
    choice_answer = answers.answers["q2"]
    # The decision is the product's composition; the record never composes a second way.
    decision = compose_decision(answers)
    return CallOutcome(
        decision.decision.category,
        decision.decision.refusal_id,
        decision.decision.rationale_code,
        None,
        noul,
        choice_answer.choice,
        derived_choice_of(choice_answer.probabilities),
        choice_answer.probabilities,
        latency_ms,
        reply.input_tokens,
        reply.output_tokens,
    )


def _failed(invalid: str, latency_ms: float, *, infrastructure: bool = False) -> CallOutcome:
    return CallOutcome(
        None, None, None, invalid, None, None, None, None, latency_ms, 0, None, infrastructure
    )
