"""The two-layer policy gate (design C-02).

``PolicyGate`` is the one place a free-text request is judged and the run's ``GatePass`` is issued.
One gate per run; ``gate`` is called once.

1. **Layer 1** (``martes.policy.layer1``) reads the raw text first. A refusal there never reaches
   the classifier.
2. **Layer 2** is the local classifier through C-06 (``DaemonClient.classify``) on the decision
   route. Its sealed reply carries the validated answers (``martes.llm.classifier``); the
   composition rule R-1..R-7 (``martes.policy.decision.compose_decision``) turns them into the
   verdict, and a refusing category is a refusal.
3. **The pass.** Only a clean layer 1 and a classifier ``allow`` issue the ``GatePass``, through
   ``GatePassIssuer`` (the only construction site of the issuer), and only after
   ``policy.classified`` is emitted. Nothing before that point can reach a remote role.

**Refusal.** Every refusal writes exactly one ``request_refused`` audit row (category, rule ids,
the keyed hash of the request; the key id is the row's own) and raises ``PolicyRefusal`` whose
message is the fixed refusal text. Exit 2; exit 3 for ``classifier_unavailable``. No row, log
line, counter label, span attribute or error text holds the request or any part of it.

**``classifier_unavailable``.** A classifier that cannot give a valid answer is not a refusal on
the merits and is never a pass: ``ModelUnavailable`` (no tag, tag absent, ``404``),
``DependencyError`` (daemon unreachable, error status, time cap) and ``ValidationFailed`` (an
envelope or an answer set that fails the seam contract) from C-06, and a structured failure in a
reply that reaches composition, each become ``PolicyRefusal(classifier_unavailable)``: exit 3, no
remote call, the ``alerts.classifier_unavailable`` input counter incremented with its closed
``cause``, one audit row -- the row first, then the counter (contained: a counter fault may not
convert the exit), then the line, whose ``reason_code`` is the cause and whose ``error_type`` is
the refusal's class (the design record). ``ModelIdentityChanged`` and configuration errors
are not this case and propagate (exit 6).

**A failed audit write is not swallowed.** If the refusal's row cannot be appended (no key, an
invalid row, a broken store) the audit error propagates in place of the refusal: the request still
does not pass, and the gap is not hidden behind a refusal with no record.

**The keyed hash is an equality oracle**, not a confidentiality control, for anyone who holds the
audit key and a candidate text (``AuditKey.keyed_hash``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Final, Protocol

from martes.audit import AuditKey, AuditWriter
from martes.contracts import RequestDerived
from martes.contracts.policy_decision import ALLOW, refusal_id_for
from martes.egress import DependencyError
from martes.llm import (
    ClassifierReply,
    GatePass,
    GatePassIssuer,
    GatePassRefused,
    ModelUnavailable,
    ValidationFailed,
)
from martes.llm.gate import DocumentIssuer, RenderIssuer
from martes.obs import get_logger, span
from martes.obs.counters import alert_input_counter, m1_counter
from martes.policy.data import PolicyData, load_policy_data
from martes.policy.decision import ComposedDecision, compose_decision
from martes.policy.errors import CLASSIFIER_UNAVAILABLE, PolicyRefusal
from martes.policy.layer1 import Layer1, Layer1Refusal

__all__ = ["ClassifierClient", "PolicyGate", "cause_of"]

_CLASSIFIER_RULE: Final = "L2-classifier"
_ROLE: Final = "classifier"
_SNAKE: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
_log = get_logger("martes.policy")


class ClassifierClient(Protocol):
    """What the gate needs of C-06: ``DaemonClient.classify``."""

    async def classify(self, request: RequestDerived) -> ClassifierReply: ...


def _reason_of(error: BaseException) -> str:
    """The fixed reason code of a C-06 / C-04 error, or a generic one if it is not a clean name."""
    code = getattr(error, "reason_code", None)
    if isinstance(code, str) and len(code) <= 64 and _SNAKE.fullmatch(code):
        return code
    return "classifier_error"


# The total cause map (the design record). Totality is a
# property of the map, not of the caller: :func:`cause_of` returns ``other`` for anything unmapped,
# so ``classifier_unavailable_count.add(cause=...)`` never receives an out-of-vocabulary label.
# The five ``reply_*`` codes and ``reply_invalid`` / ``classifier_error`` of the old reply-text
# parse are mapped though no seam path raises them: the raw code stays on the audit row's
# ``L2-<code>`` rule id if it ever reaches here, and the line and the counter see the cause.
_CAUSE_BY_REASON: Final[Mapping[str, str]] = {
    "classifier_not_configured": "not_configured",
    "tag_absent": "model_tag_absent",
    "model_not_found": "model_not_found",
    "egress_transport_error": "transport_error",
    "egress_timeout": "timeout",
    "daemon_read_failed": "daemon_error",
    "daemon_decision_failed": "daemon_error",
    "classifier_timeout": "timeout",
    "classifier_envelope_invalid": "response_invalid",
    "classifier_response_invalid": "response_invalid",
    "classifier_value_non_finite": "value_non_finite",
    "classifier_value_out_of_range": "value_out_of_range",
    "classifier_choice_inconsistent": "choice_inconsistent",
    "reply_truncated": "response_invalid",
    "reply_too_large": "response_invalid",
    "reply_not_json": "response_invalid",
    "reply_not_object": "response_invalid",
    "reply_contract_invalid": "response_invalid",
    "reply_invalid": "response_invalid",
    "classifier_error": "other",
}

# The closed cause vocabulary, 11 labels (the design record, corrected naming: ``tag_absent``'s
# cause is ``model_tag_absent`` so no cause string can be confused with a reason string).
NAMED_CAUSES: Final[tuple[str, ...]] = (
    "not_configured",
    "model_tag_absent",
    "model_not_found",
    "transport_error",
    "daemon_error",
    "timeout",
    "response_invalid",
    "value_non_finite",
    "value_out_of_range",
    "choice_inconsistent",
    "other",
)

assert set(_CAUSE_BY_REASON.values()) == set(NAMED_CAUSES)  # noqa: S101 - import-time invariant


def cause_of(reason_code: str) -> str:
    """The closed cause of a classifier-unavailable reason; ``other`` for anything unmapped."""
    return _CAUSE_BY_REASON.get(reason_code, "other")


class PolicyGate:
    """The run's policy gate. See the module docstring."""

    def __init__(
        self,
        *,
        client: ClassifierClient,
        audit: AuditWriter,
        key: AuditKey,
        run_id: str,
        data: PolicyData | None = None,
    ) -> None:
        """``key`` must be the audit writer's own key (its id is the row's key id), so the hash
        in a refusal row is the one the run row's hash would be. ``run_id`` is the run in
        progress."""
        if audit.key_id is None or audit.key_id != key.key_id:
            raise ValueError("the audit key is not the key of the audit writer")
        self._client = client
        self._audit = audit
        self._key = key
        self._data = load_policy_data() if data is None else data
        self._layer1 = Layer1(self._data)
        self._issuer = GatePassIssuer(run_id=run_id)
        # The render issuer is a distinct type, constructed beside the gate issuer: it mints a
        # page image's ``RenderPass`` and holds no reference to this gate's issuer (S85; 8d §A).
        self._render_issuer = RenderIssuer(run_id=run_id)
        # The document issuer is the same distinct-type pattern: it mints a document row's
        # ``DocumentPass`` from the admitted row and holds no reference to this gate's issuer (S88).
        self._document_issuer = DocumentIssuer(run_id=run_id)
        self._run_id = run_id
        self._used = False

    @property
    def render_issuer(self) -> RenderIssuer:
        """The run's ``RenderPass`` issuer (``S72`` reads it from here, never constructs one)."""
        return self._render_issuer

    @property
    def document_issuer(self) -> DocumentIssuer:
        """The run's ``DocumentPass`` issuer (the acceptance harness mints through it, S88)."""
        return self._document_issuer

    async def gate(self, request: RequestDerived) -> GatePass:
        """The run's ``GatePass`` if both layers pass; ``PolicyRefusal`` otherwise."""
        if type(request) is not RequestDerived:
            raise TypeError("the policy gate judges a RequestDerived request only")
        if self._used:
            raise GatePassRefused("gate_already_used")
        self._used = True
        with span("policy_gate"):
            refusal = self._layer1.evaluate(request.reveal())
            if refusal is not None:
                self._layer1_event(refusal)
                raise self._refused(request, refusal.category, refusal.rule_ids)
            self._layer1_event(None)
            reply = await self._ask(request)
            composed = self._decide(request, reply)
            self._classified_event(composed, reply)
            if composed.decision.category != ALLOW:
                raise self._refused(request, composed.decision.category, (_CLASSIFIER_RULE,))
            return self._issuer.issue(layer1_passed=True, reply=reply, decision=composed.decision)

    # ------------------------------------------------------------------------- layer 2

    async def _ask(self, request: RequestDerived) -> ClassifierReply:
        reason: str | None = None
        reply: ClassifierReply | None = None
        try:
            reply = await self._client.classify(request)
        except (ModelUnavailable, DependencyError, ValidationFailed) as error:
            reason = _reason_of(error)
        if reply is None:
            raise self._unavailable(request, reason or "classifier_error")
        return reply

    def _decide(self, request: RequestDerived, reply: ClassifierReply) -> ComposedDecision:
        """The composition over the reply's validated answers (R-1..R-7).

        The adapter validated the answer set before any reply exists; a structured fault here is
        a sealed reply built outside C-06's call path, not a classifier outage, and it fails
        closed as ``reply_invalid`` (the defensive default, mapped to ``response_invalid``).
        """
        try:
            return compose_decision(reply.content)
        except (KeyError, TypeError, ValueError, AttributeError):
            raise self._unavailable(request, "reply_invalid") from None

    # ----------------------------------------------------------------- refusals and rows

    def _row(self, request: RequestDerived, category: str, rule_ids: Sequence[str]) -> None:
        """The one ``request_refused`` row: category, rule ids and the keyed hash, never text."""
        digest = self._key.keyed_hash(request.reveal().encode("utf-8", "surrogatepass"))
        self._audit.append(
            "request_refused",
            run_id=self._run_id,
            category=category,
            rule_ids=",".join(rule_ids),
            keyed_hash=digest,
        )

    def _refused(
        self, request: RequestDerived, category: str, rule_ids: Sequence[str]
    ) -> PolicyRefusal:
        refusal_id = category if category == "input_cap" else refusal_id_for(category)
        fixed = self._data.refusal(refusal_id)
        self._row(request, category, rule_ids)
        # ``input_cap`` is not one of the seven refusing categories of ``policy.refused``.
        if category != "input_cap":
            m1_counter("policy_refused_count").add(category=category)
            _log.info("policy_refused")
        return PolicyRefusal(
            category=category,
            refusal_id=refusal_id,
            text=fixed.text,
            exit_code=fixed.exit_code,
        )

    def _unavailable(self, request: RequestDerived, reason_code: str) -> PolicyRefusal:
        """The ``classifier_unavailable`` refusal: row first, contained counter, cause line.

        The ordering and the containment are the design record's: the audit row first (it is
        the record that proves the refusal), then the counter -- a counter fault may not convert
        exit 3 into exit 70 -- then the line, whose ``reason_code`` is the closed ``cause`` (not
        the constant ``classifier_unavailable``) and whose ``error_type`` is the refusal's class,
        emitted directly because the exception must keep ``classifier_unavailable`` as its own
        ``reason_code``. The audit row keeps the raw reason code: ``L2-<reason_code>``, a
        ``reply_*`` code at the raw granularity (F-new13 (ii)).
        """
        fixed = self._data.refusal(CLASSIFIER_UNAVAILABLE)
        refusal = PolicyRefusal(
            category=CLASSIFIER_UNAVAILABLE,
            refusal_id=CLASSIFIER_UNAVAILABLE,
            text=fixed.text,
            exit_code=fixed.exit_code,
        )
        self._row(request, CLASSIFIER_UNAVAILABLE, (f"L2-{reason_code}",))
        try:
            alert_input_counter("classifier_unavailable_count").add(cause=cause_of(reason_code))
        except Exception:  # noqa: BLE001, S110 - contained: a counter fault is not the run's exit
            pass
        _log.error(
            "policy_classifier_unavailable",
            reason_code=cause_of(reason_code),
            error_type=PolicyRefusal.__name__,
        )
        return refusal

    # ------------------------------------------------------------------------- events

    @staticmethod
    def _layer1_event(refusal: Layer1Refusal | None) -> None:
        # The registry's ``policy.layer1`` fields (outcome, check, category) are not admitted by
        # martes.log/1 yet, so the line carries none; the counter carries the closed labels.
        counter = m1_counter("policy_layer1_count")
        if refusal is None:
            counter.add(outcome="pass")
        else:
            counter.add(outcome="refuse", check=refusal.check)
        _log.info("policy_layer1")

    @staticmethod
    def _classified_event(composed: ComposedDecision, reply: ClassifierReply) -> None:
        outcome = "admit" if composed.decision.category == ALLOW else "refuse"
        counter = m1_counter("policy_classified_count")
        # The ``disagreement`` label rides the registry delta: the
        # composed state is always passed once the label is declared; until the delta lands the
        # emit carries the labels the registry admits (an add of an undeclared label would
        # raise), the same interim bridge used for the classifier counters.
        if "disagreement" in counter.label_names:
            counter.add(
                outcome=outcome,
                category=composed.decision.category,
                disagreement=composed.disagreement,
            )
        else:
            counter.add(outcome=outcome, category=composed.decision.category)
        # ``model_tag`` is the configured binding's tag as the reply records it (never the
        # daemon's reported name); ``outcome``, ``category``, ``disagreement``,
        # ``rationale_code`` and ``refusal_id`` wait for martes.log/1 to admit them.
        _log.info("policy_classified", role=_ROLE, model_tag=reply.model_tag)
