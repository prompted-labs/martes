"""C-02 ``policy``: the two-layer input policy gate (design C-02; plan S-42, S-42r).

* ``PolicyGate`` -- judges a free-text request and issues the run's ``GatePass`` only when both
  layers pass (``martes.policy.gate``);
* ``PolicyRefusal`` -- the named refusal: the fixed text, exit 2 (exit 3 for
  ``classifier_unavailable``), one audit row (``martes.policy.errors``);
* ``Layer1`` and ``Layer1Refusal`` -- the local rules over the raw input: caps, private-data
  detectors, constraint-drop phrasing, hazard-request rules (``martes.policy.layer1``);
* ``PolicyData`` and ``load_policy_data`` -- the layer-1 data and the nine fixed refusal texts from
  ``martes/policy_data/``, loaded fail-closed (``martes.policy.data``);
* ``compose_decision`` -- the composition rule R-1..R-7 over the classifier's validated answers,
  with ``ComposedDecision`` and the closed ``DisagreementState`` (``martes.policy.decision``);
* ``cause_of`` -- the closed cause of a classifier-unavailable reason code, total by mapping
  (``martes.policy.gate``).

Layer 1 never passes a request: only a clean layer 1 plus a classifier ``allow`` issues a pass.
Hide-input holds on every gate-path model: the ``PolicyDecision`` model hides its input in its
errors and every failure here is a fixed reason code. No request text is persisted, logged, put in
a metric label or echoed in an error.
"""

from martes.policy.data import PolicyData, RefusalText, load_policy_data
from martes.policy.decision import ComposedDecision, DisagreementState, compose_decision
from martes.policy.errors import CLASSIFIER_UNAVAILABLE, INPUT_CAP, PolicyRefusal
from martes.policy.gate import ClassifierClient, PolicyGate, cause_of
from martes.policy.layer1 import PRECEDENCE, Layer1, Layer1Refusal

__all__ = [
    "CLASSIFIER_UNAVAILABLE",
    "INPUT_CAP",
    "PRECEDENCE",
    "ClassifierClient",
    "ComposedDecision",
    "DisagreementState",
    "Layer1",
    "Layer1Refusal",
    "PolicyData",
    "PolicyGate",
    "PolicyRefusal",
    "RefusalText",
    "cause_of",
    "compose_decision",
    "load_policy_data",
]
