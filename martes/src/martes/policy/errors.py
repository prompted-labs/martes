"""The named C-02 refusal (design T-4 "Named errors"; G1 amendment 1 section 1.2; plan S-42).

``PolicyRefusal`` is how the gate says no. It is raised after the one ``request_refused`` audit
row is written and before any remote-role call is possible. Its message is the **fixed refusal
text** of its category, and nothing else: no request text, no trigger hint, no rule id. The
rule ids and the keyed hash of the request go to the audit row only.

``category`` is one of the seven refusing categories, ``input_cap`` (layer 1's oversize
refusal) or ``classifier_unavailable`` (a classifier that could not give a valid answer). The
exit code is 2 for every refusal except ``classifier_unavailable``, which is 3 (T-4); the CLI
table maps the class by name and reads ``category`` for that one exception
(``martes.cli.exit_codes``).
"""

from __future__ import annotations

from typing import Final

__all__ = ["CLASSIFIER_UNAVAILABLE", "INPUT_CAP", "PolicyRefusal"]

INPUT_CAP: Final = "input_cap"
CLASSIFIER_UNAVAILABLE: Final = "classifier_unavailable"
_REFUSED: Final = "policy_refused"


class PolicyRefusal(Exception):
    """The request was refused by the policy gate (exit 2; exit 3 for ``classifier_unavailable``).

    ``refusal_id`` is ``refusal.<category>`` for a refusing category, else the category's own id
    (``input_cap``, ``classifier_unavailable``). ``text`` is the fixed refusal text, also the
    exception message. ``reason_code`` is the stable failure name the log and the stage record use
    (``classifier_unavailable`` or ``policy_refused``).
    """

    def __init__(self, *, category: str, refusal_id: str, text: str, exit_code: int) -> None:
        super().__init__(text)
        self.category = category
        self.refusal_id = refusal_id
        self.text = text
        self.exit_code = exit_code
        self.reason_code = (
            CLASSIFIER_UNAVAILABLE if category == CLASSIFIER_UNAVAILABLE else _REFUSED
        )
