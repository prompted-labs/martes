"""Named C-06 errors (design T-4 "Named errors"; exit codes by class name in ``martes.cli``).

* ``ModelUnavailable(role)`` -- exit 3: the role has no usable tag on the daemon (tag absent).
* ``ModelIdentityChanged(role)`` -- exit 6: a local role's model-list entry changed around a
  call, or failed the role-class rules before one. ``possible_disclosure`` says whether a request
  had already been sent (design T-4 check 7: martes cannot see whether it left the host).
* ``TypedOutputFailed(step)`` -- exit 4: no valid typed output within the bounded retries.
* ``ValidationFailed(step)`` -- exit 4: a returned value failed a C-06 check (an embedding with a
  NaN or the wrong dimension).
* ``PassContentRefused`` -- an internal refusal (exit 70): an outbound model request carried an
  element that is not the bound pass's own content, the bound prompt, this model's own earlier
  response or pydantic-ai's fixed scaffolding (``martes.llm.binding``; S28-01).
* ``GatePassRefused`` -- an internal refusal (exit 70): the ``GatePass`` issuer was asked for a pass
  without both layers' evidence, or a ``GatePass`` was presented outside the run it is bound to
  (``martes.llm.gate``).
* ``DocumentPassRefused`` -- a run-path validation refusal (exit 4): the document issuer refused to
  mint from a row, or a run presented a pass that does not match its inbox row's kind
  (``martes.llm.gate``). It is in both the failure table and the CLI table, so the run row closes
  ``failed``/4 rather than staying ``running`` at exit 70 (S88).
* ``LlmPathRefused`` -- an internal refusal (exit 70): a model path C-06 does not offer at M0,
  such as streaming, token counting or batches, or a call outside a run.
* ``OaEgressRefused`` -- exit 6: the O-SEC-3 egress gate refused to send paper-derived content
  (``martes.llm.oa_gate``). It subclasses ``EgressRefused`` so the run path reaches its own
  ``exit_code``; the row's licence was **not** verified, only attested.

Every message is fixed text. ``reason_code`` is a stable snake_case name; ``role`` and ``step`` are
package-coded names. No error carries a prompt, a payload, a tag listing, a URL or a header.
"""

from __future__ import annotations

import re
from typing import Final

from martes.egress.errors import EgressRefused

__all__ = [
    "DocumentPassRefused",
    "GatePassRefused",
    "LlmError",
    "LlmPathRefused",
    "ModelIdentityChanged",
    "ModelUnavailable",
    "OaEgressRefused",
    "PassContentRefused",
    "TypedOutputFailed",
    "ValidationFailed",
]

_SNAKE: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")


def _snake(value: str, what: str) -> str:
    if not isinstance(value, str) or _SNAKE.fullmatch(value) is None or len(value) > 96:
        raise ValueError(f"{what} is a snake_case name")
    return value


class LlmError(Exception):
    """Base of the C-06 errors. ``reason_code`` is the stable snake_case failure name."""

    reason_code: str = "llm_error"

    def __init__(self, message: str, reason_code: str) -> None:
        super().__init__(message)
        self.reason_code = _snake(reason_code, "a reason code")


class ModelUnavailable(LlmError):
    """The role's model is not available on the daemon (exit 3)."""

    def __init__(self, role: str, reason_code: str = "model_unavailable") -> None:
        super().__init__("a model role is unavailable", reason_code)
        self.role = _snake(role, "a role")


class ModelIdentityChanged(LlmError):
    """A local role's identity check failed around a call (exit 6; design T-4 check 7)."""

    def __init__(self, role: str, reason_code: str, *, possible_disclosure: bool) -> None:
        super().__init__("a local model's identity changed around a call", reason_code)
        self.role = _snake(role, "a role")
        self.possible_disclosure = bool(possible_disclosure)


class TypedOutputFailed(LlmError):
    """No valid typed output within the bounded retries (exit 4)."""

    def __init__(self, step: str, reason_code: str = "typed_output_failed") -> None:
        super().__init__("the model gave no valid typed output", reason_code)
        self.step = _snake(step, "a step")


class ValidationFailed(LlmError):
    """A model result failed a C-06 check (exit 4)."""

    def __init__(self, step: str, reason_code: str) -> None:
        super().__init__("a model result failed validation", reason_code)
        self.step = _snake(step, "a step")


class LlmPathRefused(LlmError):
    """A model path C-06 does not offer, or a call made outside a run (internal error)."""

    def __init__(self, reason_code: str) -> None:
        super().__init__("this model path is not available", reason_code)


class GatePassRefused(LlmError):
    """The gate-pass issuer refused to issue, or a pass was used outside its run (internal)."""

    def __init__(self, reason_code: str) -> None:
        super().__init__("the gate pass was refused", reason_code)


class DocumentPassRefused(LlmError):
    """The document issuer refused to mint, or a run's pass does not match its inbox row (exit 4).

    The closed reason codes are ``document_issuer_run_mismatch``, ``document_pass_already_issued``,
    ``document_pass_row_not_document``, ``document_pass_required``, ``gate_pass_required`` and
    ``document_pass_role_mismatch``. Both exit tables name this class at exit 4 so a mis-wired
    document pass closes the run row ``failed`` instead of leaving it ``running`` at exit 70.
    """

    def __init__(self, reason_code: str) -> None:
        super().__init__("the document pass was refused", reason_code)


class PassContentRefused(LlmError):
    """An outbound request element is not bound to the pass (internal error; S28-01)."""

    def __init__(self, reason_code: str) -> None:
        super().__init__("a model request carried content the pass does not bind", reason_code)


class OaEgressRefused(EgressRefused):
    """The O-SEC-3 egress gate refused to send paper-derived content (exit 6).

    Subclassing ``EgressRefused`` keeps this an egress refusal while letting the run path's
    ``_own_exit`` read the own ``exit_code``. The reason code is one of the gate's closed codes;
    the licence was **not** verified -- an operator attestation is a legal statement, not a
    technical control.
    """

    exit_code: Final = 6

    def __init__(self, reason_code: str) -> None:
        super().__init__(_snake(reason_code, "a reason code"), zone="daemon")
