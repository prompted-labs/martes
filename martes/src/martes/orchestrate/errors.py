"""The named errors C-19 defines itself (design T-4 "Named errors"; plan S-47).

``SpendCapReached`` is the one: the spend ceiling of a run was reached before a remote call that
still had to be made (exit 7). Its message is fixed and carries no number, tag or request value.
The optional ``stage`` is an attribute only — the stage whose call was refused — never part of
the message. The CLI table maps it by class name (``martes.cli.exit_codes``); the registry names
its failure reason ``spend_cap_reached`` (``obs/schema/m1_events.json``, ``error_type_for_reason``).
"""

from __future__ import annotations

from typing import Final

__all__ = ["SPEND_CAP_REASON", "SpendCapReached"]

SPEND_CAP_REASON: Final = "spend_cap_reached"


class SpendCapReached(Exception):
    """The run's spend ceiling was reached (exit 7). ``reason_code`` is a fixed name.

    ``stage`` (when the caller knows it) names the stage whose call the cap refused; it rides
    the exception as an attribute so a caller can attribute the stop, and never the message.
    """

    exit_code: Final[int] = 7
    reason_code: Final[str] = SPEND_CAP_REASON

    def __init__(self, *, stage: str | None = None) -> None:
        super().__init__("the spend cap for this run was reached")
        self.stage = stage
