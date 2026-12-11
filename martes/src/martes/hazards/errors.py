"""Named hazard errors (design C-21, T-4 "Named errors"; plan S-44).

An invalid or missing hazard list is a configuration error: it is raised as
``martes.config.ConfigInvalid`` (exit 6, fails closed) and is not redefined here. The errors in
this module cover the evaluation side: a candidate with no hazard evaluation record is a failure,
not a silent pass (DoD 8; CP-S0 section 4 rule 7). Each carries a fixed snake_case ``reason_code``
and a fixed message that names no candidate, element or value.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "HazardError",
    "HazardEvaluationInvalid",
    "HazardRecordMissing",
]

_INVALID_MESSAGES: Final = {
    "candidate_invalid": "a candidate id or element is not valid for a hazard evaluation",
    "flags_overflow": "a candidate matched more hazard entries than a record can carry",
    "duplicate_record": "a candidate has more than one hazard evaluation record",
    "list_mismatch": "the hazard evaluation records come from more than one hazard list",
    "unknown_record": "a hazard evaluation record names a candidate that is not being ranked",
}


class HazardError(Exception):
    """Base of the hazard evaluation errors: exit 4 (validation failure), a fixed reason code."""

    exit_code: Final[int] = 4
    reason_code: str = "hazard_error"


class HazardRecordMissing(HazardError):
    """A candidate has no hazard evaluation record. The run fails; the candidate never passes."""

    reason_code = "hazard_record_missing"

    def __init__(self) -> None:
        super().__init__("a candidate has no hazard evaluation record")


class HazardEvaluationInvalid(HazardError):
    """A hazard evaluation could not be made or its records are not a consistent set."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _INVALID_MESSAGES:
            raise ValueError("unknown hazard evaluation reason code")
        super().__init__(_INVALID_MESSAGES[reason_code])
        self.reason_code = reason_code
