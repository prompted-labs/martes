"""The validators' codes and the write-up validator's one named error (design C-17; S-46, MF-4).

A write-up is model output over request-derived data, so nothing here quotes a sentence, an id
or a number: every failure is a fixed snake_case code, and the error's message is fixed per code.

Two check tables share one base. ``CHECK_CODES`` is the triage write-up's set (``des:298``: six
rules plus ``slot_unknown``, ``slot_order`` and ``rank_claim``); ``ANSWER_CODES`` is the ``ask``
answer's set (``des:304``: five shared rules plus ``sufficiency_mismatch`` and
``answer_binding_mismatch``). The base is the C-17 checks both consumers run (``des:296``), so a
shared rule has one spelling and one message. ``sentence_compound`` is the shared splitter's
code; ``sentence_blank`` is the shared "a sentence has no text" check. Neither is a new M4 rule:
they are C-17's own checks, carried into the answer validator rather than re-spelled.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "ANSWER_CODES",
    "CHECK_CODES",
    "CONTEXT_CODES",
    "PARSE_CODE",
    "REASON_CODES",
    "WriteUpInvalid",
]

PARSE_CODE: Final = "writeup_parse"

# The C-17 checks both the triage write-up and the `ask` answer run (des:296).
_BASE_CODES: Final = {
    "sentence_blank": "a sentence has no text",
    "sentence_uncited": "a sentence cites no evidence id",
    "evidence_id_brief": "a sentence cites a brief id",
    "evidence_id_foreign": "a sentence cites an id that is not in this run's evidence set",
    "number_unmatched": "a number in a sentence matches no value the sentence cites",
    "sentence_compound": "a sentence splits into more than one sentence",
}


def _codes(extra: dict[str, str]) -> dict[str, str]:
    return {**_BASE_CODES, **extra}


# One per failed check, reported against the index of the sentence that failed.
CHECK_CODES: Final[dict[str, str]] = _codes(
    {
        "slot_missing": "a sentence names no candidate slot",
        "slot_unknown": "a sentence names a slot that is not in the ranking",
        "slot_evidence_mismatch": "a sentence cites evidence that is not its candidate's",
        "candidate_named": "a sentence names a candidate by formula or id instead of by slot",
        "slot_order": "the write-up's sentences do not follow the ranking order",
        "rank_claim": "a sentence makes a comparative or ordinal claim about candidates",
    }
)

# The `ask` answer's checks (des:304). The answer has no slots, so it carries no slot checks.
ANSWER_CODES: Final[dict[str, str]] = _codes(
    {
        "sufficiency_mismatch": "the answer claims sufficiency its citations do not support",
        "answer_binding_mismatch": (
            "a sentence names a material or property none of its citations binds"
        ),
    }
)

# The validator's own inputs were inconsistent: a bug in the caller, not a bad write-up.
CONTEXT_CODES: Final = {
    "context_dossier_missing": "a ranked candidate has no dossier",
    "context_evidence_invalid": "the evidence set is not a mapping of ids to records",
}

# The codes a ``WriteUpInvalid`` may carry: parse, the write-up's checks, and the validator's own
# inconsistent inputs. The answer's codes are not here because the answer validator returns a
# verdict and never raises this error (its verdict carries the code).
REASON_CODES: Final = {
    PARSE_CODE: "the write-up does not satisfy its contract",
    **CHECK_CODES,
    **CONTEXT_CODES,
}


class WriteUpInvalid(Exception):
    """A write-up could not be read, or the validator was given inconsistent inputs.

    ``reason_code`` names the failure and the message is fixed per code, so the error holds no
    input value. ``detail`` is the contract's own fixed type code for a parse failure (for
    example ``string_too_long``), or ``None``.
    """

    def __init__(self, reason_code: str, detail: str | None = None) -> None:
        if reason_code not in REASON_CODES:
            raise ValueError("unknown write-up reason code")
        super().__init__(REASON_CODES[reason_code])
        self.reason_code = reason_code
        self.detail = detail
