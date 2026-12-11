"""The write-up validator's codes and its one named error (design C-17; plan S-46, MF-4).

A write-up is model output over request-derived data, so nothing here quotes a sentence, an id
or a number: every failure is a fixed snake_case code, and the error's message is fixed per code.
"""

from __future__ import annotations

from typing import Final

__all__ = ["CHECK_CODES", "CONTEXT_CODES", "PARSE_CODE", "REASON_CODES", "WriteUpInvalid"]

PARSE_CODE: Final = "writeup_parse"

# One per failed check, reported against the index of the sentence that failed.
CHECK_CODES: Final = {
    "sentence_blank": "a sentence has no text",
    "sentence_uncited": "a sentence cites no evidence id",
    "evidence_id_brief": "a sentence cites a brief id",
    "evidence_id_foreign": "a sentence cites an id that is not in this run's evidence set",
    "slot_missing": "a sentence names no candidate slot",
    "slot_unknown": "a sentence names a slot that is not in the ranking",
    "slot_evidence_mismatch": "a sentence cites evidence that is not its candidate's",
    "candidate_named": "a sentence names a candidate by formula or id instead of by slot",
    "number_unmatched": "a number in a sentence matches no value the sentence cites",
}

# The validator's own inputs were inconsistent: a bug in the caller, not a bad write-up.
CONTEXT_CODES: Final = {
    "context_dossier_missing": "a ranked candidate has no dossier",
    "context_evidence_invalid": "the evidence set is not a mapping of ids to records",
}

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
