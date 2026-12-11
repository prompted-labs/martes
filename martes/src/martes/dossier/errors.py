"""Named dossier errors (design C-15; M4 §4.7).

A fixed snake_case ``reason_code`` and a fixed message; no formula, id or value is quoted. The
``/2`` builder adds one code for an agreement outcome that the dossier contract refuses, so the
failure is named where it happens rather than as a bare validation error.
"""

from __future__ import annotations

from typing import Final

__all__ = ["DossierError", "REASON_CODES"]

REASON_CODES: Final = {
    "dossier_invalid": "a dossier does not satisfy its contract",
    "agreement_invalid": "an agreement outcome does not satisfy its contract",
}


class DossierError(Exception):
    """A dossier could not be built from the evidence it was given (exit 4, validation failure)."""

    exit_code = 4
    reason_code = "dossier_invalid"

    def __init__(self, reason_code: str = "dossier_invalid") -> None:
        if reason_code not in REASON_CODES:
            raise ValueError("unknown dossier reason code")
        super().__init__(REASON_CODES[reason_code])
        self.reason_code = reason_code
