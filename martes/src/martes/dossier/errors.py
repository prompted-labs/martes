"""Named dossier errors (design C-15; plan S-44).

A fixed snake_case ``reason_code`` and a fixed message; no formula, id or value is quoted.
"""

from __future__ import annotations

__all__ = ["DossierError"]


class DossierError(Exception):
    """A dossier could not be built from the evidence it was given (exit 4, validation failure)."""

    exit_code = 4
    reason_code = "dossier_invalid"

    def __init__(self) -> None:
        super().__init__("a dossier does not satisfy its contract")
