"""The extraction stage's refusals: a closed reason code, never paper text (MF-4)."""

from __future__ import annotations

__all__ = ["ExtractionError"]


class ExtractionError(Exception):  # noqa: N818 -- a stage's "invalid" signal, not an Error
    """A refusal of the extraction stage. Carries a closed reason code and nothing else."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code
