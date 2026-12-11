"""The mapping layer's closed refusals. A reason code only, never the offending value."""

from __future__ import annotations

__all__ = ["MappingRefused"]


class MappingRefused(Exception):
    """A mapping append or pass step was refused. Carries a fixed reason code."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code
