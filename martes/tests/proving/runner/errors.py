"""The proving runner's refusal type (plan S-12b)."""

from __future__ import annotations

__all__ = ["RunnerRefused"]


class RunnerRefused(Exception):
    """The runner refused to start or to record. The message names a reason and, at most, a
    variable or field name; it never carries a value."""

    def __init__(self, reason_code: str, name: str | None = None) -> None:
        self.reason_code = reason_code
        self.name = name
        super().__init__(reason_code if name is None else f"{reason_code}: {name}")
