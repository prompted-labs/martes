from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pytest


class RealClient:
    def send(self, payload: bytes) -> int:
        return len(payload)


def label() -> str:
    return "pytest is only a word here"
