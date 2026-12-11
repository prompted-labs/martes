"""The A-TD boundary's violation shape: a concrete double, a concrete method, a test switch."""

from __future__ import annotations

from typing import Protocol


class SpendMeter(Protocol):
    def add(self, cents: int) -> None: ...


class RecordingMeter:
    def add(self, cents: int) -> None:
        self._used += cents


if testing:  # a test-only branch is not a Protocol seam
    _DEFAULT = RecordingMeter()
