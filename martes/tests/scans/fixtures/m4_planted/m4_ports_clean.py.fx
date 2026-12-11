"""The A-TD boundary's clean shape: ``m4_ports.py`` holds Protocols and their stubs only."""

from __future__ import annotations

from typing import Protocol


class SpendMeter(Protocol):
    def check(self, cents: int) -> None: ...

    def add(self, cents: int) -> None: ...


class Services(Protocol):
    ...
