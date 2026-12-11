"""Violation: the pass base keeps a ``__dict__`` and installs no refuse-write guard."""

from typing import Any


class DaemonPass:
    def __new__(cls, *args: Any, **kwargs: Any) -> "DaemonPass":
        return super().__new__(cls)
