"""Violation: a pass with a bare ``self.`` write in its ``__init__`` and no ``__delattr__``."""

from martes.egress import DaemonPass  # noqa: E402


class GatePass(DaemonPass):
    __slots__ = ("__weakref__", "_run_id")

    def __init__(self, *, run_id: str) -> None:
        self._run_id = run_id  # a bare write: the pass stays re-pointable after minting

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("a GatePass is immutable")
