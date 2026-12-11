"""Clean: the shipped-fixture pass, sealed in its own body (S-62a F-01)."""

from typing import NoReturn

from martes.egress import DaemonPass


class StructuredInputPass(DaemonPass):
    """A pass over shipped fixtures only."""

    __slots__ = ("__weakref__", "_parts")

    def __init__(self, *parts: object) -> None:
        object.__setattr__(self, "_parts", tuple(parts))

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("a StructuredInputPass is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("a StructuredInputPass is immutable")
