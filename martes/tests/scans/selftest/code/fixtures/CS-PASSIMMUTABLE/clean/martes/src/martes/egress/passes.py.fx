"""Clean: the pass base with ``__slots__`` and refuse-write guards (S-62a F-01)."""

from typing import Any, ClassVar

PASS_KINDS = frozenset({"GatePass", "StructuredInputPass"})


class DaemonPass:
    """Base of the designed pass types. Never instantiated itself."""

    __slots__ = ()

    pass_kind: ClassVar[str]

    def __new__(cls, *args: Any, **kwargs: Any) -> "DaemonPass":
        if cls is DaemonPass:
            raise TypeError("DaemonPass is a base")
        return super().__new__(cls)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("a pass is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("a pass is immutable")
