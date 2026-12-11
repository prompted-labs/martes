"""Clean: a derived pass type, sealed in its own body (S-62a F-01)."""

from typing import Any, Final, NoReturn

_MINT: Final = object()

from martes.egress import DaemonPass  # noqa: E402


class GatePass(DaemonPass):
    """The run's gate pass."""

    __slots__ = ("__weakref__", "_payload", "_run_id")

    def __init__(self, *, run_id: str, payload: tuple[Any, ...] = ()) -> None:
        object.__setattr__(self, "_run_id", run_id)
        object.__setattr__(self, "_payload", payload)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("a GatePass is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("a GatePass is immutable")
