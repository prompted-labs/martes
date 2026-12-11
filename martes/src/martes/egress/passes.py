"""The pass seam between C-06 and C-04 (design T-4 "Passes" and the daemon-zone binding table).

A ``daemon``-zone path whose binding says ``pass_required`` is admitted only while a pass is
bound in the **call context**. C-06 binds the pass around the provider call with
``pass_scope``; the transport reads it with ``current_pass`` when the request reaches it. The
binding is a ``contextvars`` value, so it follows the call through ``await`` and is not visible
to unrelated tasks.

C-04 does not issue passes. ``DaemonPass`` is the base the designed pass types derive from:
``GatePass`` (``martes.llm.gate``; minted only by the issuer C-02 calls, bound to a run),
``StructuredInputPass`` (C-06, built only at the K-47 construction sites), ``RenderPass``
(``martes.llm.gate``; one rendered page image minted by C-02's ``RenderIssuer``) and
``DocumentPass`` (``martes.llm.gate``; one admitted document row minted by C-02's
``DocumentIssuer``). The ``daemon`` zone checks that a pass of a designed kind is bound; the run
binding and the content binding are C-06's
(``martes.llm.model``, ``martes.llm.binding``). A subclass must be named exactly after the pass
kind it declares, so the K-47 construction-site scan, which matches the class name, sees every
pass construction.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, ClassVar, Final, NoReturn

__all__ = ["PASS_KINDS", "DaemonPass", "current_pass", "pass_scope"]

PASS_KINDS: Final = frozenset(
    {"GatePass", "RenderPass", "StructuredInputPass", "DocumentPass"}
)

_current: ContextVar[DaemonPass | None] = ContextVar("martes_egress_pass", default=None)


class DaemonPass:
    """Base of the designed pass types. Never instantiated itself.

    Immutable after construction (S-62a F-01): ``__slots__`` keeps a ``__dict__`` off every
    instance and ``__setattr__``/``__delattr__`` refuse every write, so a minted pass can never
    be re-pointed at another run or carry different payload text than it was issued with. Every
    pass type in this hierarchy declares the same guards in its own body and assigns its slots
    through ``object.__setattr__`` only.
    """

    __slots__ = ()

    pass_kind: ClassVar[str]

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        kind = cls.__dict__.get("pass_kind")
        if kind not in PASS_KINDS or cls.__name__ != kind:
            raise TypeError("a pass type is a designed pass kind, named as its kind")

    def __new__(cls, *args: Any, **kwargs: Any) -> DaemonPass:
        if cls is DaemonPass:
            raise TypeError("DaemonPass is a base; build a designed pass type")
        return super().__new__(cls)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(f"a {type(self).__name__} pass is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(f"a {type(self).__name__} pass is immutable")


def current_pass() -> DaemonPass | None:
    """The pass bound in this call context, if any."""
    value = _current.get()
    return value if isinstance(value, DaemonPass) else None


@contextmanager
def pass_scope(granted: DaemonPass) -> Iterator[DaemonPass]:
    """Bind ``granted`` for the calls made inside the block."""
    if not isinstance(granted, DaemonPass) or type(granted).__name__ not in PASS_KINDS:
        raise TypeError("pass_scope takes a designed pass type")
    token = _current.set(granted)
    try:
        yield granted
    finally:
        _current.reset(token)
