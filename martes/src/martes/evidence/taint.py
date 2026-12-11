"""The taint mark on fetch bodies built from a ``QuerySpec`` (A21, MF-14; plan S-43).

A ``QuerySpec`` is interpret output, so it is request-derived by taint (card § 7). The elements,
fields and ranges a fetch sends to a source are built from it, so **any outbound body built from
a ``QuerySpec`` is tainted for capture**: it carries ``persist_text = "never"`` and
``payload_class = "request_derived"``, the same two class attributes the capture tool and the
content store already read from a pass or a ``RequestDerived`` value. Recordings of fetch bodies
come only from shipped fixtures (L10); capture is off in the triage and eval lanes.

Two things carry the mark:

* ``FetchBody`` -- the value the fetcher builds per outbound call. Its ``repr`` shows only the
  service, never a term.
* ``fetch_scope`` / ``current_fetch_body`` -- a ``ContextVar`` binding that is set while the call
  is on the wire, the way ``martes.egress.pass_scope`` binds a pass. A capture tool that wraps
  the transport reads ``fetch_taint_refusal()`` per hop and refuses when it returns a reason.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import ClassVar, Final, Literal

__all__ = [
    "FetchBody",
    "current_fetch_body",
    "fetch_scope",
    "fetch_taint_refusal",
    "is_tainted",
]

_NEVER: Final = "never"
_CLASS: Final = "request_derived"


@dataclass(frozen=True, slots=True, repr=False)
class FetchBody:
    """The query terms of one outbound fetch call. Tainted: never captured, never stored."""

    service: str
    params: tuple[tuple[str, str], ...]

    persist_text: ClassVar[Literal["never"]] = _NEVER
    payload_class: ClassVar[Literal["request_derived"]] = _CLASS

    def __repr__(self) -> str:
        return f"FetchBody(<tainted, {len(self.params)} terms>)"


_current: ContextVar[FetchBody | None] = ContextVar("martes_evidence_fetch_body", default=None)


def is_tainted(value: object) -> bool:
    """Whether ``value`` declares itself request-derived or ``persist_text: never``."""
    return (
        getattr(value, "payload_class", None) == _CLASS
        or getattr(value, "persist_text", None) == _NEVER
    )


def current_fetch_body() -> FetchBody | None:
    """The fetch body bound in this call context, if any."""
    value = _current.get()
    return value if isinstance(value, FetchBody) else None


def fetch_taint_refusal() -> str | None:
    """``"request_derived"`` while a ``QuerySpec``-derived body is on the wire, else ``None``."""
    return _CLASS if current_fetch_body() is not None else None


@contextmanager
def fetch_scope(body: FetchBody) -> Iterator[FetchBody]:
    """Bind ``body`` for the calls made inside the block."""
    if not isinstance(body, FetchBody):
        raise TypeError("fetch_scope takes a FetchBody")
    token = _current.set(body)
    try:
        yield body
    finally:
        _current.reset(token)
