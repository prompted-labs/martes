"""``RequestDerived``: a value derived from the user's request (design T-4, T-5; a recorded decision).

The request exists only in memory. Anything wrapped here is ``persist_text: never`` and
``payload_class: request_derived``: the ledger, CAS and capture tool keep no text for a call
that carries it, and a ``StructuredInputPass`` refuses it by type.

It is a *wrapper*, not a ``str`` subclass, so the contracts never coerce it back into a plain
string by accident. ``str()``, ``format()``, f-strings, ``bytes()``, ``+``, iteration, ``len()``,
hashing, copying and pickling all fail or reveal nothing; ``repr`` shows only the byte length.
The one deliberate way out is :meth:`RequestDerived.reveal`, which returns the plain ``str``.
A caller that reveals owns the consequence: the result is no longer tracked by type, and the
canary scans are the backstop (K-44).

It is not an LLM contract and is not in ``CONTRACTS``.
"""

from __future__ import annotations

from typing import Any, ClassVar, Final, Literal, NoReturn

__all__ = ["RequestDerived"]

_NEVER: Final = "never"
_CLASS: Final = "request_derived"


class RequestDerived:
    """Immutable in-memory holder of request-derived text. Final: it cannot be subclassed."""

    __slots__ = ("_text",)

    persist_text: ClassVar[Literal["never"]] = _NEVER
    payload_class: ClassVar[Literal["request_derived"]] = _CLASS

    _text: str

    def __init_subclass__(cls, **kwargs: Any) -> NoReturn:
        raise TypeError("RequestDerived is final")

    def __init__(self, text: str) -> None:
        if type(text) is not str:
            raise TypeError("RequestDerived wraps a plain str only")
        object.__setattr__(self, "_text", text)

    def reveal(self) -> str:
        """Deliberately unwrap to a plain ``str``. The result is no longer tainted by type."""
        return self._text

    @property
    def byte_length(self) -> int:
        """UTF-8 length of the wrapped text: the one fact about the request that may be kept."""
        return len(self._text.encode("utf-8", "surrogatepass"))

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("RequestDerived is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("RequestDerived is immutable")

    def __repr__(self) -> str:
        return f"RequestDerived(<redacted, {self.byte_length} bytes>)"

    def __str__(self) -> NoReturn:
        raise TypeError("RequestDerived is not a string; call reveal() to unwrap deliberately")

    def __format__(self, format_spec: str) -> NoReturn:
        raise TypeError("RequestDerived is not a string; call reveal() to unwrap deliberately")

    def __bytes__(self) -> NoReturn:
        raise TypeError("RequestDerived is not bytes; call reveal() to unwrap deliberately")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("RequestDerived is never pickled or copied")

    def __copy__(self) -> NoReturn:
        raise TypeError("RequestDerived is never pickled or copied")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("RequestDerived is never pickled or copied")

    # Hashing and equality stay identity-based: no text-dependent value can leak through a
    # set, a dict key or a comparison with a plain string.
    __hash__ = object.__hash__

    def __eq__(self, other: object) -> bool:
        return self is other
