"""``VocabularyQuery``: the text of a claim similarity query, built from closed forms only.

A query to the claim collection is embedded from two kinds of text and nothing else:

* **registry names**: a property or material-class display name or synonym the shipped
  registry carries, matched by exact membership after the registry's own case and whitespace
  fold (``canonical_term_text``). What is embedded is always the registry's own spelling;
* **formulas** a structure database returned: each must satisfy the shipped ``Formula`` type
  (a closed alphabet, 1 to 64 characters, element symbols only) and be plain ASCII.

The user's question, a typed target formula or any other sentence is not an admissible part. A
part that is not a member of one of those two closed sets is refused with a fixed reason code
and the input is never repeated in the error, a log or a ledger row. Nothing is repaired: no
strip, no truncation, no case change on a formula.

The class composes the final text itself, in a fixed order with a fixed separator, from the
validated parts; a caller never supplies the string that is embedded. The one way out is
:meth:`VocabularyQuery.composed_text`, which only the embedding client calls (a scan test pins
that). Like :class:`~martes.contracts.request_derived.RequestDerived` it is a plain wrapper: final,
immutable, slotted, with identity equality and no ``str``/``bytes``/pickle/copy conversion.

It is not an LLM contract and is not in ``CONTRACTS``.
"""

from __future__ import annotations

import functools
import unicodedata
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Any, Final, NoReturn

from pydantic import TypeAdapter, ValidationError

from martes.registry import package_registry

from ._types import Formula, canonical_term_text

__all__ = [
    "MAX_FORMULAS",
    "MAX_NAMES",
    "MAX_TEXT_BYTES",
    "SEPARATOR",
    "VocabularyQuery",
    "VocabularyQueryRefused",
]

MAX_NAMES: Final = 16
MAX_FORMULAS: Final = 64
MAX_TEXT_BYTES: Final = 4096
SEPARATOR: Final = ", "

# The same six Unicode categories the open-vocabulary display text refuses: control, format
# (bidi overrides), surrogate, line and paragraph separators, private use.
_REFUSED_CATEGORIES: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp", "Co"})

_FORMULA: Final = TypeAdapter(Formula)


class VocabularyQueryRefused(ValueError):
    """A part or the whole is not admissible. Carries a fixed reason code, never the input."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@functools.cache
def _registry_names() -> Mapping[str, str]:
    """Folded name -> the registry's own spelling, for property and material-class names."""
    registry = package_registry()
    names: dict[str, str] = {}
    spellings: list[str] = []
    for prop in registry.properties:
        spellings.extend((prop.title, *prop.synonyms))
    for material_class in registry.material_classes:
        spellings.extend((material_class.title, *material_class.synonyms))
    for spelling in spellings:
        names.setdefault(canonical_term_text(spelling), spelling)
    return MappingProxyType(names)


def _plain_parts(parts: object) -> tuple[object, ...]:
    # A bare ``str`` is itself a sequence of one-character strings; only a list or tuple is a
    # list of parts.
    if type(parts) is not list and type(parts) is not tuple:
        raise TypeError("vocabulary parts are a list or tuple of plain str")
    return tuple(parts)


def _checked_name(part: object) -> str:
    if type(part) is not str:
        raise TypeError("a vocabulary part is a plain str")
    if not unicodedata.is_normalized("NFC", part) or any(
        unicodedata.category(char) in _REFUSED_CATEGORIES for char in part
    ):
        raise VocabularyQueryRefused("vocabulary_part_characters")
    registered = _registry_names().get(canonical_term_text(part))
    if registered is None:
        raise VocabularyQueryRefused("vocabulary_name_unknown")
    return registered


def _checked_formula(part: object) -> str:
    if type(part) is not str:
        raise TypeError("a vocabulary part is a plain str")
    if not part.isascii():
        raise VocabularyQueryRefused("vocabulary_formula_invalid")
    try:
        return _FORMULA.validate_python(part, strict=True)
    except ValidationError:
        raise VocabularyQueryRefused("vocabulary_formula_invalid") from None


class VocabularyQuery:
    """Immutable holder of a closed-form query text. Final: it cannot be subclassed."""

    __slots__ = ("_text",)

    _text: str

    def __init_subclass__(cls, **kwargs: Any) -> NoReturn:
        raise TypeError("VocabularyQuery is final")

    def __init__(self, *, names: Sequence[str] = (), formulas: Sequence[str] = ()) -> None:
        raw_names = _plain_parts(names)
        raw_formulas = _plain_parts(formulas)
        if len(raw_names) > MAX_NAMES:
            raise VocabularyQueryRefused("vocabulary_too_many_names")
        if len(raw_formulas) > MAX_FORMULAS:
            raise VocabularyQueryRefused("vocabulary_too_many_formulas")
        checked_names = sorted({_checked_name(part) for part in raw_names})
        checked_formulas = sorted({_checked_formula(part) for part in raw_formulas})
        if not checked_names and not checked_formulas:
            raise VocabularyQueryRefused("vocabulary_empty")
        text = SEPARATOR.join([*checked_names, *checked_formulas])
        if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
            raise VocabularyQueryRefused("vocabulary_text_too_long")
        object.__setattr__(self, "_text", text)

    def composed_text(self) -> str:
        """The composed query text. Only the embedding client unwraps it."""
        return self._text

    @property
    def byte_length(self) -> int:
        """UTF-8 length of the composed text: the one fact about it that may be kept."""
        return len(self._text.encode("utf-8"))

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("VocabularyQuery is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("VocabularyQuery is immutable")

    def __repr__(self) -> str:
        return f"VocabularyQuery(<{self.byte_length} bytes>)"

    def __str__(self) -> NoReturn:
        raise TypeError("VocabularyQuery is not a string; the embedding client unwraps it")

    def __format__(self, format_spec: str) -> NoReturn:
        raise TypeError("VocabularyQuery is not a string; the embedding client unwraps it")

    def __bytes__(self) -> NoReturn:
        raise TypeError("VocabularyQuery is not bytes")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("VocabularyQuery is never pickled or copied")

    def __copy__(self) -> NoReturn:
        raise TypeError("VocabularyQuery is never pickled or copied")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("VocabularyQuery is never pickled or copied")

    # Identity equality and hash: no text-dependent value leaks through a set or a comparison.
    __hash__ = object.__hash__

    def __eq__(self, other: object) -> bool:
        return self is other
