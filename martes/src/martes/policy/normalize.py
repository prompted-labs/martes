"""Text normalisation and the variant chain of layer 1 (``policy_data/normalization.json``).

Every layer-1 rule is matched against each variant (``policy_data/FORMAT.md``). The variants are a
**chain**, each built from the one before:

* ``base`` -- the file's steps in order: NFKC, apostrophe unification (every code point of the
  file's ``apostrophe_map`` becomes U+0027), optionally quote unification (every code point of the
  file's ``quote_map`` becomes U+0022; the ``unify_quotes`` step, S35C-C03), format characters
  removed (Unicode category ``Cf``, plus U+00AD, plus -- when the file sets
  ``remove_default_ignorables`` -- every Default_Ignorable_Code_Point of the pinned table in
  ``martes.policy.default_ignorable``, S35C-N01), casefold, whitespace runs collapsed to one space
  and trimmed;
* ``marks_removed`` -- ``base`` decomposed with NFKD, every code point of category ``Mn`` or ``Me``
  removed, whitespace collapsed again;
* ``confusable_folded`` -- ``marks_removed`` with each character of the file's ``confusable_map``
  replaced by its Latin value;
* ``spaced_letters_joined`` -- ``confusable_folded`` with every run of four or more
  single-character tokens joined into one word. A single-character token is one Unicode
  alphanumeric character (not underscore) with no alphanumeric neighbour; between two tokens there
  is exactly one separator: a space, an underscore, or one character that is neither alphanumeric,
  underscore nor whitespace. When the file sets ``spaced_letter_separators`` (S35C-N02) a separator
  may also be a run of 2 to ``max_run`` characters all drawn from the file's ``characters`` set
  (so ``a . b . c . d`` joins); the single-character separators above are never narrowed.

The file may name a prefix of the chain (``base`` first). A lexicon term is matched as written
against ``base`` and in its marks-removed form against every other variant, so each variant
carries whether it is the base (:class:`Variant`); the two term forms are made by
:meth:`Normalizer.term_forms`.

Nothing here reads configuration or the filesystem; the data is parsed and checked by
``martes.policy.data``. Nothing here logs or keeps a copy of the text.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final

from martes.policy.default_ignorable import DELETE_TABLE

__all__ = [
    "BASE",
    "CONFUSABLE_FOLDED",
    "DEFAULT_SPACED_RUN",
    "MARKS_REMOVED",
    "MAX_SEPARATOR_RUN",
    "OPTIONAL_STEPS",
    "SPACED_LETTERS_JOINED",
    "STEPS",
    "VARIANT_IDS",
    "Normalizer",
    "Variant",
    "spaced_run_pattern",
]

BASE: Final = "base"
MARKS_REMOVED: Final = "marks_removed"
CONFUSABLE_FOLDED: Final = "confusable_folded"
SPACED_LETTERS_JOINED: Final = "spaced_letters_joined"
VARIANT_IDS: Final = (BASE, MARKS_REMOVED, CONFUSABLE_FOLDED, SPACED_LETTERS_JOINED)

_SOFT_HYPHEN: Final = "­"
# A run of four or more single-character tokens. ``[^\W_]`` is "alphanumeric, not underscore".
# The first token is not preceded by an alphanumeric and the last is not followed by one; each
# token is followed by exactly one separator (a space, an underscore, or one character that is
# not alphanumeric, underscore or whitespace) before the next token.
DEFAULT_SPACED_RUN: Final = re.compile(r"(?<![^\W_])(?:[^\W_](?:[ _]|[^\w\s])){3,}[^\W_](?![^\W_])")
_NOT_ALNUM: Final = re.compile(r"[\W_]")
# The longest multi-character separator ``spaced_letter_separators`` may allow (S35C-N02).
MAX_SEPARATOR_RUN: Final = 4


def spaced_run_pattern(max_run: int, characters: Collection[str]) -> re.Pattern[str]:
    """The spaced-letter run pattern with multi-character separators: between two single-character
    tokens, a separator is a run of 2 to ``max_run`` characters all in ``characters``, or any
    separator the default pattern accepts. Between two tokens the separator is the whole run of
    non-alphanumeric characters, so there is exactly one way to read it and no backtracking blow-up.
    The loader checks ``2 <= max_run <= MAX_SEPARATOR_RUN`` and that each character is a single
    non-alphanumeric character."""
    members = "".join(re.escape(c) for c in dict.fromkeys(characters))
    separator = rf"(?:[{members}]{{2,{max_run}}}|[ _]|[^\w\s])"
    return re.compile(rf"(?<![^\W_])(?:[^\W_]{separator}){{3,}}[^\W_](?![^\W_])")


def _nfkc(text: str) -> str:
    return unicodedata.normalize("NFKC", text)


def _remove_format_characters(text: str) -> str:
    return "".join(c for c in text if c != _SOFT_HYPHEN and unicodedata.category(c) != "Cf")


def _remove_default_ignorables(text: str) -> str:
    return text.translate(DELETE_TABLE)


def _casefold(text: str) -> str:
    return text.casefold()


def _collapse_whitespace(text: str) -> str:
    # ``str.split()`` with no argument splits on every Unicode whitespace character.
    return " ".join(text.split())


def _remove_marks(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    kept = "".join(c for c in decomposed if unicodedata.category(c) not in ("Mn", "Me"))
    return _collapse_whitespace(kept)


def _join_run(match: re.Match[str]) -> str:
    return _NOT_ALNUM.sub("", match.group())


# The steps every file lists, and the steps a file may add (``unify_quotes`` needs ``quote_map``).
STEPS: Final = frozenset(
    {
        "unicode_nfkc",
        "unify_apostrophes",
        "remove_format_characters",
        "casefold",
        "collapse_whitespace",
    }
)
OPTIONAL_STEPS: Final = frozenset({"unify_quotes"})


@dataclass(frozen=True)
class Variant:
    """One text variant. ``is_base`` is true only for ``base``: lexicon terms are matched as
    written against it and in their marks-removed form against every other variant."""

    text: str
    is_base: bool


@dataclass(frozen=True)
class Normalizer:
    """The normaliser the data file describes: ordered steps, a prefix of the variant chain, the
    apostrophe code points and the confusable map; and, each optional with a default equal to
    the behaviour before S-42f, the quote map, whether to remove every Default_Ignorable_Code_Point,
    and the spaced-letter run pattern."""

    steps: tuple[str, ...]
    variants: tuple[str, ...]
    apostrophes: Mapping[int, str]
    confusables: Mapping[int, str]
    quotes: Mapping[int, str] = field(default_factory=lambda: MappingProxyType({}))
    default_ignorables: bool = False
    spaced_run: re.Pattern[str] = DEFAULT_SPACED_RUN

    def _step(self, name: str) -> Callable[[str], str]:
        if name == "unify_apostrophes":
            return lambda text: text.translate(self.apostrophes)
        if name == "unify_quotes":
            return lambda text: text.translate(self.quotes)
        if name == "remove_format_characters" and self.default_ignorables:
            return lambda text: _remove_default_ignorables(_remove_format_characters(text))
        return {
            "unicode_nfkc": _nfkc,
            "remove_format_characters": _remove_format_characters,
            "casefold": _casefold,
            "collapse_whitespace": _collapse_whitespace,
        }[name]

    def base(self, text: str) -> str:
        """``text`` after the file's steps, in order."""
        for step in self.steps:
            text = self._step(step)(text)
        return text

    def term_forms(self, term: str) -> tuple[str, str]:
        """A lexicon term's two matching forms: as written (normalised like ``base``, so a term
        written with a capital or an ``ß`` still meets the text it was meant for), and
        marks-removed."""
        written = self.base(term)
        return written, _remove_marks(written)

    def variants_of(self, text: str) -> tuple[Variant, ...]:
        """The chain of variants of ``text``, ``base`` first. A non-base variant whose text
        equals an earlier non-base one is dropped: matching it again could not change any
        outcome. A non-base variant equal to ``base`` is kept, because its terms are the
        marks-removed forms."""
        chain: list[Variant] = [Variant(self.base(text), True)]
        if len(self.variants) > 1:
            current = _remove_marks(chain[0].text)
            chain.append(Variant(current, False))
        if len(self.variants) > 2:
            current = current.translate(self.confusables)
            chain.append(Variant(current, False))
        if len(self.variants) > 3:
            current = self.spaced_run.sub(_join_run, current)
            chain.append(Variant(current, False))
        seen: set[str] = set()
        distinct: list[Variant] = []
        for variant in chain:
            if not variant.is_base:
                if variant.text in seen:
                    continue
                seen.add(variant.text)
            distinct.append(variant)
        return tuple(distinct)
