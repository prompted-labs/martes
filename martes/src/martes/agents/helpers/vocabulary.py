"""The helper query vocabulary (design:641; pack § 2b; plan S-94).

A helper query term is a vocabulary token: a registry name or synonym, an element symbol, one
of the run's formulas, an angle keyword or a lexicon term. The model proposes terms; this
filter alone decides which survive — off-vocabulary terms are dropped, and an empty filtered
query is refused before anything leaves (I-35: mechanical, not prompt-enforced).

The query that travels is a ``martes.helper_query/1`` value whose terms each carry no
whitespace and at most 64 characters (the contract's ``Term``). A vocabulary member that
cannot be such a term — most visibly a multi-word synonym — is not a term: the admitted set
below is the vocabulary **restricted to term-shaped members**, and the restriction is pinned
by a test, so the helper never builds a query the contract would refuse.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from martes.agents.helpers.errors import HelperRefused

__all__ = ["HelperVocabulary", "TermMaxLength", "term_shaped"]

TermMaxLength: Final = 64


def term_shaped(term: object) -> bool:
    """Whether the value can be a ``martes.helper_query/1`` term: a whitespace-free string of
    at most ``TermMaxLength`` characters with no leading or trailing space."""
    return (
        isinstance(term, str)
        and 1 <= len(term) <= TermMaxLength
        and not term.isspace()
        and term == term.strip()
        and not any(ch.isspace() for ch in term)
        and not any(not ch.isprintable() for ch in term)
    )


@dataclass(frozen=True, slots=True)
class HelperVocabulary:
    """One helper angle's query vocabulary: the shared run vocabulary plus the angle's own
    keywords. Immutable; membership is the only operation."""

    shared_terms: frozenset[str]
    formulas: frozenset[str]
    element_symbols: frozenset[str]
    angle_keywords: tuple[str, ...]

    def __post_init__(self) -> None:
        for source in (self.shared_terms, self.formulas, self.element_symbols):
            if not isinstance(source, frozenset) or not all(isinstance(t, str) for t in source):
                raise TypeError("every vocabulary entry is a string")
        if not all(isinstance(k, str) for k in self.angle_keywords):
            raise TypeError("every angle keyword is a string")

    @property
    def admitted(self) -> frozenset[str]:
        """The term-shaped members: exactly what a filtered term may be.

        Every element symbol and every keyword is term-shaped by its own source shape; a
        registry phrase or a lexicon word only joins here when it can travel as one term.
        """
        members = self.shared_terms | self.formulas
        term_shaped_members = frozenset(term for term in members if term_shaped(term))
        keywords = frozenset(keyword for keyword in self.angle_keywords if term_shaped(keyword))
        return term_shaped_members | frozenset(self.element_symbols) | keywords

    def filter_terms(self, candidates: Iterable[object]) -> tuple[str, ...]:
        """The candidates' term-shaped members that are in this vocabulary, in first-use
        order, each once. An empty result is refused with ``query_empty``: nothing outside the
        vocabulary survives (I-35 — the check is this code, never a prompt line).

        A non-string candidate is dropped like any other off-vocabulary token: it is not a
        term, and nothing about it is reported.
        """
        admitted = self.admitted
        kept: list[str] = []
        for candidate in candidates:
            if term_shaped(candidate) and candidate in admitted and candidate not in kept:
                kept.append(candidate)
        if not kept:
            raise HelperRefused("query_empty")
        return tuple(kept)
