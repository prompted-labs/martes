"""Result shapes shared by the mapping pass and the cross-paper query (V10).

The cross-paper answer is a **partition**: every asked term contributes either to ``mapped``
(through exactly one active core target, with its triples unioned across the papers carrying it)
or to ``unmapped`` (a separate bucket, never unioned into the answer). A conflicted term is
excluded from ``mapped`` and reported in ``unmapped`` with reason ``conflicted``.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["CrossPaperAnswer", "MappedTerm", "TermTriple", "UnmappedTerm"]


@dataclass(frozen=True)
class TermTriple:
    """One triple a paper's graph states about one of its generated terms."""

    publication_id: str
    term_id: str
    subject: str
    predicate: str
    object: str


@dataclass(frozen=True)
class UnmappedTerm:
    """A term with no active mapping (or a conflicted fold), never silently unioned."""

    publication_id: str
    term_id: str
    canonical_label: str
    kind: str
    reason: str


@dataclass(frozen=True)
class MappedTerm:
    """One active core target, the asked terms that resolved to it and their unioned triples."""

    target_ref: str
    term_ids: tuple[str, ...]
    triples: tuple[TermTriple, ...]


@dataclass(frozen=True)
class CrossPaperAnswer:
    """The cross-paper answer: mapped targets and the separate unmapped bucket."""

    mapped: tuple[MappedTerm, ...]
    unmapped: tuple[UnmappedTerm, ...]
