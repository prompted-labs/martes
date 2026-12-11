"""The bounded mapping pass: exact-label in code, model proposals inert, review active (V10).

The pass reads one publication's generated terms (``paper_vocabulary/1``) and, for each:

* **exact label** — a ``class``, ``unit`` or ``condition`` term whose canonical label equals a
  shipped core identity is appended as ``exact_label`` (relation ``exact``, evidence
  ``label_equality``). No model is involved and the result is deterministic.
* **model proposal** — a supplied ``mapped_core`` entry is appended **inert** (evidence
  ``model_proposal``); it is never active, never answers a query and never changes a count as a
  mapping. The pass itself makes no model call; the arm is exercised with fixtures only.
* **review** — confirmation is an explicit later append (``review_confirmed`` + ``confirmed_for``);
  the pass never confirms anything.

Only ``exact_label`` and ``review_confirmed`` activate, and a ``refused`` entry revokes. The pass
never appends a second active target for a term (the append guard refuses it), never re-grants a
revoked term (a human refusal is not undone by the next automatic pass), and it rewrites the
three mapping-derived stats on the publication row (V7 left them at zero because no pass had run).
``mapping_digest`` is the last appended entry's audit head. The three mapping counters emit here
(FU-M3-86), beside the persisted numbers they mirror.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from martes.audit import AuditWriter
from martes.contracts.paper_vocabulary import VocabularyTerm, term_id_for
from martes.contracts.term_mapping import TermMapping
from martes.mapping.activation import TermView, effective_views
from martes.mapping.core import exact_label_target, target_kind_for
from martes.mapping.errors import MappingRefused
from martes.mapping.log import MappingAppend, append_mapping, created_at_now
from martes.mapping.results import UnmappedTerm
from martes.obs.counters import m3_counter
from martes.state.database import Database
from martes.state.publication_schema import VocabularyStats, write_vocabulary_stats
from martes.state.term_mapping_schema import read_term_mappings

__all__ = ["MappingPassResult", "MappingRefusal", "run_mapping_pass"]

Clock = Callable[[], float]
_NO_ACTIVE_MAPPING: Final = "no_active_mapping"
_REVOKED: Final = "revoked"


@dataclass(frozen=True)
class MappingRefusal:
    """One term whose mapping append was refused, with the closed reason code."""

    term_id: str
    reason: str


@dataclass(frozen=True)
class MappingPassResult:
    """The pass's append history and the four persisted numbers it rewrote."""

    publication_id: str
    appended: tuple[MappingAppend, ...]
    refused: tuple[MappingRefusal, ...]
    unmapped: tuple[UnmappedTerm, ...]
    conflicted: tuple[str, ...]
    stats: VocabularyStats
    mapping_digest: str | None


def _exact_entry(term: VocabularyTerm, target_ref: str, publication_id: str) -> TermMapping:
    return TermMapping.model_validate(
        {
            "source_term_id": term.term_id,
            "target_kind": target_kind_for(term.kind),
            "target_ref": target_ref,
            "relation": "exact",
            "status": "exact_label",
            "evidence_kind": "label_equality",
            "origin_publication": publication_id,
            "scope": "global",
            "confirmed_for": [publication_id],
        }
    )


def _proposals_by_term(
    proposals: Iterable[TermMapping], known: Mapping[str, VocabularyTerm]
) -> dict[str, TermMapping]:
    by_term: dict[str, TermMapping] = {}
    for proposal in proposals:
        if not isinstance(proposal, TermMapping):
            raise TypeError("a mapping proposal is a validated term_mapping/1 entry")
        if proposal.status != "mapped_core" or proposal.evidence_kind != "model_proposal":
            raise MappingRefused("proposal_not_model_proposed")
        if proposal.source_term_id not in known:
            raise MappingRefused("proposal_term_unknown")
        by_term[proposal.source_term_id] = proposal
    return by_term


def _already_proposed(view: TermView | None, proposal: TermMapping) -> bool:
    if view is None or view.latest.status != "mapped_core":
        return False
    latest = view.latest
    return (
        latest.target_ref == proposal.target_ref
        and latest.target_kind == proposal.target_kind
        and latest.relation == proposal.relation
    )


def _classify(
    terms: Sequence[VocabularyTerm],
    views: Mapping[str, TermView],
    publication_id: str,
) -> tuple[tuple[UnmappedTerm, ...], tuple[str, ...]]:
    unmapped: list[UnmappedTerm] = []
    conflicted: list[str] = []
    for term in terms:
        view = views.get(term.term_id)
        if view is not None and view.conflicted:
            conflicted.append(term.term_id)
            continue
        if view is not None and view.active_target is not None:
            continue
        unmapped.append(
            UnmappedTerm(
                publication_id=publication_id,
                term_id=term.term_id,
                canonical_label=term.canonical_label,
                kind=term.kind,
                reason=_REVOKED if view is not None and view.revoked else _NO_ACTIVE_MAPPING,
            )
        )
    return tuple(unmapped), tuple(conflicted)


def run_mapping_pass(
    database: Database,
    audit: AuditWriter,
    *,
    publication_id: str,
    terms: Sequence[VocabularyTerm],
    proposals: Iterable[TermMapping] = (),
    clock: Clock = time.time,
) -> MappingPassResult:
    """Run one bounded mapping pass for ``publication_id``'s terms and rewrite its stats."""
    known = {term.term_id: term for term in terms}
    proposed = _proposals_by_term(proposals, known)
    stamp = created_at_now(clock)
    appended: list[MappingAppend] = []
    refused: list[MappingRefusal] = []

    for term in terms:
        if term.term_id != term_id_for(
            term.kind, term.canonical_label, term.canonical_surface_forms
        ):
            # The structural poisoning check (driver ruling 2026-12-10): a term whose id is not
            # the derivation of its own kind/label/surfaces is not the term the log could ever
            # resolve, so it is refused rather than mapped.
            refused.append(MappingRefusal(term.term_id, "term_identity_mismatch"))
            continue
        views = effective_views(read_term_mappings(database), publication_id)
        view = views.get(term.term_id)
        if view is not None and (view.conflicted or view.revoked or view.active_target is not None):
            # A refused (revoked) term is never re-granted: the automatic pass must not append a
            # new active ``exact_label`` over a human refusal. Only an explicit later append can
            # move a revoked term.
            continue
        entry: TermMapping | None = None
        target = exact_label_target(term.kind, term.canonical_label)
        if target is not None:
            entry = _exact_entry(term, target, publication_id)
        elif term.term_id in proposed and not _already_proposed(view, proposed[term.term_id]):
            entry = proposed[term.term_id]
        if entry is None:
            continue
        try:
            appended.append(append_mapping(database, audit, entry, created_at=stamp))
        except MappingRefused as refusal:
            refused.append(MappingRefusal(term.term_id, refusal.reason_code))

    final = effective_views(read_term_mappings(database), publication_id)
    unmapped, conflicted = _classify(terms, final, publication_id)
    stats = VocabularyStats(
        term_count=len(terms),
        unmapped_count=len(unmapped),
        conflicted_count=len(conflicted),
        append_refused_count=len(refused),
    )
    # The five M3 vocabulary counters are the in-process carrier of the same numbers the row
    # persists (FU-M3-86). The two mapping-derived and the append-refused counter emit here; the
    # term count and the generation refusal emit in the ontology stage (V7).
    m3_counter("vocabulary_unmapped_count").add(len(unmapped))
    m3_counter("vocabulary_conflicted_count").add(len(conflicted))
    for rejection in refused:
        m3_counter("mapping_append_refused_count").add(reason=rejection.reason)
    write_vocabulary_stats(database, publication_id, stats)
    return MappingPassResult(
        publication_id=publication_id,
        appended=tuple(appended),
        refused=tuple(refused),
        unmapped=unmapped,
        conflicted=conflicted,
        stats=stats,
        mapping_digest=appended[-1].mapping_digest if appended else None,
    )
