"""Paper evidence: published papers' values and claims as citable ``paper_evidence/1`` items (§4.6).

:func:`read_paper_evidence` is the one entry the query path calls. For the requested registry
properties and the published set it:

1. reads the asserted **values** and the **claims** each property has from the graph, and the
   nearest claims by similarity from the claims store (so a claim can arrive by one channel or
   both, recorded as ``retrieved_via`` of ``graph``, ``claims`` or ``both``; a value is always
   ``graph``);
2. resolves every item's **provenance** chain, and drops and counts an item whose chain does not
   resolve (``provenance_unresolved_count``); a similarity hit whose claim node does not resolve is
   dropped and counted separately (``claim_unresolved_count``). Neither drop raises;
3. joins each item's material to the run's candidates by reduced composition
   (``fusion.identity``) and builds the item.

**What an item holds.** A claim item's value and unit come only from that claim's own graph row,
never from a value item, a database record, the vector payload or a model. A claim that states
only a value or only a unit becomes a value-less item (both absent): it stays citable but cannot
support a number, and nothing is invented for the missing half. ``content_hash`` covers the
fields that make the fact what it is, value and unit included, and leaves out what changes from
run to run (the match class, the retrieval channel and the ingested-this-run flag).

**The statement travels apart.** A claim's text is read by the provenance read and returned in
``PaperEvidenceRead.statements`` for the one caller that must put it in front of the answer
model. It is not a field of any item, it is hidden from ``repr``, and nothing here writes it to a
snapshot, a log or a counter. An item holds only the SHA-256 of the statement, so the item's
hash changes if the claim's text does.

**What is left out, and where it is counted.** A row whose material has no composition key
cannot be joined to a candidate and is not an item (``not_joinable``); a row the item contract
refuses is ``refused``. Both counts are in the returned record. Only the two registered drop
counters are incremented here.

No store-query record is written and none is faked: the readers keep no log of their calls.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from martes.contracts._base import ContractInvalid
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.paper_evidence import CONTRACT_ID, PaperEvidence, RetrievedVia
from martes.fusion.claims_read import (
    DEFAULT_SEARCH_LIMIT,
    QueryEmbedder,
    build_vocabulary_query,
    resolve_claim_hits,
    search_claim_hits,
)
from martes.fusion.graph_read import (
    GraphClaimRow,
    GraphValueRow,
    claims_by_property,
    values_by_property,
)
from martes.fusion.identity import match_class_for, reduced_composition
from martes.fusion.provenance import (
    claim_chain_resolves,
    read_claim_provenance,
    value_chain_doi,
)
from martes.graph.store import GraphStore
from martes.obs.counters import m4_counter
from martes.vector.store import VectorStore

__all__ = [
    "PaperEvidenceRead",
    "build_paper_evidence",
    "read_paper_evidence",
]

_PROVENANCE_UNRESOLVED: Final = "provenance_unresolved_count"


@dataclass(frozen=True)
class PaperEvidenceRead:
    """The items a read produced, the claim statements apart from them, and what was left out.

    ``statements`` maps a ``clm_`` evidence id to the claim's text. It is for building the answer
    prompt only: it is hidden from ``repr`` and is never part of an item or a snapshot.
    """

    items: tuple[PaperEvidence, ...]
    statements: Mapping[str, str] = field(repr=False)
    provenance_unresolved: int
    claim_unresolved: int
    not_joinable: int
    refused: int
    dropped_formulas: int


async def read_paper_evidence(
    *,
    graph: GraphStore,
    vectors: VectorStore,
    embedder: QueryEmbedder,
    published: Collection[str],
    property_ids: Sequence[str],
    provider_records: Sequence[EvidenceRecord],
    candidate_formulas: Sequence[str],
    ingested_publication_ids: Collection[str] = frozenset(),
    search_limit: int = DEFAULT_SEARCH_LIMIT,
) -> PaperEvidenceRead:
    """Read the published papers' evidence for these properties; see the module docstring.

    ``provider_records`` are structure-database records: their formulas, and nothing derived from
    the question, go into the similarity query. ``candidate_formulas`` has one formula per
    candidate or target the items are matched to; two entries with the same reduced composition
    are polymorphs. A property id that is not a registry property is refused before any read.
    ``ingested_publication_ids`` names the publications that entered the stores during this run.
    """
    value_rows: list[GraphValueRow] = []
    claim_rows: dict[str, tuple[GraphClaimRow, set[RetrievedVia]]] = {}
    for property_id in property_ids:
        value_rows.extend(values_by_property(graph, property_id, published))
        for claim in claims_by_property(graph, property_id, published):
            claim_rows[claim.claim_id] = (claim, {"graph"})
    built = build_vocabulary_query(property_ids, provider_records)
    hits = await search_claim_hits(embedder, vectors, built.query, published, search_limit)
    resolution = resolve_claim_hits(graph, hits, published)
    for _hit, claim in resolution.resolved:
        found = claim_rows.get(claim.claim_id)
        if found is None:
            claim_rows[claim.claim_id] = (claim, {"claims"})
        else:
            found[1].add("claims")
    outcome = build_paper_evidence(
        graph,
        value_rows=value_rows,
        claim_rows=[(row, _channel(via)) for row, via in claim_rows.values()],
        candidate_formulas=candidate_formulas,
        ingested_publication_ids=ingested_publication_ids,
    )
    return PaperEvidenceRead(
        items=outcome.items,
        statements=outcome.statements,
        provenance_unresolved=outcome.provenance_unresolved,
        claim_unresolved=resolution.unresolved,
        not_joinable=outcome.not_joinable,
        refused=outcome.refused,
        dropped_formulas=built.dropped_formulas,
    )


def build_paper_evidence(
    graph: GraphStore,
    *,
    value_rows: Iterable[GraphValueRow],
    claim_rows: Iterable[tuple[GraphClaimRow, RetrievedVia]],
    candidate_formulas: Sequence[str],
    ingested_publication_ids: Collection[str] = frozenset(),
) -> PaperEvidenceRead:
    """Items from graph rows: resolve provenance, join identity, build; drop and count the rest.

    The claim rows come with the channel that found each one. ``claim_unresolved`` and
    ``dropped_formulas`` are the similarity step's and are zero here.
    """
    candidate_keys = [
        key for key in (reduced_composition(f) for f in candidate_formulas) if key is not None
    ]
    ingested = frozenset(ingested_publication_ids)
    claims = list(claim_rows)
    chains = read_claim_provenance(
        graph, ((row.publication_id, row.claim_id) for row, _via in claims)
    )
    items: list[PaperEvidence] = []
    statements: dict[str, str] = {}
    tally = _Tally()

    for value in value_rows:
        doi = value_chain_doi(value)
        if doi is None:
            tally.unresolved()
            continue
        item = _build(
            tally,
            candidate_keys,
            ingested,
            evidence_id=value.value_id,
            kind="value",
            publication_id=value.publication_id,
            doi=doi,
            page=value.page,
            span_id=value.span_id,
            sentence_hash=value.sentence_hash,
            material_entity_id=value.material_entity_id,
            material_key=value.material_key,
            property_id=value.property_id,
            value=value.value,
            unit=value.unit,
            via="graph",
            statement_sha256=None,
        )
        if item is not None:
            items.append(item)

    for claim, via in claims:
        chain = chains.get((claim.publication_id, claim.claim_id))
        if chain is None or not claim_chain_resolves(claim, chain):
            tally.unresolved()
            continue
        item = _build(
            tally,
            candidate_keys,
            ingested,
            evidence_id=claim.claim_id,
            kind="claim",
            publication_id=claim.publication_id,
            doi=chain.doi,
            page=claim.page,
            span_id=claim.span_id,
            sentence_hash=claim.sentence_hash,
            material_entity_id=claim.material_entity_id,
            material_key=claim.material_key,
            property_id=claim.property_id,
            # A half pair is a value-less item: neither half is kept, and none is invented.
            value=claim.value if claim.value is not None and claim.unit is not None else None,
            unit=claim.unit if claim.value is not None and claim.unit is not None else None,
            via=via,
            statement_sha256=_sha256(chain.statement),
        )
        if item is not None:
            items.append(item)
            statements[claim.claim_id] = chain.statement

    return PaperEvidenceRead(
        items=tuple(sorted(items, key=lambda item: item.evidence_id)),
        statements=statements,
        provenance_unresolved=tally.provenance,
        claim_unresolved=0,
        not_joinable=tally.not_joinable,
        refused=tally.refused,
        dropped_formulas=0,
    )


# ---------------------------------------------------------------------------------- internals


@dataclass
class _Tally:
    """What one build left out, by reason."""

    provenance: int = 0
    not_joinable: int = 0
    refused: int = 0

    def unresolved(self) -> None:
        m4_counter(_PROVENANCE_UNRESOLVED).add()
        self.provenance += 1


def _channel(via: set[RetrievedVia]) -> RetrievedVia:
    if via == {"graph", "claims"}:
        return "both"
    return "claims" if via == {"claims"} else "graph"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _content_hash(fields: Mapping[str, object]) -> str:
    """SHA-256 of the canonical JSON of the fields that make the fact what it is."""
    payload = {"contract": CONTRACT_ID, **fields}
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return _sha256(text)


def _build(
    tally: _Tally,
    candidate_keys: Sequence[str],
    ingested: frozenset[str],
    *,
    evidence_id: str,
    kind: str,
    publication_id: str,
    doi: str,
    page: int,
    span_id: str,
    sentence_hash: str,
    material_entity_id: str | None,
    material_key: str | None,
    property_id: str,
    value: float | None,
    unit: str | None,
    via: RetrievedVia,
    statement_sha256: str | None,
) -> PaperEvidence | None:
    reduced = reduced_composition(material_key) if material_key is not None else None
    if material_entity_id is None or reduced is None:
        tally.not_joinable += 1
        return None
    fact = {
        "evidence_id": evidence_id,
        "kind": kind,
        "publication_id": publication_id,
        "doi": doi,
        "page": page,
        "span_id": span_id,
        "sentence_hash": sentence_hash,
        "material_entity_id": material_entity_id,
        "reduced_key": reduced,
        "property_id": property_id,
        "value": value,
        "unit": unit,
        "statement_sha256": statement_sha256,
    }
    try:
        return PaperEvidence.from_untrusted(
            {
                **fact,
                "match_class": match_class_for(reduced, candidate_keys),
                "retrieved_via": via,
                "ingested_this_run": publication_id in ingested,
                "content_hash": _content_hash(fact),
            }
        )
    except ContractInvalid:
        tally.refused += 1
        return None
