"""The claims channel: a vocabulary query, a similarity search and the graph check (§4.3).

Reading claims by similarity takes three steps, all here:

1. **The query text.** :func:`build_vocabulary_query` composes a ``VocabularyQuery`` from the
   registry's own names for the requested properties and the formulas that structure-database
   records carried. It takes ``EvidenceRecord`` values, which only provider parsing constructs
   (``evidence/normalize.py``); it does not take a string. A formula the user typed, a candidate
   target as the question stated it, or any text derived from the question has no way to enter:
   there is no parameter it could ride, and ``VocabularyQuery`` itself refuses anything that is
   not a registry name or a formula-shaped provider string. This is the one production module that
   builds a ``VocabularyQuery`` and the one that calls ``embed`` (a scan pins both).
2. **The search.** :func:`search_claim_hits` embeds that text with no query prefix (the claims
   were embedded as bare statements, so the matching query form is bare too) and asks the vector
   store for the nearest claims of the published publications. An empty published set returns
   nothing before the embedding call, so no embedding is paid for when nothing can be read.
3. **The graph check.** :func:`resolve_claim_hits` looks each hit up in the graph. A hit whose
   claim node does not resolve in a published paper's graph, or resolves to a different node than
   the hit named, is dropped and counted on ``claim_unresolved_count``; it never raises and is
   never cited.

Nothing here logs the query text, the vector, a payload or an id list.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

from martes.contracts.evidence import EvidenceRecord
from martes.contracts.vocabulary_query import (
    MAX_FORMULAS,
    MAX_NAMES,
    VocabularyQuery,
    VocabularyQueryRefused,
)
from martes.fusion.graph_read import GraphClaimRow, claim_by_id, claim_node_iri
from martes.graph.store import GraphStore
from martes.llm.embeddings import EmbeddingResult
from martes.obs.counters import m4_counter
from martes.registry import package_registry
from martes.vector.store import MAX_SEARCH_LIMIT, VectorStore

__all__ = [
    "DEFAULT_SEARCH_LIMIT",
    "ClaimHit",
    "ClaimResolution",
    "QueryEmbedder",
    "VocabularyBuild",
    "build_vocabulary_query",
    "resolve_claim_hits",
    "search_claim_hits",
]

DEFAULT_SEARCH_LIMIT: Final = 20
_UNRESOLVED: Final = "claim_unresolved_count"


class QueryEmbedder(Protocol):
    """The embedding boundary: ``DaemonClient.embed`` satisfies it; a test double stands here."""

    async def embed(self, parts: Sequence[VocabularyQuery]) -> EmbeddingResult: ...


@dataclass(frozen=True, slots=True)
class ClaimHit:
    """One similarity hit: the claim, the graph node the vector point named, and its score."""

    claim_id: str
    graph_node_id: str
    score: float


@dataclass(frozen=True, slots=True)
class VocabularyBuild:
    """A built query, and how many provider formulas it could not carry.

    ``dropped_formulas`` counts distinct provider formulas left out because the query refuses
    their form or because more than ``MAX_FORMULAS`` were offered (the first ones in sorted
    order are kept). Nothing is repaired or truncated inside a formula.
    """

    query: VocabularyQuery
    dropped_formulas: int


def build_vocabulary_query(
    property_ids: Sequence[str], records: Iterable[EvidenceRecord]
) -> VocabularyBuild:
    """The query for these registry properties and the formulas these provider records carry.

    Registry names come from the properties' own titles first and synonyms after, in the order
    the ids are given, up to ``MAX_NAMES``. Formulas come from ``records`` only. An unknown
    property id is refused (``vocabulary_property_unknown``); an empty result is refused by the
    query itself.
    """
    names = _registry_names(property_ids)
    offered = sorted({record.formula for record in records})
    kept: list[str] = []
    dropped = 0
    for formula in offered:
        if len(kept) >= MAX_FORMULAS:
            dropped += 1
            continue
        try:
            VocabularyQuery(formulas=[formula])
        except VocabularyQueryRefused:
            dropped += 1
            continue
        kept.append(formula)
    return VocabularyBuild(VocabularyQuery(names=names, formulas=kept), dropped)


async def search_claim_hits(
    embedder: QueryEmbedder,
    vectors: VectorStore,
    query: VocabularyQuery,
    published: Collection[str],
    limit: int = DEFAULT_SEARCH_LIMIT,
) -> list[ClaimHit]:
    """The nearest claims of the published publications to ``query``, best first.

    ``published`` has no default and an empty one returns ``[]`` before the embedding call. The
    vector store restricts the search to those publications and checks every hit again.
    """
    if not 1 <= limit <= MAX_SEARCH_LIMIT:
        raise ValueError("limit is outside the allowed range")
    if not published:
        return []
    result = await embedder.embed([query])
    if len(result.vectors) != 1:
        raise ValueError("one query text yields one vector")
    hits = vectors.search_claims(list(result.vectors[0]), limit, sorted(published))
    return [ClaimHit(claim_id, node, score) for claim_id, node, score in hits]


@dataclass(frozen=True, slots=True)
class ClaimResolution:
    """The hits that resolved, with their graph rows, and how many distinct hits did not."""

    resolved: tuple[tuple[ClaimHit, GraphClaimRow], ...]
    unresolved: int


def resolve_claim_hits(
    store: GraphStore, hits: Iterable[ClaimHit], published: Collection[str]
) -> ClaimResolution:
    """Each hit paired with its graph row; a hit that does not resolve is dropped and counted.

    A hit resolves when a published paper's graph holds a claim node with its id **and** that
    node is the one the hit named. Anything else is a stale or foreign point: counted on
    ``claim_unresolved_count`` (once per distinct claim id) and left out.
    """
    resolved: list[tuple[ClaimHit, GraphClaimRow]] = []
    unresolved = 0
    seen: set[str] = set()
    for hit in hits:
        if hit.claim_id in seen:
            continue
        seen.add(hit.claim_id)
        row = claim_by_id(store, hit.claim_id, published)
        if row is None or claim_node_iri(row) != hit.graph_node_id:
            m4_counter(_UNRESOLVED).add()
            unresolved += 1
            continue
        resolved.append((hit, row))
    return ClaimResolution(tuple(resolved), unresolved)


def _registry_names(property_ids: Sequence[str]) -> list[str]:
    registry = package_registry()
    properties = []
    for property_id in property_ids:
        found = registry.get_property(property_id) if type(property_id) is str else None
        if found is None:
            raise VocabularyQueryRefused("vocabulary_property_unknown")
        properties.append(found)
    titles = [prop.title for prop in properties]
    synonyms = [synonym for prop in properties for synonym in prop.synonyms]
    ordered: list[str] = []
    for name in (*titles, *synonyms):
        if name not in ordered:
            ordered.append(name)
    return ordered[:MAX_NAMES]
