"""The Qdrant store: two collections, the preflight, the write and the count/round-trip checks.

Milestone M3 stores vectors on the **Qdrant server** in the ``internal`` zone (design
§B.5, §B.9.1–§B.9.2). This module is the store's whole contract; it never constructs a client
(the one construction site is C-13, and a local ``:memory:`` client is a test tool, not a
product fallback), builds one query only (the published-set claim search, below), and never
reads a secret.

**Two collections, one kind each.** ``martes_claims`` holds claim-text points and
``martes_crops`` holds crop-image points. The split is deliberate, so the
per-kind count assertion is a count of one collection, not a filtered guess over a mixed one.

**The preflight is the write gate.** For each collection: absent → create with
``size=768, distance=Cosine``; present with any other ``(size, distance)`` → raise
``CollectionConfigMismatch`` (``collection_config_mismatch``, exit 6), increment
``collection_config_mismatch_count`` and write nothing. ``upsert`` refuses to run unless a
preflight has succeeded (``VectorStoreNotReady``), so "no point written" is structural rather
than a convention the caller must remember.

**What is checked before a byte is written.** A point id must derive from the point's own
claim/crop id **and** from its graph node (an IRI whose local id differs is a mismatch); the
node must resolve in the publication graph with the point's RDF type (``GraphNodeIndex``); and
every vector must be exactly 768 finite floats (a NaN, an infinity or a wrong length is refused
with ``ValidationFailed("embedding", …)`` and ``embedding_reject_count``, so no point is ever
written without a usable vector).

**Counts are per publication.** The store persists across runs, so a global count would mix
publications; the assertion filters on the payload's ``publication_id``. ``assert_counts`` is
the D7 measurement: the claim collection's count for this publication equals its publishable
claims and the crop collection's equals its published crops.

**The claim search is restricted by its argument.** ``search_claims`` takes the publication ids
a caller may see and has no unfiltered form: the id list is required, an empty list returns
nothing without calling the client, and a malformed one raises before any call. The filter is
built before the client wrapper, so bad input is never reported as the store being down. Every
returned hit is checked again against the requested set. The vectors are not the control: a
retracted publication's points stay in the collection, and only this filter keeps them out.

Failure modes, stated for the caller: a client transport or server failure is
``StoreUnavailable("qdrant")`` (exit 3) with ``qdrant_unavailable_count``. A preflight that
creates the first collection and then finds the second mismatched leaves the first empty — no
point is written, because the preflight never sets the ready flag on a failure path.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, TypeVar

from qdrant_client import QdrantClient, models
from qdrant_client.http.exceptions import ResponseHandlingException, UnexpectedResponse
from qdrant_client.http.models import QueryResponse

from martes.contracts._base import ContractInvalid
from martes.contracts.vector_point import PointKind, VectorPoint
from martes.graph.iri import validate_publication_id
from martes.llm.errors import ValidationFailed
from martes.obs.counters import m3_counter
from martes.state.errors import StoreUnavailable
from martes.vector.errors import (
    CollectionConfigMismatch,
    PointCountMismatch,
    PointGraphMismatch,
    VectorStoreNotReady,
)
from martes.vector.graph_index import GraphNodeIndex
from martes.vector.identity import EMBEDDING_DIMENSION
from martes.vector.payload import payload_for, point_from_payload
from martes.vector.points import point_id_for_node, point_id_for_point

__all__ = [
    "CLAIMS_COLLECTION",
    "COLLECTION_BY_KIND",
    "COLLECTIONS",
    "CROPS_COLLECTION",
    "MAX_PUBLICATION_IDS",
    "MAX_SEARCH_LIMIT",
    "VECTOR_DIMENSION",
    "VECTOR_DISTANCE",
    "PendingPoint",
    "StoredPoint",
    "VectorStore",
]

CLAIMS_COLLECTION: Final = "martes_claims"
CROPS_COLLECTION: Final = "martes_crops"
COLLECTIONS: Final = (CLAIMS_COLLECTION, CROPS_COLLECTION)
COLLECTION_BY_KIND: Final[Mapping[PointKind, str]] = MappingProxyType(
    {"claim": CLAIMS_COLLECTION, "crop": CROPS_COLLECTION}
)

# The collection size is the embedding identity's measured dimension, not a second literal: a
# collection created at another size would be refused by the boot assertion's own number.
VECTOR_DIMENSION: Final = EMBEDDING_DIMENSION
VECTOR_DISTANCE: Final = models.Distance.COSINE

# Bounds on a claim search: a result page and the size of the published set it may name.
MAX_SEARCH_LIMIT: Final = 100
MAX_PUBLICATION_IDS: Final = 10_000

# The client raises one of these when it cannot reach or parse the server. Local mode raises
# plain ``ValueError``; the remote path raises ``UnexpectedResponse``/``ResponseHandlingException``
# (disjoint hierarchies — both are named here). ``RuntimeError`` is the local storage lock.
_CLIENT_ERRORS: Final[tuple[type[BaseException], ...]] = (
    UnexpectedResponse,
    ResponseHandlingException,
    OSError,
    RuntimeError,
    ValueError,
)

_Result = TypeVar("_Result")


@dataclass(frozen=True)
class PendingPoint:
    """One point the stage wants written: its validated contract and its vector."""

    point: VectorPoint
    vector: Sequence[float]


@dataclass(frozen=True)
class StoredPoint:
    """A stored point read back: the deterministic id and the contract-validated payload."""

    point_id: str
    point: VectorPoint


class VectorStore:
    """The two collections, their preflight, and the point write/read surface."""

    def __init__(self, client: QdrantClient, nodes: GraphNodeIndex) -> None:
        self._client = client
        self._nodes = nodes
        self._ready = False

    # -- preflight -------------------------------------------------------------------------

    def preflight(self) -> None:
        """Create an absent collection at 768/Cosine; refuse any present other configuration."""
        for collection in COLLECTIONS:
            if not self._exists(collection):
                self._create(collection)
                continue
            if _vector_shape(self._info(collection)) != (VECTOR_DIMENSION, VECTOR_DISTANCE):
                m3_counter("collection_config_mismatch_count").add()
                raise CollectionConfigMismatch(collection)
        self._ready = True

    # -- write -----------------------------------------------------------------------------

    def upsert(self, points: Iterable[PendingPoint]) -> int:
        """Write points to their kinds' collections; returns how many were written.

        Every point is checked before the first upsert call, so a refused point writes nothing
        (including the points that precede it in the iterable). The two collections are written
        in two calls; a server failure between them leaves the first written, which is the
        publish protocol's abandonment path (drop the graph, delete the publication's points),
        not an atomicity claim this method makes.
        """
        if not self._ready:
            raise VectorStoreNotReady()
        batches: dict[str, list[models.PointStruct]] = {name: [] for name in COLLECTIONS}
        written = 0
        for entry in points:
            point = entry.point
            identifier = self._checked_point_id(point)
            vector = self._checked_vector(entry.vector)
            self._checked_node(point)
            batches[COLLECTION_BY_KIND[point.kind]].append(
                models.PointStruct(id=identifier, vector=vector, payload=payload_for(point))
            )
            written += 1
        for collection, structs in batches.items():
            if structs:
                self._write_batch(collection, structs)
        return written

    # -- reads, counts and the id round-trip ------------------------------------------------

    def count(self, kind: PointKind, *, publication_id: str | None = None) -> int:
        """The collection's exact point count, optionally for one publication only."""
        return self._count(COLLECTION_BY_KIND[kind], publication_id)

    def counts(self, *, publication_id: str | None = None) -> dict[str, int]:
        """Point counts by collection name (the D7 measurement's unit)."""
        return {
            name: self.count(kind, publication_id=publication_id)
            for kind, name in COLLECTION_BY_KIND.items()
        }

    def assert_counts(self, *, publication_id: str, claims: int, crops: int) -> None:
        """Assert this publication's per-collection counts equal its claims and crops (D7)."""
        if self.count("claim", publication_id=publication_id) != claims:
            raise PointCountMismatch()
        if self.count("crop", publication_id=publication_id) != crops:
            raise PointCountMismatch()

    def point_for_node(
        self, kind: PointKind, graph_node_id: str, *, publication_id: str
    ) -> StoredPoint:
        """Resolve a graph node IRI to its stored point (the graph → store half of the round-trip).

        The id is derived from the node, so no index is consulted; the stored payload must name
        the same node, publication and kind, or the point/graph pair is a mismatch.
        """
        identifier = point_id_for_node(kind, graph_node_id)
        records = self._retrieve(COLLECTION_BY_KIND[kind], identifier)
        if len(records) != 1 or records[0].payload is None:
            raise PointGraphMismatch()
        stored = StoredPoint(identifier, point_from_payload(records[0].payload))
        if (
            stored.point.kind != kind
            or stored.point.publication_id != publication_id
            or stored.point.graph_node_id != graph_node_id
        ):
            raise PointGraphMismatch()
        return stored

    def node_for_point(self, point: VectorPoint) -> str:
        """Resolve a point to its graph node (the point → graph half of the round-trip).

        The point's id is checked against its node first, so an IRI whose local id differs from
        the point's claim/crop id is a mismatch even when the IRI itself exists in the graph.
        """
        self._checked_point_id(point)
        self._checked_node(point)
        return point.graph_node_id

    def round_trip(self, point: VectorPoint) -> StoredPoint:
        """Both halves: the node is in the graph, and the node resolves back to the point."""
        identifier = self._checked_point_id(point)
        self._checked_node(point)
        stored = self.point_for_node(
            point.kind, point.graph_node_id, publication_id=point.publication_id
        )
        if stored.point_id != identifier or stored.point != point:
            raise PointGraphMismatch()
        return stored

    def search_claims(
        self, vector: Sequence[float], limit: int, publication_ids: Sequence[str]
    ) -> list[tuple[str, str, float]]:
        """The claims most similar to ``vector``, among the named publications only.

        Returns ``(claim_id, graph_node_id, score)`` tuples, best first, at most ``limit`` of
        them. ``publication_ids`` is required and is the whole access control: an empty list
        returns ``[]`` without calling the client, and ``None``, a bare string, a malformed id
        or an oversized list raises before any call. There is no way to search every
        publication. The query vector is checked like a written one (768 finite floats).

        Each hit is validated again: its payload must be a claim point of this contract and its
        publication must be one that was asked for; any other hit is dropped, never returned.
        No payload leaves this method, and nothing is logged or counted for a search.
        """
        wanted = _checked_publication_ids(publication_ids)
        count = _checked_limit(limit)
        query = self._checked_vector(vector)
        if not wanted:
            return []
        # Built here, not inside the client wrapper: a validation error in the filter must not
        # be reported as the store being unreachable.
        query_filter = models.Filter(
            must=[models.FieldCondition(key="publication_id", match=models.MatchAny(any=wanted))]
        )

        def search() -> QueryResponse:
            return self._client.query_points(
                collection_name=CLAIMS_COLLECTION,
                query=query,
                query_filter=query_filter,
                limit=count,
                with_payload=True,
                with_vectors=False,
            )

        response = self._call(search)
        allowed = frozenset(wanted)
        hits: list[tuple[str, str, float]] = []
        for scored in response.points:
            if scored.payload is None:
                continue
            try:
                point = point_from_payload(scored.payload)
            except ContractInvalid:
                continue
            if (
                point.kind != "claim"
                or point.claim_id is None
                or point.publication_id not in allowed
            ):
                continue
            hits.append((point.claim_id, point.graph_node_id, float(scored.score)))
        return hits

    # -- the checks ------------------------------------------------------------------------

    def _exists(self, collection: str) -> bool:
        def exists() -> bool:
            return self._client.collection_exists(collection)

        return self._call(exists)

    def _create(self, collection: str) -> None:
        def create() -> None:
            self._client.create_collection(
                collection_name=collection,
                vectors_config=models.VectorParams(size=VECTOR_DIMENSION, distance=VECTOR_DISTANCE),
            )

        self._call(create)

    def _info(self, collection: str) -> models.CollectionInfo:
        def info() -> models.CollectionInfo:
            return self._client.get_collection(collection)

        return self._call(info)

    def _write_batch(self, collection: str, structs: list[models.PointStruct]) -> None:
        def write() -> None:
            self._client.upsert(collection_name=collection, points=structs, wait=True)

        self._call(write)

    def _count(self, collection: str, publication_id: str | None) -> int:
        def count() -> models.CountResult:
            return self._client.count(
                collection_name=collection,
                count_filter=_publication_filter(publication_id),
                exact=True,
            )

        return int(self._call(count).count)

    def _retrieve(self, collection: str, identifier: str) -> list[models.Record]:
        def retrieve() -> list[models.Record]:
            return self._client.retrieve(
                collection_name=collection,
                ids=[identifier],
                with_payload=True,
                with_vectors=False,
            )

        return self._call(retrieve)

    def _checked_point_id(self, point: VectorPoint) -> str:
        identifier = point_id_for_point(point)
        if point_id_for_node(point.kind, point.graph_node_id) != identifier:
            raise PointGraphMismatch()
        return identifier

    def _checked_node(self, point: VectorPoint) -> None:
        if not self._nodes.contains(
            kind=point.kind,
            graph_node_id=point.graph_node_id,
            publication_id=point.publication_id,
        ):
            raise PointGraphMismatch()

    def _checked_vector(self, vector: Sequence[float]) -> list[float]:
        values = tuple(vector)
        if len(values) != VECTOR_DIMENSION:
            m3_counter("embedding_reject_count").add()
            raise ValidationFailed("embedding", "embedding_dimension_mismatch")
        if any(
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or not math.isfinite(value)
            for value in values
        ):
            m3_counter("embedding_reject_count").add()
            raise ValidationFailed("embedding", "embedding_not_finite")
        return [float(value) for value in values]

    def _call(self, operation: Callable[[], _Result]) -> _Result:
        try:
            return operation()
        except _CLIENT_ERRORS:
            m3_counter("qdrant_unavailable_count").add()
            raise StoreUnavailable("qdrant") from None


def _vector_shape(info: models.CollectionInfo) -> tuple[int, models.Distance] | None:
    """The collection's single anonymous vector shape, or ``None`` for any other config.

    A named-vector config is a dict, and an absent one is ``None``; neither is this store's
    ``(768, Cosine)`` shape, so both are a mismatch rather than an exception path.
    """
    vectors = info.config.params.vectors
    if isinstance(vectors, models.VectorParams):
        return (int(vectors.size), vectors.distance)
    return None


def _checked_publication_ids(publication_ids: object) -> list[str]:
    """The sorted, de-duplicated, validated ids; raises on anything that is not a list of ids.

    A ``str`` is a sequence of one-character strings, so it is refused by type, as is ``None``;
    each element must be a ``pub_`` id (``validate_publication_id``).
    """
    if type(publication_ids) is not list and type(publication_ids) is not tuple:
        raise TypeError("publication_ids is a list or tuple of publication ids")
    if len(publication_ids) > MAX_PUBLICATION_IDS:
        raise ValueError("too many publication ids for one search")
    return sorted({validate_publication_id(value) for value in publication_ids})


def _checked_limit(limit: object) -> int:
    if type(limit) is not int:
        raise TypeError("limit is an int")
    if not 1 <= limit <= MAX_SEARCH_LIMIT:
        raise ValueError("limit is outside the allowed range")
    return limit


def _publication_filter(publication_id: str | None) -> models.Filter | None:
    if publication_id is None:
        return None
    return models.Filter(
        must=[
            models.FieldCondition(
                key="publication_id",
                match=models.MatchValue(value=validate_publication_id(publication_id)),
            )
        ]
    )
