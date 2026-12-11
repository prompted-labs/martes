"""The Qdrant store: preflight, closed payloads, deterministic ids, counts and the round-trip.

Every test here runs against ``qdrant-client``'s **local mode** (``QdrantClient(":memory:")``),
which validates a collection's configuration with the same server-side code a running Qdrant
does. That is what makes the "pre-created 384-d collection → exit 6" test a real test: the
mismatch is read back from a collection this file genuinely created at 384/Dot, not from a
re-assertion of the store's own constants. The graph half of the round-trip runs against a real
in-memory Oxigraph store built by S15's ``GraphStore``.

What local mode does **not** prove is stated rather than implied: the live server preflight and
the derived image's ownership of the named volume are S20's evidence, and no container is built,
pulled or started here.

Each criterion also runs its falsifier — the input that makes it red — because a check that
cannot fail proves nothing:

* a 384-d (and a 768-d/Dot) collection makes the preflight raise ``CollectionConfigMismatch``
  with ``collection_config_mismatch`` and exit 6, and the store still writes nothing because the
  ready flag never sets;
* a point whose node is absent, is typed as the other kind, has no stored point, or whose id does
  not derive from its node is refused with ``point_graph_mismatch``;
* a count that differs from the publication's claims/crops raises ``PointCountMismatch``;
* a 767-long, NaN or infinite vector is refused with the embedding named error and writes no
  point.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pyoxigraph import NamedNode, Quad
from qdrant_client import QdrantClient, models

from martes.cli.exit_codes import exit_code_for
from martes.contracts._base import ContractInvalid
from martes.contracts.vector_point import CONTRACT_ID, PointKind, VectorPoint
from martes.graph.iri import claim_iri, crop_iri, publication_graph_iri
from martes.graph.ontology import NAMESPACE
from martes.graph.store import GraphStore
from martes.llm.errors import ValidationFailed
from martes.obs import counters_snapshot
from martes.state.datadir import prepare_data_directory
from martes.state.errors import StoreUnavailable
from martes.vector.errors import (
    CollectionConfigMismatch,
    InvalidPointId,
    PointCountMismatch,
    PointGraphMismatch,
    VectorStoreNotReady,
)
from martes.vector.graph_index import OxigraphNodeIndex
from martes.vector.payload import (
    CLAIM_PAYLOAD_FIELDS,
    CROP_PAYLOAD_FIELDS,
    claim_payload,
    crop_payload,
    payload_for,
    point_from_payload,
)
from martes.vector.points import (
    point_id_for,
    point_id_for_node,
    point_id_for_point,
)
from martes.vector.store import (
    CLAIMS_COLLECTION,
    COLLECTIONS,
    CROPS_COLLECTION,
    VECTOR_DIMENSION,
    PendingPoint,
    VectorStore,
)

PUBLICATION = "pub_" + "0" * 32
OTHER_PUBLICATION = "pub_" + "1" * 32
GRAPH = publication_graph_iri(PUBLICATION)
OTHER_GRAPH = publication_graph_iri(OTHER_PUBLICATION)

CLAIM_A = "clm_" + "a" * 32
CLAIM_B = "clm_" + "b" * 32
CLAIM_C = "clm_" + "c" * 32
CROP = "crp_" + "d" * 32
CLAIM_NODE = claim_iri(GRAPH, CLAIM_A)
OTHER_CLAIM_NODE = claim_iri(OTHER_GRAPH, CLAIM_C)
WRONG_TYPE_NODE = claim_iri(GRAPH, CLAIM_B)
CROP_NODE = crop_iri(GRAPH, CROP)

SENTENCE_HASH = "e" * 64
CLAIM_TEXT_HASH = "f" * 64
IMAGE_HASH = "1" * 64
CAPTION_HASH = "2" * 64
SPAN_ID = "spn_" + "3" * 32
DOI = "10.1234/example"
EMBEDDING_TAG = "embeddinggemma-2:440m"
EMBEDDING_DIGEST = "sha256:" + "4" * 64
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"


def vector(seed: float = 0.0) -> tuple[float, ...]:
    return (seed,) + (0.0,) * (VECTOR_DIMENSION - 1)


def claim_point(**over: Any) -> VectorPoint:
    values: dict[str, Any] = {
        "kind": "claim",
        "graph_node_id": CLAIM_NODE,
        "publication_id": PUBLICATION,
        "doi": DOI,
        "page": 3,
        "origin": "text",
        "claim_id": CLAIM_A,
        "sentence_hash": SENTENCE_HASH,
        "span_id": SPAN_ID,
        "section": "results",
        "claim_text_sha256": CLAIM_TEXT_HASH,
        "prompt_id": "martes.prompt.claim_set",
        "prompt_version": "0.2.0",
        "model_tag": "glm-5.3-flash:cloud",
        "embedding_tag": EMBEDDING_TAG,
        "embedding_digest": EMBEDDING_DIGEST,
        "embedding_dim": VECTOR_DIMENSION,
        "embedding_source": "text",
    }
    values.update(over)
    return VectorPoint(**values)


def crop_point(**over: Any) -> VectorPoint:
    values: dict[str, Any] = {
        "kind": "crop",
        "graph_node_id": CROP_NODE,
        "publication_id": PUBLICATION,
        "doi": DOI,
        "page": 5,
        "origin": "figure",
        "crop_id": CROP,
        "image_sha256": IMAGE_HASH,
        "caption_sha256": CAPTION_HASH,
        "detector_version": "martes.crop/1",
        "embedding_tag": EMBEDDING_TAG,
        "embedding_digest": EMBEDDING_DIGEST,
        "embedding_dim": VECTOR_DIMENSION,
        "embedding_source": "image",
    }
    values.update(over)
    return VectorPoint(**values)


def _typed_node(node: str, kind: str, graph: str) -> Quad:
    return Quad(
        NamedNode(node),
        NamedNode(RDF_TYPE),
        NamedNode(NAMESPACE + kind),
        NamedNode(graph),
    )


def publish(graph: GraphStore, node: str, kind: str, *, publication_graph: str) -> None:
    graph.publish_quads(publication_graph, [_typed_node(node, kind, publication_graph)])


class _AnyNode:
    """A graph double for tests whose subject is the store, not the graph check."""

    def contains(self, *, kind: PointKind, graph_node_id: str, publication_id: str) -> bool:
        return True


@pytest.fixture
def client() -> QdrantClient:
    return QdrantClient(":memory:")


@pytest.fixture
def graph(tmp_path: Path) -> GraphStore:
    return GraphStore(prepare_data_directory(tmp_path / "data"))


@pytest.fixture
def store(client: QdrantClient, graph: GraphStore) -> VectorStore:
    return VectorStore(client, OxigraphNodeIndex(graph))


def _counter(name: str) -> int:
    return counters_snapshot().get(name, {}).get((), 0)


# --- point ids: deterministic, kind-scoped, and derivable from either side ------------------


def test_a_point_id_is_stable_and_kind_scoped() -> None:
    first = point_id_for("claim", CLAIM_A)
    assert first == point_id_for("claim", CLAIM_A)
    assert first != point_id_for("crop", CROP)
    assert first != point_id_for("claim", CLAIM_B)


def test_two_different_nodes_do_not_collide() -> None:
    identifiers = {point_id_for("claim", "clm_" + f"{index:032x}") for index in range(256)}
    assert len(identifiers) == 256


def test_a_node_iri_derives_the_same_id_as_its_point() -> None:
    assert point_id_for_node("claim", CLAIM_NODE) == point_id_for_point(claim_point())
    assert point_id_for_node("crop", CROP_NODE) == point_id_for_point(crop_point())


def test_a_non_node_iri_derives_no_id() -> None:
    with pytest.raises(InvalidPointId):
        point_id_for_node("claim", GRAPH)
    with pytest.raises(InvalidPointId):
        point_id_for_node("crop", CLAIM_NODE)
    with pytest.raises(InvalidPointId):
        point_id_for("claim", CROP)


# --- the closed per-kind payload -----------------------------------------------------------


def test_the_payload_key_sets_partition_the_contract() -> None:
    """Adding a field to ``vector_point.py`` without deciding its kind reds this test."""
    common = {
        "kind",
        "graph_node_id",
        "publication_id",
        "publication_origin",
        "doi",
        "document_id",
        "page",
        "origin",
        "embedding_tag",
        "embedding_digest",
        "embedding_dim",
        "embedding_source",
    }
    assert CLAIM_PAYLOAD_FIELDS & CROP_PAYLOAD_FIELDS == common
    assert CLAIM_PAYLOAD_FIELDS | CROP_PAYLOAD_FIELDS == set(VectorPoint.model_fields)
    assert CLAIM_PAYLOAD_FIELDS - CROP_PAYLOAD_FIELDS == {
        "claim_id",
        "sentence_hash",
        "span_id",
        "section",
        "claim_text_sha256",
        "prompt_id",
        "prompt_version",
        "model_tag",
    }
    assert CROP_PAYLOAD_FIELDS - CLAIM_PAYLOAD_FIELDS == {
        "crop_id",
        "image_sha256",
        "caption_sha256",
        "detector_version",
    }


def test_a_claim_payload_is_closed_and_null_free() -> None:
    payload = claim_payload(claim_point())
    # A DOI point carries no document id; an absent optional field is omitted, not nulled.
    assert set(payload) == (CLAIM_PAYLOAD_FIELDS - {"document_id"}) | {"contract_id"}
    assert payload["contract_id"] == CONTRACT_ID
    assert None not in payload.values()


def test_an_optional_field_is_omitted_not_nulled() -> None:
    """``section`` is optional in the contract; the payload omits it rather than storing null."""
    point = claim_point(section=None)
    payload = claim_payload(point)
    assert "section" not in payload
    assert set(payload) == (CLAIM_PAYLOAD_FIELDS - {"section", "document_id"}) | {"contract_id"}
    assert None not in payload.values()
    assert point_from_payload(payload) == point


def test_a_crop_payload_is_closed_and_null_free() -> None:
    payload = crop_payload(crop_point())
    assert set(payload) == (CROP_PAYLOAD_FIELDS - {"document_id"}) | {"contract_id"}
    assert payload["contract_id"] == CONTRACT_ID
    assert None not in payload.values()


def test_a_payload_round_trips_through_the_contract() -> None:
    for point in (claim_point(), crop_point()):
        payload = payload_for(point)
        assert point_from_payload(payload) == point
        assert point_from_payload(json.loads(json.dumps(payload))) == point


def test_a_payload_with_a_foreign_kind_field_is_refused() -> None:
    payload = claim_payload(claim_point())
    payload["crop_id"] = CROP
    with pytest.raises(ContractInvalid) as raised:
        point_from_payload(payload)
    assert raised.value.reason_code == "point_payload_extra"


def test_the_contract_id_is_required() -> None:
    payload = claim_payload(claim_point())
    del payload["contract_id"]
    with pytest.raises(ContractInvalid) as raised:
        point_from_payload(payload)
    assert raised.value.reason_code == "point_contract_id"
    payload["contract_id"] = "martes.vector_point/2"
    with pytest.raises(ContractInvalid):
        point_from_payload(payload)


def test_an_unknown_kind_is_refused() -> None:
    payload = claim_payload(claim_point())
    payload["kind"] = "entity"
    with pytest.raises(ContractInvalid) as raised:
        point_from_payload(payload)
    assert raised.value.reason_code == "point_kind_unknown"


def test_a_per_kind_door_refuses_the_other_kind() -> None:
    with pytest.raises(ValueError):
        claim_payload(crop_point())
    with pytest.raises(ValueError):
        crop_payload(claim_point())


# --- the preflight ------------------------------------------------------------------------


def test_an_absent_collection_is_created_at_768_cosine(client: QdrantClient) -> None:
    store = VectorStore(client, _AnyNode())
    store.preflight()
    for collection in COLLECTIONS:
        vectors = client.get_collection(collection).config.params.vectors
        assert isinstance(vectors, models.VectorParams)
        assert vectors.size == 768
        assert vectors.distance is models.Distance.COSINE


def test_a_pre_created_384_collection_exits_6_and_writes_no_point(
    client: QdrantClient,
) -> None:
    """The criterion's falsifier: a real 384/Dot collection, not a re-assertion of constants."""
    for collection in COLLECTIONS:
        client.create_collection(
            collection,
            vectors_config=models.VectorParams(size=384, distance=models.Distance.DOT),
        )
    before = _counter("collection_config_mismatch_count")
    store = VectorStore(client, _AnyNode())

    with pytest.raises(CollectionConfigMismatch) as raised:
        store.preflight()

    assert raised.value.reason_code == "collection_config_mismatch"
    assert raised.value.collection in COLLECTIONS
    assert exit_code_for(raised.value) == 6
    assert _counter("collection_config_mismatch_count") == before + 1
    assert client.count(CLAIMS_COLLECTION, exact=True).count == 0
    assert client.count(CROPS_COLLECTION, exact=True).count == 0

    # The write gate is structural: no preflight success, no write, whatever the caller does.
    with pytest.raises(VectorStoreNotReady):
        store.upsert([PendingPoint(claim_point(), vector())])
    assert client.count(CLAIMS_COLLECTION, exact=True).count == 0


def test_a_768_dot_collection_is_also_a_mismatch(client: QdrantClient) -> None:
    client.create_collection(
        CLAIMS_COLLECTION,
        vectors_config=models.VectorParams(size=768, distance=models.Distance.DOT),
    )
    store = VectorStore(client, _AnyNode())
    with pytest.raises(CollectionConfigMismatch):
        store.preflight()
    # The preflight stops at the first mismatch, so the second collection is never created.
    assert client.collection_exists(CROPS_COLLECTION) is False


def test_the_preflight_is_idempotent(client: QdrantClient) -> None:
    store = VectorStore(client, _AnyNode())
    store.preflight()
    store.preflight()
    assert client.collection_exists(CLAIMS_COLLECTION) is True


def test_a_client_failure_is_store_unavailable(
    client: QdrantClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A transport failure cannot be produced by local mode, so it is a documented double."""

    def refuse(collection_name: str) -> bool:
        raise OSError("the store is down")

    monkeypatch.setattr(client, "collection_exists", refuse)
    before = _counter("qdrant_unavailable_count")
    with pytest.raises(StoreUnavailable) as raised:
        VectorStore(client, _AnyNode()).preflight()
    assert raised.value.store == "qdrant"
    assert exit_code_for(raised.value) == 3
    assert _counter("qdrant_unavailable_count") == before + 1


# --- writes, counts and the assertion -----------------------------------------------------


def test_a_write_before_any_preflight_is_refused(client: QdrantClient) -> None:
    store = VectorStore(client, _AnyNode())
    with pytest.raises(VectorStoreNotReady):
        store.upsert([PendingPoint(claim_point(), vector())])
    assert client.collection_exists(CLAIMS_COLLECTION) is False


def test_upsert_and_counts_are_per_publication(store: VectorStore, graph: GraphStore) -> None:
    publish(graph, CLAIM_NODE, "Claim", publication_graph=GRAPH)
    publish(graph, CROP_NODE, "Crop", publication_graph=GRAPH)
    publish(graph, claim_iri(GRAPH, CLAIM_B), "Claim", publication_graph=GRAPH)
    publish(graph, OTHER_CLAIM_NODE, "Claim", publication_graph=OTHER_GRAPH)
    store.preflight()

    written = store.upsert(
        [
            PendingPoint(claim_point(), vector(1.0)),
            PendingPoint(
                claim_point(claim_id=CLAIM_B, graph_node_id=claim_iri(GRAPH, CLAIM_B)), vector(2.0)
            ),
            PendingPoint(
                claim_point(
                    claim_id=CLAIM_C,
                    graph_node_id=OTHER_CLAIM_NODE,
                    publication_id=OTHER_PUBLICATION,
                ),
                vector(3.0),
            ),
            PendingPoint(crop_point(), vector(4.0)),
        ]
    )

    assert written == 4
    assert store.counts() == {CLAIMS_COLLECTION: 3, CROPS_COLLECTION: 1}
    assert store.counts(publication_id=PUBLICATION) == {CLAIMS_COLLECTION: 2, CROPS_COLLECTION: 1}
    assert store.counts(publication_id=OTHER_PUBLICATION) == {
        CLAIMS_COLLECTION: 1,
        CROPS_COLLECTION: 0,
    }
    store.assert_counts(publication_id=PUBLICATION, claims=2, crops=1)
    store.assert_counts(publication_id=OTHER_PUBLICATION, claims=1, crops=0)


def test_the_count_assertion_is_red_on_a_wrong_count(store: VectorStore, graph: GraphStore) -> None:
    publish(graph, CLAIM_NODE, "Claim", publication_graph=GRAPH)
    store.preflight()
    store.upsert([PendingPoint(claim_point(), vector())])

    with pytest.raises(PointCountMismatch):
        store.assert_counts(publication_id=PUBLICATION, claims=2, crops=0)
    with pytest.raises(PointCountMismatch):
        store.assert_counts(publication_id=PUBLICATION, claims=1, crops=1)


# --- the id round-trip against the graph --------------------------------------------------


def test_the_id_round_trip_resolves_both_ways(store: VectorStore, graph: GraphStore) -> None:
    publish(graph, CLAIM_NODE, "Claim", publication_graph=GRAPH)
    publish(graph, CROP_NODE, "Crop", publication_graph=GRAPH)
    store.preflight()
    claim = claim_point()
    crop = crop_point()
    store.upsert([PendingPoint(claim, vector(1.0)), PendingPoint(crop, vector(2.0))])

    # point -> graph: the node is there, with the point's own type.
    assert store.node_for_point(claim) == CLAIM_NODE
    assert store.node_for_point(crop) == CROP_NODE

    # graph node -> point: the id derives from the node and the stored payload is the contract.
    stored_claim = store.point_for_node("claim", CLAIM_NODE, publication_id=PUBLICATION)
    assert stored_claim.point_id == point_id_for_point(claim)
    assert stored_claim.point == claim
    stored_crop = store.point_for_node("crop", CROP_NODE, publication_id=PUBLICATION)
    assert stored_crop.point == crop

    # Both halves in one call.
    assert store.round_trip(claim) == stored_claim
    assert store.round_trip(crop) == stored_crop


def test_a_point_with_no_graph_node_is_rejected(store: VectorStore) -> None:
    store.preflight()
    with pytest.raises(PointGraphMismatch):
        store.upsert([PendingPoint(claim_point(), vector())])
    assert store.counts() == {CLAIMS_COLLECTION: 0, CROPS_COLLECTION: 0}


def test_a_node_of_the_wrong_type_is_rejected(store: VectorStore, graph: GraphStore) -> None:
    publish(graph, WRONG_TYPE_NODE, "Crop", publication_graph=GRAPH)
    point = claim_point(claim_id=CLAIM_B, graph_node_id=WRONG_TYPE_NODE)
    with pytest.raises(PointGraphMismatch):
        store.node_for_point(point)


def test_a_node_with_no_point_is_rejected(store: VectorStore, graph: GraphStore) -> None:
    publish(graph, CLAIM_NODE, "Claim", publication_graph=GRAPH)
    store.preflight()
    with pytest.raises(PointGraphMismatch):
        store.point_for_node("claim", CLAIM_NODE, publication_id=PUBLICATION)


def test_a_point_written_around_the_graph_gate_is_caught(
    store: VectorStore, client: QdrantClient, graph: GraphStore
) -> None:
    """A stale point (node dropped after the write) must not round-trip."""
    publish(graph, CLAIM_NODE, "Claim", publication_graph=GRAPH)
    store.preflight()
    point = claim_point()
    client.upsert(
        CLAIMS_COLLECTION,
        points=[
            models.PointStruct(
                id=point_id_for_point(point), vector=list(vector()), payload=payload_for(point)
            )
        ],
        wait=True,
    )
    assert graph.drop_graph(GRAPH) is True
    with pytest.raises(PointGraphMismatch):
        store.round_trip(point)


def test_an_id_that_does_not_derive_from_its_node_is_rejected(
    store: VectorStore, graph: GraphStore
) -> None:
    publish(graph, CLAIM_NODE, "Claim", publication_graph=GRAPH)
    store.preflight()
    # Both values are contract-valid and the node exists; only the pair is inconsistent.
    point = claim_point(claim_id=CLAIM_B)
    with pytest.raises(PointGraphMismatch):
        store.upsert([PendingPoint(point, vector())])


# --- no point without a usable vector -----------------------------------------------------


def test_a_wrong_dimension_vector_is_refused_and_writes_nothing(store: VectorStore) -> None:
    store.preflight()
    before = _counter("embedding_reject_count")
    with pytest.raises(ValidationFailed) as raised:
        store.upsert([PendingPoint(claim_point(), (0.0,) * (VECTOR_DIMENSION - 1))])
    assert raised.value.reason_code == "embedding_dimension_mismatch"
    assert _counter("embedding_reject_count") == before + 1
    assert store.counts() == {CLAIMS_COLLECTION: 0, CROPS_COLLECTION: 0}


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_a_non_finite_vector_is_refused_and_writes_nothing(store: VectorStore, bad: float) -> None:
    store.preflight()
    values = (bad,) + (0.0,) * (VECTOR_DIMENSION - 1)
    before = _counter("embedding_reject_count")
    with pytest.raises(ValidationFailed) as raised:
        store.upsert([PendingPoint(claim_point(), values)])
    assert raised.value.reason_code == "embedding_not_finite"
    assert _counter("embedding_reject_count") == before + 1
    assert store.counts() == {CLAIMS_COLLECTION: 0, CROPS_COLLECTION: 0}
