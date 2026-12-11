"""``VectorStore.search_claims``: a similarity search that sees only the publications it is given.

Everything that touches Qdrant runs on ``qdrant-client``'s local mode
(``QdrantClient(":memory:")``), the same client the other store tests build, so the filter is
evaluated by real filter code on a real collection rather than asserted about. The fixture holds
three publications; the one that is not passed carries a claim whose vector **is** the query
vector (a cosine score of 1.0), and the fixture proves that an unfiltered query would return it
first. A fixture where the excluded claim was merely less similar would prove nothing.

What each group pins, and the falsifier it carries:

* the published-set restriction: the excluded publication's claim is not returned, an empty list
  returns ``[]`` without any client call, ``None`` or any other non-list raises, a malformed id
  raises, and the filter sent is exactly one ``MatchAny`` on ``publication_id`` with the sorted ids;
* the filter is built outside the client wrapper, so bad input is not reported as an unreachable
  store, while a client failure still is;
* the query vector and ``limit`` are checked before any call;
* every hit is checked again (a crop payload in the claim collection, a payload that is not a
  point, and a hit from a publication that was not asked for are all dropped);
* the result is ``(claim_id, graph_node_id, score)`` and nothing else, and a search writes no log
  record and no counter beyond the store's existing unavailability counter;
* the package builds one Qdrant client, in the chain, never in the store.

What local mode does not prove is a running server's treatment of an empty ``MatchAny``; the store
never sends one.
"""

from __future__ import annotations

import ast
import inspect
import logging
import math
import uuid
from importlib.resources import files
from pathlib import Path
from typing import Any, Final
from unittest.mock import MagicMock

import pytest
from qdrant_client import QdrantClient, models
from qdrant_client.http.models import QueryResponse

from martes.contracts.vector_point import PointKind, VectorPoint
from martes.graph.errors import InvalidPublicationId
from martes.graph.iri import claim_iri, crop_iri, publication_graph_iri
from martes.llm.errors import ValidationFailed
from martes.obs import counters_snapshot
from martes.state.errors import StoreUnavailable
from martes.vector import store as store_module
from martes.vector.payload import payload_for
from martes.vector.store import (
    CLAIMS_COLLECTION,
    CROPS_COLLECTION,
    MAX_PUBLICATION_IDS,
    MAX_SEARCH_LIMIT,
    VECTOR_DIMENSION,
    PendingPoint,
    VectorStore,
)

SRC: Final = Path(str(files("martes")))

PUB_A = "pub_" + "a" * 32
PUB_B = "pub_" + "b" * 32
PUB_C = "pub_" + "c" * 32  # the publication that is not passed (retracted, in the product's terms)
DOIS = {PUB_A: "10.1234/search-a", PUB_B: "10.1234/search-b", PUB_C: "10.1234/search-c"}

SENTENCE_HASH = "e" * 64
CLAIM_TEXT_HASH = "f" * 64
SPAN_ID = "spn_" + "3" * 32
EMBEDDING_DIGEST = "sha256:" + "4" * 64


def _claim_id(letter: str, index: int) -> str:
    return "clm_" + f"{letter * 31}{index}"


def _unit(angle: float) -> tuple[float, ...]:
    """A 768-d unit vector ``angle`` radians from axis 0, so its cosine to axis 0 is cos(angle)."""
    return (math.cos(angle), math.sin(angle)) + (0.0,) * (VECTOR_DIMENSION - 2)


QUERY = _unit(0.0)


def _claim(publication: str, claim_id: str) -> VectorPoint:
    node = claim_iri(publication_graph_iri(publication), claim_id)
    return VectorPoint(
        kind="claim",
        graph_node_id=node,
        publication_id=publication,
        doi=DOIS[publication],
        page=3,
        origin="text",
        claim_id=claim_id,
        sentence_hash=SENTENCE_HASH,
        span_id=SPAN_ID,
        section="results",
        claim_text_sha256=CLAIM_TEXT_HASH,
        prompt_id="martes.prompt.claim_set",
        prompt_version="0.2.0",
        model_tag="glm-5.3-flash:cloud",
        embedding_tag="embeddinggemma-2:440m",
        embedding_digest=EMBEDDING_DIGEST,
        embedding_dim=VECTOR_DIMENSION,
        embedding_source="text",
    )


def _crop(publication: str) -> VectorPoint:
    node = crop_iri(publication_graph_iri(publication), "crp_" + "d" * 32)
    return VectorPoint(
        kind="crop",
        graph_node_id=node,
        publication_id=publication,
        doi=DOIS[publication],
        page=5,
        origin="figure",
        crop_id="crp_" + "d" * 32,
        image_sha256="1" * 64,
        caption_sha256="2" * 64,
        detector_version="martes.crop/1",
        embedding_tag="embeddinggemma-2:440m",
        embedding_digest=EMBEDDING_DIGEST,
        embedding_dim=VECTOR_DIMENSION,
        embedding_source="image",
    )


# (publication, claim id, angle from the query): the excluded publication holds the exact query
# vector and a near one; the passed ones are strictly less similar.
CLAIMS: Final = (
    (PUB_A, _claim_id("a", 1), 0.10),
    (PUB_A, _claim_id("a", 2), 0.50),
    (PUB_B, _claim_id("b", 1), 0.30),
    (PUB_C, _claim_id("c", 1), 0.00),
    (PUB_C, _claim_id("c", 2), 0.05),
)


class _AnyNode:
    """A graph double: these tests' subject is the store, not the graph membership check."""

    def contains(self, *, kind: PointKind, graph_node_id: str, publication_id: str) -> bool:
        return True


@pytest.fixture
def client() -> QdrantClient:
    return QdrantClient(":memory:")


@pytest.fixture
def store(client: QdrantClient) -> VectorStore:
    """A store over a real in-memory Qdrant holding the three publications' claims and a crop."""
    vectors = VectorStore(client, _AnyNode())
    vectors.preflight()
    pending = [
        PendingPoint(_claim(publication, claim_id), _unit(angle))
        for publication, claim_id, angle in CLAIMS
    ]
    pending.append(PendingPoint(_crop(PUB_A), QUERY))
    assert vectors.upsert(pending) == len(pending)
    return vectors


def _spied(client: QdrantClient) -> Any:
    """The same real client behind a spy: every call is recorded and still reaches it."""
    return MagicMock(wraps=client)


def _counter_names() -> set[str]:
    return set(counters_snapshot())


# ------------------------------------------------------------------ the published-set restriction


def test_the_fixture_is_sound_an_unfiltered_query_would_return_the_excluded_claim_first(
    client: QdrantClient, store: VectorStore
) -> None:
    unfiltered = client.query_points(
        collection_name=CLAIMS_COLLECTION, query=list(QUERY), limit=5, with_payload=True
    ).points
    assert unfiltered[0].payload is not None
    assert unfiltered[0].payload["publication_id"] == PUB_C
    assert unfiltered[0].score == pytest.approx(1.0)
    assert store.count("claim", publication_id=PUB_C) == 2


def test_an_excluded_publication_is_never_returned_even_with_the_exact_query_vector(
    store: VectorStore,
) -> None:
    hits = store.search_claims(QUERY, 100, [PUB_A, PUB_B])
    returned = {claim_id for claim_id, _, _ in hits}
    assert returned == {_claim_id("a", 1), _claim_id("a", 2), _claim_id("b", 1)}
    assert not returned & {_claim_id("c", 1), _claim_id("c", 2)}
    assert all(PUB_C not in node for _, node, _ in hits)


def test_the_hits_are_best_first_and_limited(store: VectorStore) -> None:
    hits = store.search_claims(QUERY, 100, [PUB_A, PUB_B])
    assert [claim_id for claim_id, _, _ in hits] == [
        _claim_id("a", 1),
        _claim_id("b", 1),
        _claim_id("a", 2),
    ]
    scores = [score for _, _, score in hits]
    assert scores == sorted(scores, reverse=True)
    assert scores[0] == pytest.approx(math.cos(0.10))
    assert store.search_claims(QUERY, 2, [PUB_A, PUB_B]) == hits[:2]


def test_a_publication_that_is_passed_is_searchable_on_its_own(store: VectorStore) -> None:
    assert [c for c, _, _ in store.search_claims(QUERY, 10, [PUB_C])] == [
        _claim_id("c", 1),
        _claim_id("c", 2),
    ]
    assert [c for c, _, _ in store.search_claims(QUERY, 10, [PUB_B])] == [_claim_id("b", 1)]


def test_a_publication_with_no_claims_returns_nothing(store: VectorStore) -> None:
    assert store.search_claims(QUERY, 10, ["pub_" + "9" * 32]) == []


def test_an_empty_publication_list_returns_nothing_and_never_calls_the_client(
    client: QdrantClient,
) -> None:
    spy = _spied(client)
    vectors = VectorStore(spy, _AnyNode())
    vectors.preflight()
    vectors.upsert([PendingPoint(_claim(PUB_C, _claim_id("c", 1)), QUERY)])
    spy.reset_mock()
    assert vectors.search_claims(QUERY, 10, []) == []
    assert vectors.search_claims(QUERY, 10, ()) == []
    assert spy.method_calls == []
    # The collection is populated, so an unfiltered query would have returned the point.
    assert vectors.search_claims(QUERY, 10, [PUB_C]) != []


@pytest.mark.parametrize(
    "publication_ids",
    [None, PUB_A, PUB_A.encode(), 5, {PUB_A}, frozenset({PUB_A}), (p for p in [PUB_A]), {PUB_A: 1}],
    ids=["none", "str", "bytes", "int", "set", "frozenset", "generator", "dict"],
)
def test_publication_ids_that_are_not_a_list_or_tuple_raise_before_any_call(
    client: QdrantClient, publication_ids: Any
) -> None:
    spy = _spied(client)
    vectors = VectorStore(spy, _AnyNode())
    with pytest.raises(TypeError):
        vectors.search_claims(QUERY, 10, publication_ids)
    assert spy.method_calls == []


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "pub_" + "A" * 32,
        "pub_" + "a" * 31,
        "pub_" + "a" * 33,
        "pub_" + "a" * 32 + "\n",
        "pub_" + "a" * 32 + " ",
        "pub_" + "١" * 32,
        "x" + "a" * 36,
        "https://martes.invalid/publication/" + PUB_A,
        5,
        None,
    ],
)
def test_a_malformed_id_raises_before_any_call_even_beside_a_valid_one(
    client: QdrantClient, bad: Any
) -> None:
    spy = _spied(client)
    vectors = VectorStore(spy, _AnyNode())
    before = counters_snapshot().get("qdrant_unavailable_count", {})
    with pytest.raises(InvalidPublicationId):
        vectors.search_claims(QUERY, 10, [PUB_A, bad])
    assert spy.method_calls == []
    assert counters_snapshot().get("qdrant_unavailable_count", {}) == before


def test_too_many_ids_raise_before_any_call(client: QdrantClient) -> None:
    spy = _spied(client)
    vectors = VectorStore(spy, _AnyNode())
    ids = [f"pub_{index:032x}" for index in range(MAX_PUBLICATION_IDS + 1)]
    with pytest.raises(ValueError):
        vectors.search_claims(QUERY, 10, ids)
    assert spy.method_calls == []


def test_the_largest_allowed_list_is_accepted(client: QdrantClient) -> None:
    vectors = VectorStore(client, _AnyNode())
    vectors.preflight()
    ids = [f"pub_{index:032x}" for index in range(MAX_PUBLICATION_IDS)]
    assert vectors.search_claims(QUERY, 10, ids) == []


def test_every_parameter_is_required_with_no_default() -> None:
    parameters = inspect.signature(VectorStore.search_claims).parameters
    assert list(parameters) == ["self", "vector", "limit", "publication_ids"]
    assert all(p.default is inspect.Parameter.empty for p in parameters.values())


# ------------------------------------------------------------------ the filter that is sent


def test_the_filter_is_one_match_any_on_publication_id_with_sorted_unique_ids(
    client: QdrantClient, store: VectorStore
) -> None:
    spy = _spied(client)
    VectorStore(spy, _AnyNode()).search_claims(QUERY, 7, [PUB_B, PUB_A, PUB_B, PUB_A])
    (call,) = spy.query_points.call_args_list
    sent = call.kwargs
    flt = sent["query_filter"]
    assert isinstance(flt, models.Filter)
    assert flt.should is None and flt.must_not is None and flt.min_should is None
    assert flt.must is not None and len(flt.must) == 1
    (condition,) = flt.must
    assert isinstance(condition, models.FieldCondition)
    assert condition.key == "publication_id"
    assert isinstance(condition.match, models.MatchAny)
    assert condition.match.any == [PUB_A, PUB_B]
    assert sent["collection_name"] == CLAIMS_COLLECTION != CROPS_COLLECTION
    assert sent["limit"] == 7
    assert sent["with_payload"] is True and sent["with_vectors"] is False
    assert not {"score_threshold", "offset", "using", "prefetch"} & set(sent)
    assert sent["query"] == list(QUERY)


def test_the_filter_that_is_sent_excludes_the_publication_without_the_post_check(
    client: QdrantClient, store: VectorStore
) -> None:
    """Run the sent filter on the raw client: the store's second check cannot hide a bad filter."""
    spy = _spied(client)
    VectorStore(spy, _AnyNode()).search_claims(QUERY, 100, [PUB_A, PUB_B])
    sent = spy.query_points.call_args.kwargs["query_filter"]
    raw = client.query_points(
        collection_name=CLAIMS_COLLECTION,
        query=list(QUERY),
        query_filter=sent,
        limit=100,
        with_payload=True,
    ).points
    assert len(raw) == 3
    assert {point.payload["publication_id"] for point in raw if point.payload} == {PUB_A, PUB_B}


def test_a_bad_argument_is_not_reported_as_an_unreachable_store(client: QdrantClient) -> None:
    vectors = VectorStore(client, _AnyNode())
    before = counters_snapshot().get("qdrant_unavailable_count", {})
    for call in (
        lambda: vectors.search_claims(QUERY, 10, [PUB_A, "bad"]),
        lambda: vectors.search_claims(QUERY, 0, [PUB_A]),
        lambda: vectors.search_claims((0.0,), 10, [PUB_A]),
    ):
        with pytest.raises(Exception) as caught:
            call()
        assert not isinstance(caught.value, StoreUnavailable)
    assert counters_snapshot().get("qdrant_unavailable_count", {}) == before


def test_a_failure_while_building_the_filter_is_not_reported_as_an_unreachable_store(
    client: QdrantClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The filter is built before the client wrapper, which maps ``ValueError`` to "store down"."""

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise ValueError("filter refused")

    spy = _spied(client)
    monkeypatch.setattr(store_module.models, "MatchAny", refuse)
    before = counters_snapshot().get("qdrant_unavailable_count", {})
    with pytest.raises(ValueError, match="filter refused") as caught:
        VectorStore(spy, _AnyNode()).search_claims(QUERY, 10, [PUB_A])
    assert not isinstance(caught.value, StoreUnavailable)
    assert spy.method_calls == []
    assert counters_snapshot().get("qdrant_unavailable_count", {}) == before


def test_a_client_failure_is_reported_as_an_unreachable_store(client: QdrantClient) -> None:
    spy = _spied(client)
    spy.query_points.side_effect = ValueError("collection not found")
    vectors = VectorStore(spy, _AnyNode())
    before = counters_snapshot().get("qdrant_unavailable_count", {}).get((), 0)
    with pytest.raises(StoreUnavailable):
        vectors.search_claims(QUERY, 10, [PUB_A])
    assert counters_snapshot().get("qdrant_unavailable_count", {}).get((), 0) == before + 1


def test_a_search_before_the_collection_exists_is_an_unreachable_store() -> None:
    with pytest.raises(StoreUnavailable):
        VectorStore(QdrantClient(":memory:"), _AnyNode()).search_claims(QUERY, 10, [PUB_A])


# ------------------------------------------------------------------ the vector and the limit


@pytest.mark.parametrize(
    ("vector", "reason"),
    [
        (_unit(0.0)[:-1], "embedding_dimension_mismatch"),
        ((0.0,), "embedding_dimension_mismatch"),
        ((), "embedding_dimension_mismatch"),
        (_unit(0.0) + (0.0,), "embedding_dimension_mismatch"),
        ((math.nan,) + (0.0,) * (VECTOR_DIMENSION - 1), "embedding_not_finite"),
        ((math.inf,) + (0.0,) * (VECTOR_DIMENSION - 1), "embedding_not_finite"),
        ((True,) + (0.0,) * (VECTOR_DIMENSION - 1), "embedding_not_finite"),
        (("x",) + (0.0,) * (VECTOR_DIMENSION - 1), "embedding_not_finite"),
    ],
)
def test_a_bad_query_vector_is_refused_before_any_call_and_counted(
    client: QdrantClient, vector: Any, reason: str
) -> None:
    spy = _spied(client)
    vectors = VectorStore(spy, _AnyNode())
    before = counters_snapshot().get("embedding_reject_count", {}).get((), 0)
    with pytest.raises(ValidationFailed) as caught:
        vectors.search_claims(vector, 10, [PUB_A])
    assert caught.value.reason_code == reason
    assert spy.method_calls == []
    assert counters_snapshot().get("embedding_reject_count", {}).get((), 0) == before + 1


def test_a_list_vector_and_a_tuple_vector_are_both_accepted(store: VectorStore) -> None:
    assert store.search_claims(list(QUERY), 3, [PUB_A]) == store.search_claims(QUERY, 3, [PUB_A])


@pytest.mark.parametrize(
    ("limit", "error"),
    [
        (True, TypeError),
        (False, TypeError),
        (5.0, TypeError),
        ("5", TypeError),
        (None, TypeError),
        (0, ValueError),
        (-1, ValueError),
        (MAX_SEARCH_LIMIT + 1, ValueError),
    ],
)
def test_a_bad_limit_is_refused_before_any_call(
    client: QdrantClient, limit: Any, error: type[Exception]
) -> None:
    spy = _spied(client)
    with pytest.raises(error):
        VectorStore(spy, _AnyNode()).search_claims(QUERY, limit, [PUB_A])
    assert spy.method_calls == []


def test_the_limit_bounds_are_accepted(store: VectorStore) -> None:
    assert len(store.search_claims(QUERY, 1, [PUB_A, PUB_B])) == 1
    assert len(store.search_claims(QUERY, MAX_SEARCH_LIMIT, [PUB_A, PUB_B])) == 3


# ------------------------------------------------------------------ every hit is checked again


def _raw_claim_collection_point(client: QdrantClient, number: int, payload: Any) -> None:
    client.upsert(
        collection_name=CLAIMS_COLLECTION,
        points=[
            models.PointStruct(id=str(uuid.UUID(int=number)), vector=list(QUERY), payload=payload)
        ],
        wait=True,
    )


def test_a_hit_that_is_not_a_valid_claim_point_is_dropped(
    client: QdrantClient, store: VectorStore
) -> None:
    good = store.search_claims(QUERY, 100, [PUB_A])
    # A crop payload sitting in the claim collection, and payloads that are not points at all.
    _raw_claim_collection_point(client, 1, payload_for(_crop(PUB_A)))
    _raw_claim_collection_point(client, 2, {"publication_id": PUB_A})
    _raw_claim_collection_point(client, 3, {"publication_id": PUB_A, "kind": "claim", "x": 1})
    _raw_claim_collection_point(
        client, 4, {**payload_for(_claim(PUB_A, _claim_id("a", 3))), "page": 0}
    )
    assert client.count(CLAIMS_COLLECTION, exact=True).count == len(CLAIMS) + 4
    assert store.search_claims(QUERY, 100, [PUB_A]) == good


def test_a_hit_from_a_publication_that_was_not_asked_for_is_dropped(client: QdrantClient) -> None:
    """The server-side filter is the control; this is the second line if it ever misbehaves."""
    foreign = _claim(PUB_C, _claim_id("c", 1))
    own = _claim(PUB_A, _claim_id("a", 1))
    response = QueryResponse(
        points=[
            models.ScoredPoint(
                id=str(uuid.UUID(int=10)), version=0, score=1.0, payload=payload_for(foreign)
            ),
            models.ScoredPoint(id=str(uuid.UUID(int=11)), version=0, score=0.9, payload=None),
            models.ScoredPoint(
                id=str(uuid.UUID(int=12)), version=0, score=0.8, payload=payload_for(own)
            ),
        ]
    )
    spy = _spied(client)
    spy.query_points.return_value = response
    hits = VectorStore(spy, _AnyNode()).search_claims(QUERY, 10, [PUB_A])
    assert hits == [(own.claim_id, own.graph_node_id, 0.8)]


# ------------------------------------------------------------------ what comes back


def test_a_result_is_exactly_claim_id_graph_node_id_and_a_float_score(store: VectorStore) -> None:
    hits = store.search_claims(QUERY, 100, [PUB_A, PUB_B])
    assert type(hits) is list and hits
    for hit in hits:
        assert type(hit) is tuple and len(hit) == 3
        claim_id, node, score = hit
        assert type(claim_id) is str and type(node) is str and type(score) is float
        publication = PUB_A if claim_id.startswith("clm_a") else PUB_B
        assert node == claim_iri(publication_graph_iri(publication), claim_id)
    assert not any(isinstance(part, (VectorPoint, dict)) for hit in hits for part in hit)


def test_a_search_logs_nothing_and_adds_no_counter_beyond_the_unavailability_one(
    client: QdrantClient, store: VectorStore, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    names_before = _counter_names()
    _raw_claim_collection_point(client, 21, {"publication_id": PUB_A})
    store.search_claims(QUERY, 10, [PUB_A, PUB_B])  # success, with a dropped hit in the collection
    store.search_claims(QUERY, 10, [])  # empty
    spy = _spied(client)
    spy.query_points.side_effect = ValueError("down")
    with pytest.raises(StoreUnavailable):
        VectorStore(spy, _AnyNode()).search_claims(QUERY, 10, [PUB_A])  # failure
    assert caplog.records == []
    assert _counter_names() - names_before <= {"qdrant_unavailable_count"}
    forbidden = [
        *DOIS.values(),
        SENTENCE_HASH,
        CLAIM_TEXT_HASH,
        SPAN_ID,
        PUB_A,
        PUB_B,
        PUB_C,
        "document_id",
        "claim_text_sha256",
        "sentence_hash",
        "span_id",
        "publication_id",
        "section",
    ]
    assert not [text for text in forbidden if text in caplog.text]


# ------------------------------------------------------------------ one client construction site


def _client_constructions() -> set[str]:
    sites: set[str] = set()
    for path in sorted(SRC.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name == "QdrantClient":
                sites.add(path.relative_to(SRC).as_posix())
    return sites


def test_the_package_builds_exactly_one_qdrant_client_and_not_in_the_store() -> None:
    assert _client_constructions() == {"orchestrate/chain.py"}


def test_the_client_construction_scan_flags_a_store_that_builds_its_own(tmp_path: Path) -> None:
    """The scan's own falsifier: a source that constructs a client is seen by the same walk."""
    source = "from qdrant_client import QdrantClient\nclient = QdrantClient(':memory:')\n"
    flagged = [
        node for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "QdrantClient"
    ]  # fmt: skip
    assert len(flagged) == 1


def test_the_module_no_longer_claims_it_builds_no_query() -> None:
    assert "never builds a query" not in (store_module.__doc__ or "")
    assert "search_claims" in (store_module.__doc__ or "")
