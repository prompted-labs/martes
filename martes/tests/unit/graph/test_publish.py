"""The publish protocol: the commit, the synchronous failure path and the startup sweep (D8).

What this file proves, in the direction ``martes.publish/1`` states it:

* only a ``vectors_written`` row commits, and only when its graph is actually in the store — so a
  row cannot claim a graph that was dropped, and cannot skip a cross-store step;
* the failure path drops the publication graph, deletes its points through the deleter the wire
  pass supplies, and records ``abandoned`` with the failed stage and reason code;
* a committed publication is never abandoned, and an abandonment that already happened is not
  counted twice;
* the startup sweep is safe to re-run: the second pass moves no row and drops no graph.

The cross-stage *assertions* — a forced failure in one process, the ``kill -9`` fixture, the
committed row's IRI resolving end to end — belong to S28 and are **not** claimed here.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from pyoxigraph import Literal, NamedNode, Quad

import martes.graph.publish as publish_protocol
from martes.contracts.publish import Publication
from martes.evidence.cas import ContentStore
from martes.graph.errors import PublishRefused
from martes.graph.iri import publication_graph_iri
from martes.graph.ontology import NAMESPACE
from martes.graph.publish import (
    PublishStage,
    abandon_publication,
    commit_publication,
    sweep,
)
from martes.graph.store import GraphStore
from martes.obs.counters import m3_counter
from martes.state.database import Database
from martes.state.datadir import prepare_data_directory
from martes.state.publication_schema import (
    ensure_publication_schema,
    read_publication,
    write_publication,
)

PUBLICATION_ID = "pub_" + "a" * 32
OTHER_ID = "pub_" + "b" * 32
DOI = "10.1234/example"
GRAPH = publication_graph_iri(PUBLICATION_ID)
OTHER_GRAPH = publication_graph_iri(OTHER_ID)
JSONLD = hashlib.sha256(b"jsonld").hexdigest()
TS = "2026-12-07T10:00:00Z"
COMMITTED_AT = "2026-12-07T10:05:00Z"
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"


def _publication(**over: object) -> Publication:
    values: dict[str, Any] = {
        "publication_id": PUBLICATION_ID,
        "doi": DOI,
        "inbox_job_id": "inbox:run1:1",
        "pdf_sha256": hashlib.sha256(b"pdf").hexdigest(),
        "parse_sha256": hashlib.sha256(b"parse").hexdigest(),
        "markdown_sha256": hashlib.sha256(b"markdown").hexdigest(),
        "jsonld_sha256": None,
        "ontology_version": None,
        "graph_iri": None,
        "value_count": 1,
        "crop_count": 1,
        "claim_count": 1,
        "point_count": 2,
        "state": "staged",
        "failed_stage": None,
        "reason_code": None,
        "staged_at": TS,
        "committed_at": None,
    }
    values.update(over)
    return Publication(**values)


def _written(state: str, **over: object) -> Publication:
    """A row in one of the design's written states.

    The contract makes every written state carry a ``committed_at`` (its "the row carries its
    commit timestamp" limb), so the fixture supplies one; the protocol under test is what writes
    the ``committed`` row's, and it overwrites this value with the commit it is given.
    """
    values: dict[str, Any] = {
        "state": state,
        "graph_iri": GRAPH,
        "pdf_sha256": hashlib.sha256(b"pdf").hexdigest(),
        "parse_sha256": hashlib.sha256(b"parse").hexdigest(),
        "markdown_sha256": hashlib.sha256(b"markdown").hexdigest(),
        "ontology_version": "1",
        "jsonld_sha256": None if state == "graph_written" else JSONLD,
        "committed_at": TS,
    }
    values.update(over)
    return _publication(**values)


def _publication_quads(graph_iri: str = GRAPH, *, doi: str = DOI) -> list[Quad]:
    """One publication node, enough for ``publication_graphs`` to enumerate the graph."""
    graph = NamedNode(graph_iri)
    return [
        Quad(graph, NamedNode(RDF_TYPE), NamedNode(NAMESPACE + "Publication"), graph),
        Quad(graph, NamedNode(NAMESPACE + "publicationDoi"), Literal(doi), graph),
    ]


class World:
    """One data directory with the given rows already written."""

    def __init__(self, root: Path, *rows: Publication) -> None:
        self.directory = prepare_data_directory(root / "data")
        self.database = Database.open(self.directory)
        ensure_publication_schema(self.database)
        self.store = ContentStore(self.directory)
        self.graph_store = GraphStore(self.directory)
        for row in rows:
            write_publication(self.database, row)

    def row(self, publication_id: str = PUBLICATION_ID) -> Publication | None:
        return read_publication(self.database, publication_id)


@pytest.fixture
def empty(tmp_path: Path) -> Iterator[World]:
    world = World(tmp_path)
    try:
        yield world
    finally:
        world.database.close()


class Recorder:
    """The wire pass's point deleter, recorded so the call itself is observable."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, publication_id: str) -> None:
        self.calls.append(publication_id)


# ---- the commit ---------------------------------------------------------------------------------


def test_the_commit_writes_the_committed_row_and_counts(tmp_path: Path) -> None:
    world = World(tmp_path, _written("vectors_written"))
    world.graph_store.publish_quads(GRAPH, _publication_quads())
    before = m3_counter("publish_committed_count").value()

    row = commit_publication(
        world.database, world.graph_store, PUBLICATION_ID, committed_at=COMMITTED_AT
    )

    assert row.state == "committed"
    assert row.committed_at == COMMITTED_AT
    assert row.failed_stage is None
    assert world.row() == row  # it is persisted, not only returned
    assert m3_counter("publish_committed_count").value() == before + 1
    world.database.close()


def test_the_commit_refuses_a_row_that_has_not_reached_vectors_written(tmp_path: Path) -> None:
    world = World(tmp_path, _written("claims_written"))
    world.graph_store.publish_quads(GRAPH, _publication_quads())

    with pytest.raises(PublishRefused) as refusal:
        commit_publication(
            world.database, world.graph_store, PUBLICATION_ID, committed_at=COMMITTED_AT
        )

    assert refusal.value.reason_code == "publication_not_committable"
    stored = world.row()
    assert stored is not None and stored.state == "claims_written"
    world.database.close()


def test_the_commit_refuses_when_the_graph_is_absent(tmp_path: Path) -> None:
    world = World(tmp_path, _written("vectors_written"))
    # The row names a graph the store does not have: the commit must not bless it.
    with pytest.raises(PublishRefused) as refusal:
        commit_publication(
            world.database, world.graph_store, PUBLICATION_ID, committed_at=COMMITTED_AT
        )

    assert refusal.value.reason_code == "publication_graph_absent"
    stored = world.row()
    assert stored is not None and stored.state == "vectors_written"
    world.database.close()


def test_a_claim_bearing_row_still_commits(tmp_path: Path) -> None:
    """The guard fires only on ``claim_count == 0``: a claiming row commits as it always did."""
    world = World(tmp_path, _written("vectors_written", claim_count=1))
    world.graph_store.publish_quads(GRAPH, _publication_quads())

    row = commit_publication(
        world.database, world.graph_store, PUBLICATION_ID, committed_at=COMMITTED_AT
    )

    assert row.state == "committed"
    assert row.claim_count == 1
    stored = world.row()
    assert stored is not None and stored.state == "committed"
    world.database.close()


def test_the_commit_refuses_a_zero_claim_row(tmp_path: Path) -> None:
    """A ``vectors_written`` row carrying no claims never commits (D9's named failure).

    Mutation: remove the guard → the row commits and the counter moves.
    """
    world = World(tmp_path, _written("vectors_written", claim_count=0))
    world.graph_store.publish_quads(GRAPH, _publication_quads())
    before = m3_counter("publish_committed_count").value()

    with pytest.raises(PublishRefused) as refusal:
        commit_publication(
            world.database, world.graph_store, PUBLICATION_ID, committed_at=COMMITTED_AT
        )

    assert refusal.value.reason_code == "publication_without_claims"
    stored = world.row()
    assert stored is not None and stored.state == "vectors_written"
    assert m3_counter("publish_committed_count").value() == before
    world.database.close()


def test_a_values_only_row_with_no_claims_is_refused(tmp_path: Path) -> None:
    """The predicate is ``claim_count``, not the content sum (amendment 18 §2.1).

    Mutation: widen to ``value_count + claim_count == 0`` → the values-only row commits.
    """
    world = World(tmp_path, _written("vectors_written", claim_count=0, value_count=3))
    world.graph_store.publish_quads(GRAPH, _publication_quads())

    with pytest.raises(PublishRefused) as refusal:
        commit_publication(
            world.database, world.graph_store, PUBLICATION_ID, committed_at=COMMITTED_AT
        )

    assert refusal.value.reason_code == "publication_without_claims"
    stored = world.row()
    assert stored is not None and stored.state == "vectors_written"
    world.database.close()


def test_a_committed_zero_claim_row_still_reads(tmp_path: Path) -> None:
    """The S52 row stays readable: the contract carries no "committed ⇒ claims" validator.

    Mutation: add a ``Publication`` validator "committed ⇒ ``claim_count > 0``" → the read raises.
    """
    committed = _written("committed", claim_count=0, committed_at=COMMITTED_AT)
    world = World(tmp_path, committed)

    stored = read_publication(world.database, PUBLICATION_ID)

    assert stored == committed
    assert stored is not None and stored.state == "committed" and stored.claim_count == 0
    world.database.close()


def test_a_repeat_commit_of_an_existing_zero_claim_row_returns_it(tmp_path: Path) -> None:
    """The idempotent ``committed → return`` stays first: a re-commit is not a new event.

    Mutation: move the guard before the early return → the re-commit raises.
    """
    committed = _written("committed", claim_count=0, committed_at=COMMITTED_AT)
    world = World(tmp_path, committed)
    world.graph_store.publish_quads(GRAPH, _publication_quads())
    counted = m3_counter("publish_committed_count").value()

    again = commit_publication(
        world.database, world.graph_store, PUBLICATION_ID, committed_at="2026-12-07T11:00:00Z"
    )

    assert again == committed
    assert m3_counter("publish_committed_count").value() == counted
    world.database.close()


def test_a_second_commit_changes_nothing_and_counts_once(tmp_path: Path) -> None:
    world = World(tmp_path, _written("vectors_written"))
    world.graph_store.publish_quads(GRAPH, _publication_quads())
    first = commit_publication(
        world.database, world.graph_store, PUBLICATION_ID, committed_at=COMMITTED_AT
    )
    counted = m3_counter("publish_committed_count").value()

    again = commit_publication(
        world.database, world.graph_store, PUBLICATION_ID, committed_at="2026-12-07T11:00:00Z"
    )

    assert again == first
    assert m3_counter("publish_committed_count").value() == counted
    world.database.close()


# ---- the failure path ---------------------------------------------------------------------------


def test_the_failure_path_drops_the_graph_deletes_the_points_and_records_abandoned(
    tmp_path: Path,
) -> None:
    world = World(tmp_path, _written("graph_written"))
    world.graph_store.publish_quads(GRAPH, _publication_quads())
    points = Recorder()
    before = m3_counter("publish_abandoned_count").value()

    row = abandon_publication(
        world.database,
        world.graph_store,
        PUBLICATION_ID,
        stage="claimify",
        reason_code="typed_output_wrong_contract",
        delete_points=points,
    )

    assert row.state == "abandoned"
    assert row.failed_stage == "claimify"
    assert row.reason_code == "typed_output_wrong_contract"
    assert row.committed_at is None
    assert row.graph_iri is None
    assert row.jsonld_sha256 is None
    assert world.graph_store.has_graph(GRAPH) is False
    assert points.calls == [PUBLICATION_ID]
    assert m3_counter("publish_abandoned_count").value() == before + 1
    world.database.close()


def test_the_failure_path_never_abandons_a_committed_publication(tmp_path: Path) -> None:
    world = World(tmp_path, _written("committed", committed_at=COMMITTED_AT))
    world.graph_store.publish_quads(GRAPH, _publication_quads())

    with pytest.raises(PublishRefused) as refusal:
        abandon_publication(
            world.database,
            world.graph_store,
            PUBLICATION_ID,
            stage="qdrant",
            reason_code="qdrant_unavailable",
        )

    assert refusal.value.reason_code == "publication_already_committed"
    stored = world.row()
    assert stored is not None and stored.state == "committed"
    assert world.graph_store.has_graph(GRAPH) is True
    world.database.close()


def test_abandoning_the_same_failure_twice_counts_once(tmp_path: Path) -> None:
    world = World(tmp_path, _written("graph_written"))
    world.graph_store.publish_quads(GRAPH, _publication_quads())
    abandon_publication(
        world.database,
        world.graph_store,
        PUBLICATION_ID,
        stage="claimify",
        reason_code="typed_output_wrong_contract",
    )
    counted = m3_counter("publish_abandoned_count").value()

    again = abandon_publication(
        world.database,
        world.graph_store,
        PUBLICATION_ID,
        stage="claimify",
        reason_code="typed_output_wrong_contract",
    )

    assert again.state == "abandoned"
    assert m3_counter("publish_abandoned_count").value() == counted
    world.database.close()


def test_an_abandoned_row_is_refused_a_different_second_failure(tmp_path: Path) -> None:
    """A different failure on an abandoned row is a real event, not the same one twice."""
    world = World(tmp_path, _written("graph_written"))
    world.graph_store.publish_quads(GRAPH, _publication_quads())
    abandon_publication(
        world.database,
        world.graph_store,
        PUBLICATION_ID,
        stage="claimify",
        reason_code="typed_output_wrong_contract",
    )
    counted = m3_counter("publish_abandoned_count").value()

    row = abandon_publication(
        world.database,
        world.graph_store,
        PUBLICATION_ID,
        stage="qdrant",
        reason_code="qdrant_unavailable",
    )

    assert row.failed_stage == "qdrant"
    assert row.reason_code == "qdrant_unavailable"
    assert m3_counter("publish_abandoned_count").value() == counted + 1
    world.database.close()


# ---- the startup sweep --------------------------------------------------------------------------


def test_the_sweep_abandons_every_uncommitted_row_and_drops_its_graph(tmp_path: Path) -> None:
    world = World(
        tmp_path,
        _written("graph_written"),
        _publication(publication_id=OTHER_ID, doi="10.1234/other"),
    )
    world.graph_store.publish_quads(GRAPH, _publication_quads())

    result = sweep(world.database, world.graph_store)

    assert set(result.abandoned) == {PUBLICATION_ID, OTHER_ID}
    assert world.graph_store.has_graph(GRAPH) is False
    first = world.row(PUBLICATION_ID)
    second = world.row(OTHER_ID)
    assert first is not None and first.state == "abandoned"
    # A row killed between stages is named by the stage its state points at, not invented.
    assert first.failed_stage == "claimify"
    assert first.reason_code == "swept_uncommitted"
    assert second is not None and second.state == "abandoned"
    assert second.failed_stage == "admission"
    world.database.close()


def test_the_sweep_drops_a_graph_with_no_publication_row(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.graph_store.publish_quads(GRAPH, _publication_quads())

    result = sweep(world.database, world.graph_store)

    assert result.dropped_graphs == (GRAPH,)
    assert world.graph_store.has_graph(GRAPH) is False
    world.database.close()


def test_the_sweep_keeps_the_committed_publication_and_its_graph(tmp_path: Path) -> None:
    world = World(tmp_path, _written("committed", committed_at=COMMITTED_AT))
    world.graph_store.publish_quads(GRAPH, _publication_quads())

    result = sweep(world.database, world.graph_store)

    assert result.abandoned == ()
    assert result.dropped_graphs == ()
    assert world.graph_store.has_graph(GRAPH) is True
    stored = world.row()
    assert stored is not None and stored.state == "committed"
    world.database.close()


def test_the_sweep_is_idempotent(tmp_path: Path) -> None:
    world = World(tmp_path, _written("graph_written"))
    world.graph_store.publish_quads(GRAPH, _publication_quads())
    sweep(world.database, world.graph_store)
    abandoned = m3_counter("publish_abandoned_count").value()
    committed = m3_counter("publish_committed_count").value()

    again = sweep(world.database, world.graph_store)

    assert again.abandoned == ()
    assert again.dropped_graphs == ()
    assert m3_counter("publish_abandoned_count").value() == abandoned
    assert m3_counter("publish_committed_count").value() == committed
    world.database.close()


def test_a_swept_row_keeps_the_failure_it_already_names(tmp_path: Path) -> None:
    failed = _publication(
        state="failed", failed_stage="qdrant", reason_code="collection_config_mismatch"
    )
    world = World(tmp_path, failed)

    sweep(world.database, world.graph_store)

    row = world.row()
    assert row is not None
    assert row.state == "abandoned"
    assert row.failed_stage == "qdrant"  # not overwritten with the sweep's own code
    assert row.reason_code == "collection_config_mismatch"
    world.database.close()


# ---- the publish stage over the seam -----------------------------------------------------------


def test_the_publish_stage_commits_and_returns_an_ok_row(tmp_path: Path) -> None:
    world = World(tmp_path, _written("vectors_written"))
    world.graph_store.publish_quads(GRAPH, _publication_quads())
    stage = PublishStage(
        database=world.database, graph_store=world.graph_store, timestamp=lambda: COMMITTED_AT
    )
    context = world.row()
    assert context is not None

    row = asyncio.run(stage.run(context))

    assert row.state == "ok"
    assert row.stage == "publish"
    assert row.seq == 12
    stored = world.row()
    assert stored is not None and stored.committed_at == COMMITTED_AT
    world.database.close()


def test_the_publish_stage_carries_a_failed_row_for_a_zero_claim_publication(
    tmp_path: Path,
) -> None:
    """The seam turns the protocol refusal into its own failed row; the row is not committed.

    Mutation: move the check after the commit write (or into the stage post-commit) → the row is
    committed and reads ``ok``.
    """
    world = World(tmp_path, _written("vectors_written", claim_count=0))
    world.graph_store.publish_quads(GRAPH, _publication_quads())
    stage = PublishStage(
        database=world.database, graph_store=world.graph_store, timestamp=lambda: COMMITTED_AT
    )
    context = world.row()
    assert context is not None

    row = asyncio.run(stage.run(context))

    assert row.state == "failed"
    assert row.reason_code == "publication_without_claims"
    stored = world.row()
    assert stored is not None and stored.state == "vectors_written"
    world.database.close()


def test_the_publish_stage_carries_a_failed_row_when_the_graph_is_absent(tmp_path: Path) -> None:
    world = World(tmp_path, _written("vectors_written"))
    stage = PublishStage(database=world.database, graph_store=world.graph_store)
    context = world.row()
    assert context is not None

    row = asyncio.run(stage.run(context))

    assert row.state == "failed"
    assert row.reason_code == "publication_graph_absent"
    stored = world.row()
    assert stored is not None and stored.state == "vectors_written"
    world.database.close()


# ---- the disclosure the criterion asks for -----------------------------------------------------


def test_the_uncommitted_reader_window_is_disclosed_not_claimed_closed() -> None:
    """S15's kept criterion, made mechanical: the protocol *says* the window is open.

    A docstring check can prove the disclosure is present; it cannot prove it true. Truth is S21's
    to judge against the design's measured statement (``§B.6.3`` "Honest remainder").
    """
    text = publish_protocol.__doc__ or ""
    assert "uncommitted-reader window" in text
    assert "does not claim that window closed" in text
