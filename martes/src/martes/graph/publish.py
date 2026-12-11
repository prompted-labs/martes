"""The publish protocol: the single commit, the synchronous failure path, the startup sweep.

The design fixes the publication row's write path (``martes.publish/1``)
and makes the failure path synchronous::

    staged -> graph_written -> claims_written -> vectors_written -> committed
    terminal  failed (with its stage and reason code)  then  abandoned

This module is the machinery for the last two transitions and for the cleanup, and nothing else.
The wire pass calls it: it advances the row through the intermediate states as each stage
returns, and it calls :func:`commit_publication` for the ``publish`` stage and
:func:`abandon_publication` when a stage fails. No stage here reads a graph to decide an outcome
that belongs to another store; the cross-store *assertions* (point counts, the id round-trip, the
forced-failure fixture in one process) are the wire pass's, not this module's.

**The uncommitted-reader window, disclosed rather than closed.** Between the ``graph`` stage's
``extend`` and this module's commit the triples physically exist in the publication's *final*
named graph. A reader who obtains the IRI from a committed row cannot see them; a reader who
*derives* the IRI from the DOI can, because D5 requires the IRI to derive from the publication id.
This build does not claim that window closed. It is bounded by the synchronous failure path below
(same process, before any restart) and, after a crash, by the startup sweep. M3 writes into the
final graph directly: there is no staging graph and no ``MOVE GRAPH``.

**The failure path, in the design's order.** Drop the publication's graph if it is
there (``DROP GRAPH`` behind ``contains_named_graph`` — the store's ``drop_graph`` is exactly that
pair, so the guard and the drop cannot separate), delete the publication's points through the
deleter the wire pass supplies, then write the ``abandoned`` row carrying the failed stage and
reason code. The counters are ``publish_committed_count`` and ``publish_abandoned_count``.

**Idempotence.** ``abandon_publication`` returns an already-abandoned row unchanged rather than
rewriting it, so a re-run does not increment the counter for an abandonment that already
happened; :func:`sweep` still re-runs the store cleanup for such a row, because the design's
startup sweep is the same routine and a re-run must be safe, not a no-op.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final

from pyoxigraph import NamedNode

from martes.contracts.publish import Publication
from martes.contracts.stage import Stage as StageRow
from martes.contracts.stage import StageName
from martes.graph.errors import GraphError, PublishRefused
from martes.graph.iri import validate_graph_iri
from martes.graph.stage import _stage_row
from martes.graph.store import GraphStore
from martes.obs.counters import m3_counter
from martes.state.database import Database
from martes.state.publication_schema import read_publication, read_publications, write_publication

__all__ = [
    "PENDING_STAGE_BY_STATE",
    "PublishStage",
    "SweepResult",
    "abandon_publication",
    "commit_publication",
    "sweep",
]

PUBLISH_STAGE: Final[StageName] = "publish"

# The stage a row in an intermediate state was waiting on when it stopped. The state fixes the
# *next* stage, which is the one the run never finished: a row killed between stages has no
# witness of its own, so the sweep names the stage the row's state puts it at rather than
# inventing a failure it did not see.
PENDING_STAGE_BY_STATE: Final[Mapping[str, StageName]] = {
    "staged": "admission",
    "graph_written": "claimify",
    "claims_written": "qdrant",
    "vectors_written": "publish",
}

# The sweep's reason code for a row that never reached a terminal state. A row that already
# carries a failure keeps its own code: the sweep must not overwrite a witnessed reason.
SWEPT_REASON_CODE: Final = "swept_uncommitted"

Clock = Callable[[], float]
# The wire pass supplies the vector store's delete as ``delete_points(publication_id)``; the
# design's call is ``qdrant.delete(points=Filter(must=[publication_id == ...]))``. ``None`` means
# the run holds no vector store (a graph-only run), and no deletion is attempted.
PointDeleter = Callable[[str], None]


def _utc_timestamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _require_row(database: Database, publication_id: str) -> Publication:
    row = read_publication(database, publication_id)
    if row is None:
        raise PublishRefused("publication_row_absent")
    return row


def _abandoned_row(row: Publication, stage: StageName, reason_code: str) -> Publication:
    """The row as the design writes it: no graph, no JSON-LD hash, no commit — the failure named.

    The contract refuses a JSON-LD hash on any state outside the written path, and it is right
    to: the document whose graph was dropped is not a record of anything a reader may use. The
    graph IRI goes the same way, so a row can never name a graph that is no longer in the store.
    """
    return Publication.model_validate(
        {
            **row.model_dump(),
            "state": "abandoned",
            "failed_stage": stage,
            "reason_code": reason_code,
            "graph_iri": None,
            "jsonld_sha256": None,
            "committed_at": None,
        }
    )


def commit_publication(
    database: Database,
    graph_store: GraphStore,
    publication_id: str,
    *,
    committed_at: str,
) -> Publication:
    """Write the one ``committed`` row, after checking the facts a commit implies.

    Only a ``vectors_written`` row commits: the design's write path fixes the four earlier steps,
    and a commit that accepted any state would let a row skip one of them. The row must already
    carry the graph address, the three source hashes and the JSON-LD hash (the contract enforces
    the last), and the graph must be in the store — a committed row whose graph had been dropped
    would make the derived IRI unreachable on a row that claims it resolves.
    """
    row = _require_row(database, publication_id)
    if row.state == "committed":
        # A repeat of the same commit is the sweep's or a resume's normal case, not a new event.
        return row
    if row.state != "vectors_written":
        raise PublishRefused("publication_not_committable")
    if row.graph_iri is None or row.jsonld_sha256 is None:
        raise PublishRefused("publication_row_incomplete")
    if row.pdf_sha256 is None or row.parse_sha256 is None or row.markdown_sha256 is None:
        raise PublishRefused("publication_row_incomplete")
    graph_iri = validate_graph_iri(row.graph_iri)
    if not graph_store.has_graph(graph_iri):
        raise PublishRefused("publication_graph_absent")
    if row.claim_count == 0:
        # The one irreversible act fires on what would be published, not on why it is empty: a
        # publication carrying no claims is never committed (D9's named failure, before the
        # commit). Refusing here leaves the row re-staged and runnable; committing would foreclose
        # it, because no un-publish transition exists.
        raise PublishRefused("publication_without_claims")
    committed = Publication.model_validate(
        {
            **row.model_dump(),
            "state": "committed",
            "failed_stage": None,
            "reason_code": None,
            "committed_at": committed_at,
        }
    )
    write_publication(database, committed)
    m3_counter("publish_committed_count").add()
    return committed


def abandon_publication(
    database: Database,
    graph_store: GraphStore,
    publication_id: str,
    *,
    stage: StageName,
    reason_code: str,
    delete_points: PointDeleter | None = None,
) -> Publication:
    """The synchronous failure path: drop the graph, delete the points, record ``abandoned``.

    A committed publication is never abandoned — that would be an un-publish after the fact, and
    the design has no such transition. An already-abandoned row is returned unchanged when it
    names the same failure, so a repeated sweep does not double-count; a *different* failure on
    an abandoned row is a real second event and is recorded.
    """
    row = _require_row(database, publication_id)
    if row.state == "committed":
        raise PublishRefused("publication_already_committed")
    if row.state == "abandoned" and row.failed_stage == stage and row.reason_code == reason_code:
        return row
    if row.graph_iri is not None:
        graph_store.drop_graph(row.graph_iri)
    if delete_points is not None:
        delete_points(publication_id)
    abandoned = _abandoned_row(row, stage, reason_code)
    write_publication(database, abandoned)
    m3_counter("publish_abandoned_count").add()
    return abandoned


@dataclass(frozen=True)
class SweepResult:
    """What one sweep pass did: the rows it moved to ``abandoned`` and the graphs it dropped."""

    abandoned: tuple[str, ...]
    dropped_graphs: tuple[str, ...]


def _publication_graphs(graph_store: GraphStore) -> list[str]:
    """Every publication graph in the store, by the shipped cross-graph template.

    A graph that does not validate as a publication graph was not written by this build, so it is
    left alone rather than crashed on: ``drop_graph`` would refuse it, and the sweep's job is the
    store's *own* residue.
    """
    graphs: list[str] = []
    for solution in graph_store.query_template("publication_graphs"):
        term = solution[0]
        if not isinstance(term, NamedNode):
            continue
        try:
            graphs.append(validate_graph_iri(term.value))
        except GraphError:
            continue
    return graphs


def sweep(
    database: Database,
    graph_store: GraphStore,
    *,
    delete_points: PointDeleter | None = None,
) -> SweepResult:
    """The startup sweep: abandon every uncommitted row and drop every graph it does not keep.

    Two populations, one routine: rows that were never committed — a ``failed`` row
    keeps its own stage and code, an intermediate one is named by the stage its state points at,
    an ``abandoned`` one is re-cleaned without being rewritten — and graphs with no committed row
    behind them, which is the SIGKILL case. Safe to re-run: the second pass moves no row and drops
    no graph.
    """
    rows = read_publications(database)
    committed_graphs: set[str] = set()
    abandoned: list[str] = []
    for row in rows:
        if row.state == "committed":
            if row.graph_iri is not None:
                committed_graphs.add(validate_graph_iri(row.graph_iri))
            continue
        if row.state == "abandoned":
            # The row is already terminal; the store cleanup below may still owe work after a
            # crash, so the routine is re-run without rewriting the row or counting it twice.
            if row.graph_iri is not None:
                graph_store.drop_graph(row.graph_iri)
            if delete_points is not None:
                delete_points(row.publication_id)
            continue
        stage = row.failed_stage
        reason_code = row.reason_code
        if stage is None:
            stage = PENDING_STAGE_BY_STATE[row.state]
        if reason_code is None:
            reason_code = SWEPT_REASON_CODE
        abandon_publication(
            database,
            graph_store,
            row.publication_id,
            stage=stage,
            reason_code=reason_code,
            delete_points=delete_points,
        )
        abandoned.append(row.publication_id)
    dropped: list[str] = []
    for graph_iri in _publication_graphs(graph_store):
        if graph_iri in committed_graphs:
            continue
        if graph_store.drop_graph(graph_iri):
            dropped.append(graph_iri)
    return SweepResult(abandoned=tuple(abandoned), dropped_graphs=tuple(dropped))


@dataclass(frozen=True)
class PublishStage:
    """The ``publish`` stage: the single commit, behind the S27 seam."""

    database: Database
    graph_store: GraphStore
    clock: Clock = time.monotonic
    timestamp: Callable[[], str] = _utc_timestamp

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        try:
            commit_publication(
                self.database,
                self.graph_store,
                context.publication_id,
                committed_at=self.timestamp(),
            )
        except GraphError as refusal:
            return _stage_row(
                context,
                PUBLISH_STAGE,
                started,
                self.clock,
                state="failed",
                reason_code=refusal.reason_code,
            )
        return _stage_row(context, PUBLISH_STAGE, started, self.clock, state="ok", reason_code=None)
