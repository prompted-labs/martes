"""The ``graph`` and ``graph_claims`` stages: one expansion, validated in memory, one ``extend``.

Both stages implement the S27 seam (``martes.orchestrate.stage.Stage``): a ``martes.publish/1``
row in, one ``martes.stage/1`` row out. Neither advances the publication row nor writes another
stage's state; the wire pass (S28) records the row, fills the row's counts and moves the
publication row's state.

**One expansion per stage** (round 2 §B.6.1). The typed records become one inline-context JSON-LD
document; the *same bytes* are hashed into the ``jsonld`` CAS object and expanded into quads, so
the record and the graph cannot diverge. The order is fixed and the fence is structural:

1. expand in memory (nothing written);
2. validate the quads against the shipped node-local shapes and store the closed report under the
   ``shacl`` CAS kind (``martes.shacl_report/1``; focus node, path and shape id only);
3. on a violation, return a ``failed`` row and write **neither** the document **nor** a quad — a
   non-conforming expansion leaves no partial graph;
4. on conformance, store the document under ``jsonld`` and append the quads in one ``extend``.

**``graph_claims`` is its own stage with its own pass.** It appends the claim triples to the same
publication graph and validates *its own* expansion, so its terminal state is earned by its own
validation rather than inherited from ``graph``. It repeats the publication node so the pass is
self-contained: a node-local shape must not need a node another stage wrote.

**What the claims stage publishes is the claim stage's conjunction, not a re-reading of the claim
record.** Only the claim ids ``claimify`` marked publishable are expanded; a verified claim the
claim stage withheld stays out here even if its record would expand, because the store half of
"verified and publishable" must not be a second, weaker reading of the same predicate.

**A refusal is a row, not an exception** (S27 seam docstring). An incomplete row, a record that
does not expand into a graph this build writes, a CAS refusal or a SHACL violation each return a
``failed`` row with a closed reason code. ``StoreUnavailable`` is left to propagate: a store that
cannot open is exit 3, not a stage bound.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final, Protocol

from pyoxigraph import Quad

from martes.contracts.claim_set import Claim
from martes.contracts.extraction import Extraction
from martes.contracts.paper_vocabulary import PaperVocabulary
from martes.contracts.publish import Publication
from martes.contracts.shacl_report import ShaclReport
from martes.contracts.stage import STAGE_ORDER, StageName, StageState
from martes.contracts.stage import Stage as StageRow
from martes.evidence.cas import ContentStore
from martes.evidence.errors import CasRefused
from martes.graph.errors import GraphError, GraphStageRefused, ShaclViolation
from martes.graph.expand import Expansion, expand_claims, expand_graph
from martes.graph.generated_shapes import GeneratedShapes, generated_shapes
from martes.graph.iri import publication_graph_iri
from martes.graph.ontology import ONTOLOGY_VERSION
from martes.graph.shapes import require_conforms
from martes.graph.store import GraphStore
from martes.state.crop_schema import read_crops_for_publication
from martes.state.database import Database
from martes.state.entity_merge_schema import read_entity_identities

if TYPE_CHECKING:
    from martes.claims.stage import ClaimSequence

__all__ = [
    "GRAPH_CLAIMS_STAGE",
    "GRAPH_STAGE",
    "GRAPH_STAGE_REASON_CODES",
    "ClaimsGraphOutcome",
    "ClaimsGraphSink",
    "ClaimsGraphStage",
    "GraphOutcome",
    "GraphSink",
    "GraphStage",
    "InMemoryClaimsGraphSink",
    "InMemoryGraphSink",
]

GRAPH_STAGE: Final[StageName] = "graph"
GRAPH_CLAIMS_STAGE: Final[StageName] = "graph_claims"

# The reason codes these two stages can put on a row. ``shacl_violation`` comes from the named
# error; the rest are the stages' own. A test constructs every one, so the closed sets in
# ``errors.py`` and this tuple cannot drift apart silently.
GRAPH_STAGE_REASON_CODES: Final = (
    "graph_input_incomplete",
    "graph_publication_mismatch",
    "graph_expansion_refused",
    "graph_cas_refused",
    "claim_ids_mismatch",
    "generated_shape_refused",
    "shacl_violation",
)

_EXPANSION_REFUSED: Final = "graph_expansion_refused"
_CAS_REFUSED: Final = "graph_cas_refused"

Clock = Callable[[], float]
# The expander's call signature. The seam exists so a test can plant one defect in a real
# expansion and observe that the stage refuses it before any write.
ExpansionBuilder = Callable[..., Expansion]


@dataclass(frozen=True)
class GraphOutcome:
    """One ``graph`` pass: the record's digest, the graph's address, and the counts to record."""

    publication_id: str
    graph_iri: str
    jsonld_sha256: str
    shacl_report_sha256: str
    value_count: int
    crop_count: int
    quad_count: int
    shapes_sha256: str | None = None


@dataclass(frozen=True)
class ClaimsGraphOutcome:
    """One ``graph_claims`` pass: the same handles, with the claim count."""

    publication_id: str
    graph_iri: str
    jsonld_sha256: str
    shacl_report_sha256: str
    claim_count: int
    quad_count: int


class GraphSink(Protocol):
    """Where the ``graph`` stage's result goes: the wire pass wires it to the publication row."""

    def deliver(self, outcome: GraphOutcome) -> None: ...


class ClaimsGraphSink(Protocol):
    """Where the ``graph_claims`` stage's result goes."""

    def deliver(self, outcome: ClaimsGraphOutcome) -> None: ...


class InMemoryGraphSink:
    """The default ``graph`` sink: keeps the outcomes in run order."""

    def __init__(self) -> None:
        self._outcomes: list[GraphOutcome] = []

    @property
    def outcomes(self) -> tuple[GraphOutcome, ...]:
        return tuple(self._outcomes)

    @property
    def latest(self) -> GraphOutcome:
        if not self._outcomes:
            raise LookupError("no graph has been delivered")
        return self._outcomes[-1]

    def deliver(self, outcome: GraphOutcome) -> None:
        self._outcomes.append(outcome)


class InMemoryClaimsGraphSink:
    """The default ``graph_claims`` sink: keeps the outcomes in run order."""

    def __init__(self) -> None:
        self._outcomes: list[ClaimsGraphOutcome] = []

    @property
    def outcomes(self) -> tuple[ClaimsGraphOutcome, ...]:
        return tuple(self._outcomes)

    @property
    def latest(self) -> ClaimsGraphOutcome:
        if not self._outcomes:
            raise LookupError("no claim graph has been delivered")
        return self._outcomes[-1]

    def deliver(self, outcome: ClaimsGraphOutcome) -> None:
        self._outcomes.append(outcome)


def _utc_timestamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _report_bytes(report: ShaclReport) -> bytes:
    """The closed report as the bytes the ``shacl`` CAS object holds."""
    return report.model_dump_json().encode("utf-8")


def _stage_row(
    context: Publication,
    stage: StageName,
    started: float,
    clock: Clock,
    *,
    state: StageState,
    reason_code: str | None,
) -> StageRow:
    return StageRow(
        publication_id=context.publication_id,
        stage=stage,
        seq=STAGE_ORDER.index(stage) + 1,
        state=state,
        reason_code=reason_code,
        duration_ms=max(0, int((clock() - started) * 1000)),
        started_at=_utc_timestamp(),
    )


def _write_expansion(
    store: ContentStore,
    graph_store: GraphStore,
    graph_iri: str,
    expansion: Expansion,
    quads: Sequence[Quad],
    *,
    shapes: GeneratedShapes | None = None,
) -> tuple[str, str]:
    """Store the report, then the document, then append the quads; ``(jsonld, report)`` digests.

    The report is stored first and unconditionally, so a refused pass is evidenced by the same
    closed record a conforming pass leaves. ``require_conforms`` raises before either of the
    other two writes, so a violation leaves the document unhashed and the graph untouched.

    When a paper's generated shape set is passed, it is persisted under the ``shacl`` kind first
    and handed to ``require_conforms`` as ``extra_shapes``; the static meta-shape scan refuses a
    bad generated shape before pyshacl runs, so a refused pass leaves the shape set as evidence
    and no graph.
    """
    if shapes is not None:
        store.put(shapes.document_bytes, kind="shacl", tainted=False)
    try:
        report = require_conforms(quads, extra_shapes=shapes.quads if shapes is not None else None)
    except ShaclViolation as violation:
        store.put(_report_bytes(violation.report), kind="shacl", tainted=False)
        raise
    report_sha256 = store.put(_report_bytes(report), kind="shacl", tainted=False)
    jsonld_sha256 = store.put(expansion.document_bytes, kind="jsonld", tainted=False)
    graph_store.publish_quads(graph_iri, quads)
    return jsonld_sha256, report_sha256


@dataclass(frozen=True)
class GraphStage:
    """The ``graph`` stage: publication + asserted values + crops + entities, one expansion."""

    database: Database
    store: ContentStore
    graph_store: GraphStore
    extraction: Extraction
    ontology_version: str = ONTOLOGY_VERSION
    # The paper's generated-vocabulary document, when the run has one. The shapes are a pure
    # function of it plus the expansion, so the expander's own ``vocabulary`` binding and this
    # field must name the same record; the wire pass supplies both.
    vocabulary: PaperVocabulary | None = None
    expand: ExpansionBuilder = expand_graph
    sink: GraphSink = field(default_factory=InMemoryGraphSink)
    clock: Clock = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        try:
            outcome = self.write(context)
        except GraphError as refusal:
            return _stage_row(
                context,
                GRAPH_STAGE,
                started,
                self.clock,
                state="failed",
                reason_code=refusal.reason_code,
            )
        except CasRefused:
            return _stage_row(
                context,
                GRAPH_STAGE,
                started,
                self.clock,
                state="failed",
                reason_code=_CAS_REFUSED,
            )
        except ValueError:
            # The expander refuses a record that names a node this build would not produce, and
            # ``unit_iri``/``_node`` refuse a local name their own pattern rejects. Both are
            # facts about the stored record, so the seam's contract turns them into a row.
            return _stage_row(
                context,
                GRAPH_STAGE,
                started,
                self.clock,
                state="failed",
                reason_code=_EXPANSION_REFUSED,
            )
        self.sink.deliver(outcome)
        return _stage_row(context, GRAPH_STAGE, started, self.clock, state="ok", reason_code=None)

    def write(self, context: Publication) -> GraphOutcome:
        """Do the stage's work; raise a refusal rather than write a partial graph."""
        if context.markdown_sha256 is None:
            raise GraphStageRefused("graph_input_incomplete")
        if self.extraction.publication_id != context.publication_id:
            raise GraphStageRefused("graph_publication_mismatch")
        graph_iri = publication_graph_iri(context.publication_id)
        crops = read_crops_for_publication(self.database, context.publication_id)
        entities = read_entity_identities(self.database)
        expansion = self.expand(
            context,
            values=self.extraction.items,
            crops=crops,
            entities=entities,
            markdown_sha256=context.markdown_sha256,
            ontology_version=self.ontology_version,
        )
        shapes = (
            generated_shapes(self.vocabulary, expansion.quads)
            if self.vocabulary is not None
            else None
        )
        jsonld_sha256, report_sha256 = _write_expansion(
            self.store, self.graph_store, graph_iri, expansion, expansion.quads, shapes=shapes
        )
        asserted = [item for item in self.extraction.items if item.disposition == "asserted"]
        return GraphOutcome(
            publication_id=context.publication_id,
            graph_iri=graph_iri,
            jsonld_sha256=jsonld_sha256,
            shacl_report_sha256=report_sha256,
            value_count=len(asserted),
            crop_count=len(crops),
            quad_count=len(expansion.quads),
            shapes_sha256=shapes.digest if shapes is not None else None,
        )


@dataclass(frozen=True)
class ClaimsGraphStage:
    """The ``graph_claims`` stage: the publishable claims, appended, with their own SHACL pass.

    ``claims`` is the ordered :data:`martes.claims.stage.ClaimSequence` the claim stage
    delivered, and ``publication_id`` is carried beside it so the publication fence is checked
    without rebuilding a whole-publication ``ClaimSet`` (which the 500-claim contract would
    refuse on a chunked paper).
    """

    store: ContentStore
    graph_store: GraphStore
    publication_id: str
    claims: ClaimSequence
    publishable: Sequence[str]
    ontology_version: str = ONTOLOGY_VERSION
    expand: ExpansionBuilder = expand_claims
    sink: ClaimsGraphSink = field(default_factory=InMemoryClaimsGraphSink)
    clock: Clock = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        try:
            outcome = self.write(context)
        except GraphError as refusal:
            return _stage_row(
                context,
                GRAPH_CLAIMS_STAGE,
                started,
                self.clock,
                state="failed",
                reason_code=refusal.reason_code,
            )
        except CasRefused:
            return _stage_row(
                context,
                GRAPH_CLAIMS_STAGE,
                started,
                self.clock,
                state="failed",
                reason_code=_CAS_REFUSED,
            )
        except ValueError:
            return _stage_row(
                context,
                GRAPH_CLAIMS_STAGE,
                started,
                self.clock,
                state="failed",
                reason_code=_EXPANSION_REFUSED,
            )
        self.sink.deliver(outcome)
        return _stage_row(
            context, GRAPH_CLAIMS_STAGE, started, self.clock, state="ok", reason_code=None
        )

    def write(self, context: Publication) -> ClaimsGraphOutcome:
        """Do the stage's work; the claims and the publication must be the same publication."""
        if context.markdown_sha256 is None:
            raise GraphStageRefused("graph_input_incomplete")
        if self.publication_id != context.publication_id:
            raise GraphStageRefused("graph_publication_mismatch")
        claims = self._publishable_claims()
        graph_iri = publication_graph_iri(context.publication_id)
        expansion = self.expand(
            context,
            claims=claims,
            markdown_sha256=context.markdown_sha256,
            ontology_version=self.ontology_version,
        )
        jsonld_sha256, report_sha256 = _write_expansion(
            self.store, self.graph_store, graph_iri, expansion, expansion.quads
        )
        return ClaimsGraphOutcome(
            publication_id=context.publication_id,
            graph_iri=graph_iri,
            jsonld_sha256=jsonld_sha256,
            shacl_report_sha256=report_sha256,
            claim_count=len(claims),
            quad_count=len(expansion.quads),
        )

    def _publishable_claims(self) -> list[Claim]:
        """The claim sequence's claims that the claim stage marked publishable, in sequence order.

        A publishable id the sequence does not carry is a wiring error, not an empty selection,
        so it refuses rather than silently publishing fewer claims than the run believes it has.
        """
        wanted = set(self.publishable)
        ids = {claim.claim_id for claim in self.claims}
        if not wanted.issubset(ids):
            raise GraphStageRefused("claim_ids_mismatch")
        return [claim for claim in self.claims if claim.claim_id in wanted]
