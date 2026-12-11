"""The ``ontology`` stage: one paper's generated vocabulary, grounded before it is written (V7).

The stage implements the S27 seam (``martes.orchestrate.stage.Stage``): a ``martes.publish/2``
row in, one ``martes.stage/2`` row out. It runs at seq 6, between ``extract`` and ``resolve``,
so the generated terms can be grounded on the values the extraction stage already asserted and
the vocabulary document exists before ``claimify`` appends its ``claim_assertions`` document.

**Up to six ingestion calls -- terms, assertions, then at most two repairs per half -- behind this
stage's client seam.** The first generation call proposes the paper's terms on the ``ingestion``
model role (the prompt registry's ``martes.prompt.ontology_terms`` entry); the second proposes the
assertions that reference those terms by their short ids (``martes.prompt.ontology_assertions``),
so each call's output is bounded by its own reply section. The two halves are merged into one
``martes.vocabulary_reply/1`` document, where every cross-list check runs exactly once; a merged
contract failure refuses unrepaired (V14n C1). A grounding refusal is repaired half by half, each
half at most twice, then revalidated; the stage refuses after the last attempt, with no third retry
layer (V14p). There is no ``ontology`` agent role and none is invented. The caller
supplies an ``IngestionChat``, so the offline suite scripts the replies and makes no network call,
and the live calls happen only inside the paid runs.

**Grounded, typed, confined, then written.** The model reply is untrusted input. Every term and
every assertion must cite a ``sentence_hash`` the paper's canonical body actually carries, with
the matching ``span_id``/``page``/``origin``; a term must be supported by at least one of its
surface forms in its cited sentence, a literal object must appear as a stated token run of its
cited sentence, and every spine reference must name a node this run writes (an asserted value, a
crop, the publication).
A ``condition`` term's ``spine_anchor`` must resolve to an asserted value's typed condition, and
a ``unit`` term must spell a unit the spine carries. Coverage is validated: a term the paper uses
on values (``applies_to: value``) needs at least one assertion in the document. **Any failure
refuses the run** with ``paper_vocabulary_refused`` before a single write, so no graph, claim,
point or publish can follow a refused vocabulary.

**What a successful pass writes.** The ``martes.paper_vocabulary/1`` vocabulary document to CAS
under the ``paper_vocabulary`` kind; the publication's ``term_occurrences`` rows (the cross-paper
enumeration V10 reads); the four A3 stats on the publication row (V7 writes ``term_count`` and
zeroes the mapping-derived three, which V10 owns); and one closed ``paper_vocabulary`` audit row
whose HMAC ``row_hash`` is the run's ``vocabulary_digest``. In process, it also moves the two M3
vocabulary counters (FU-M3-86): one ``vocabulary_term_count`` per generated term by ``kind`` on a
success, one ``vocabulary_refused_count`` by ``reason`` on a refusal. No paper text is logged or
placed in a reason code; the audit row's closed shape cannot hold any, and neither can a counter
label value.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Final, Protocol

from pydantic import ValidationError

from martes.agents.ingestion.agent import IngestionChat
from martes.audit import AuditWriter
from martes.contracts import ContractInvalid
from martes.contracts._types import canonical_term_text
from martes.contracts.crop import Crop
from martes.contracts.extraction import ExtractedValue, Extraction
from martes.contracts.inbox_job import InboxJob
from martes.contracts.paper_vocabulary import (
    Assertion,
    AssertionObject,
    AssertionSubject,
    Grounding,
    LiteralObject,
    PaperVocabulary,
    SpineObject,
    TermObject,
    VocabularyProvenance,
    VocabularyTerm,
    assertion_id_for,
    counts_for,
    coverage_for,
    term_id_for,
)
from martes.contracts.parse import Parse
from martes.contracts.publish import Publication
from martes.contracts.stage import STAGE_ORDER
from martes.contracts.stage import Stage as StageRow
from martes.contracts.vocabulary_assertions import (
    ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
    VocabularyAssertionsReply,
)
from martes.contracts.vocabulary_reply import (
    ReplyAssertion,
    ReplyObject,
    ReplyTerm,
    ReplyTermObject,
    VocabularyReply,
)
from martes.contracts.vocabulary_terms import VocabularyTermsReply
from martes.egress import current_pass
from martes.evidence import CasCorrupt
from martes.evidence.cas import ContentStore
from martes.evidence.errors import CasRefused
from martes.extraction.errors import ExtractionError
from martes.extraction.normalise import units_equivalent
from martes.extraction.passages import Sentence, passages, read_sentences
from martes.extraction.predicates import asserted_items
from martes.extraction.provenance import sentences_index
from martes.llm import (
    ChatResult,
    DocumentPass,
    DocumentPassRefused,
    GatePass,
    OaEgressRefused,
    TypedOutputFailed,
)
from martes.llm.gate import admitted_pass_for_row
from martes.llm.oa_gate import require_oa_egress
from martes.obs.counters import m3_counter
from martes.ontology.debug import (
    ontology_debug_path,
    record_ontology_refusal,
    record_ontology_repair,
)
from martes.ontology.split import (
    MergeContractError,
    merge_assertions,
    merge_terms,
    partition_by_chars,
    slice_causes,
    subcall_count,
)
from martes.state.crop_schema import read_crops_for_publication
from martes.state.database import Database
from martes.state.inbox_schema import read_inbox_job
from martes.state.publication_schema import VocabularyStats, write_vocabulary_stats
from martes.state.term_occurrence_schema import write_term_occurrences

__all__ = [
    "ONTOLOGY_ASSERTIONS_INPUT_FORMAT",
    "ONTOLOGY_ASSERTIONS_PROMPT_ID",
    "ONTOLOGY_INPUT_FORMAT",
    "ONTOLOGY_LITERAL_SUBCODES",
    "ONTOLOGY_REFUSAL_DETAILS",
    "ONTOLOGY_STAGE_REASON_CODES",
    "ONTOLOGY_TERMS_PROMPT_ID",
    "InMemoryOntologySink",
    "OntologyOutcome",
    "OntologyRefused",
    "OntologySink",
    "OntologyStage",
    "build_vocabulary",
    "collect_ontology_causes",
    "ontology_assertions_document",
    "ontology_document",
    "ontology_repair_document",
]

ONTOLOGY_TERMS_PROMPT_ID: Final = "martes.prompt.ontology_terms"
ONTOLOGY_INPUT_FORMAT: Final = "martes.prompt_input.ontology/0"
# The assertions half's prompt asset (V14n-P): same ``ingestion`` role, its own half contract.
ONTOLOGY_ASSERTIONS_PROMPT_ID: Final = "martes.prompt.ontology_assertions"
# The assertions half's input document (spine + passages + the terms half). Its format id is owned
# by ``contracts/vocabulary_assertions.py``; the lane imports it so there is one home, no lane copy.
# Each asset also carries its half's repair mode, selected by an optional ``repair`` block in the
# same input document -- there is no separate repair prompt id or input format (V14n).
# The model role the prompt registry binds (``llm/roles.py``): the existing ``ingestion`` role.
MODEL_ROLE: Final = "ingestion"
VOCABULARY_VERSION: Final = "1.0.0"

# The reason codes this stage can put on a row. Typed-output failures forward the model path's
# own closed codes; everything else is the stage's.
ONTOLOGY_STAGE_REASON_CODES: Final = (
    "audit_unavailable",
    "egress_refused",
    "extraction_publication_mismatch",
    "markdown_unavailable",
    "ontology_subcall_latency_exceeded",
    "paper_vocabulary_refused",
    "parse_invalid",
    "parse_unavailable",
    "request_limit_reached",
    "source_object_absent",
    "typed_output_failed",
    "typed_output_wrong_contract",
    "vocabulary_cas_refused",
)

# The closed ``detail`` codes the opt-in diagnosis can record (V14b), one per refusal cause. They
# live only on ``OntologyRefused`` and the debug sink -- never on a stage row, the audit chain or
# the persisted reason set above.
ONTOLOGY_REFUSAL_DETAILS: Final = (
    "assertion_evidence_unmatched",
    "assertion_literal_no_overlap",
    "assertion_literal_numeric_rounding",
    "assertion_literal_punctuation_unfolded",
    "assertion_literal_sign_or_dash",
    "assertion_literal_span_join",
    "assertion_literal_unit_variant",
    "assertion_literal_unmatched",
    "assertion_literal_value_inside_token",
    "assertion_literal_whitespace_only",
    "assertion_object_unresolved",
    "assertion_subject_unresolved",
    "assertion_term_object_unresolved",
    "assertion_term_unresolved",
    "term_anchor_unresolved",
    "term_domain_class_unresolved",
    "term_grounding_unmatched",
    "term_identity_duplicate",
    "term_not_covered",
    "term_surface_form_unmatched",
    "term_unit_not_in_spine",
    "vocabulary_contract_invalid",
)

# The closed relation sub-codes a refused literal can record (V14v). Each names a relation the
# token fold's documented reach covers -- a numeric token that differs only by rounding precision,
# a unit spelled differently, a sign or dash on the stated token, a whitespace-free form whose token
# boundaries differ, edge punctuation left unfolded on the literal, or a value sitting inside a
# stated token -- plus one explicit residual, ``assertion_literal_no_overlap``, for a literal no
# single enumerated relation reaches. They are values of the existing ``detail`` code, never a new
# record key, and they live only on ``OntologyRefused`` and the opt-in debug sink; the model-facing
# repair document normalises every one back to ``assertion_literal_unmatched``.
ONTOLOGY_LITERAL_SUBCODES: Final = frozenset(
    {
        "assertion_literal_no_overlap",
        "assertion_literal_numeric_rounding",
        "assertion_literal_punctuation_unfolded",
        "assertion_literal_sign_or_dash",
        "assertion_literal_span_join",
        "assertion_literal_unit_variant",
        "assertion_literal_value_inside_token",
    }
)

Clock = Callable[[], float]


# One collected refusal cause: ``collection``, closed ``detail`` code and the 0-based reply index
# it failed at (``None`` for a set-level or contract check). Only the debug path builds these.
RefusalCause = tuple[str, str, int | None]

# The per-call observation budget and the sequential split ceiling. A repair
# sub-call whose measured wall reaches ``_SUBCALL_BUDGET_S`` stops the stage with
# ``ontology_subcall_latency_exceeded``; a document needing more than ``_MAX_SUBCALLS`` sub-calls is
# an input-reduction problem, not a bigger split, and stops before dispatch. Both mirror the pinned
# inputs in ``ontology.split`` (``budget_s`` and ``cap``).
_SUBCALL_BUDGET_S: Final = 240.0
_MAX_SUBCALLS: Final = 8


class _SubcallLatencyExceeded(Exception):
    """A repair sub-call reached the 240 s per-call budget (V14s-L).

    Deliberately subclasses none of ``DependencyUnavailable``/``ModelUnavailable``/
    ``StoreUnavailable``: a budget stop is the stage's own wall, not a down dependency, so it must
    not match ``failure._BY_CLASS`` (which would exit 3). It is caught in ``OntologyStage.run`` and
    written as a failed row via ``_row`` -- never ``_refused`` -- so ``vocabulary_refused_count``
    does not move. Its row reason maps to exit 4 in ``orchestrate.failure``.
    """


def _cause_order(cause: RefusalCause) -> tuple[str, int, str]:
    """The deterministic order of a failure list: collection, then reply index, then closed code.

    A set-level code (``index is None``) sorts before any indexed cause in its collection, so two
    identical refusals always produce the same repair document and the same debug record (V14h).
    """
    collection, detail, index = cause
    return (collection, -1 if index is None else index, detail)


class OntologyRefused(Exception):  # noqa: N818 -- a refusal signal, like ExtractionError
    """The generation reply could not be grounded into a vocabulary. Fixed text, a code.

    ``reason_code`` is the persisted code and keeps its current value. The remaining fields are
    the opt-in ``detail`` diagnosis (V14b): which check failed, where, and the aggregated histogram
    of every failing check. They default to ``None``/empty, so every existing raise and every
    consumer is unchanged, and no detail code can reach a stage row or the audit chain.
    """

    def __init__(
        self,
        reason_code: str = "paper_vocabulary_refused",
        *,
        detail: str | None = None,
        collection: str | None = None,
        index: int | None = None,
        histogram: Mapping[str, Sequence[int]] | None = None,
        counts: Mapping[str, int] | None = None,
        kinds: Mapping[str, str] | None = None,
        causes: Sequence[RefusalCause] | None = None,
    ) -> None:
        super().__init__("the paper vocabulary was refused")
        self.reason_code = reason_code
        self.detail = detail
        self.collection = collection
        self.index = index
        self.histogram = dict(histogram or {})
        self.counts = dict(counts or {})
        # Coverage diagnosis (V14d): reply term index (as a string) -> its closed ``kind`` for each
        # ``term_not_covered`` term. Closed kinds only; never a label or surface form.
        self.kinds = dict(kinds or {})
        # The in-memory failure list (V14h): every collected cause, sorted by
        # ``(collection, index, detail)``. Defaults empty, so every existing raise is unchanged.
        # Never persisted and never the reason code; the repair document is built from it.
        self.causes: tuple[RefusalCause, ...] = tuple(sorted(causes or (), key=_cause_order))


@dataclass(frozen=True)
class OntologyOutcome:
    """One successful ``ontology`` pass: the record, its CAS address and its audit head."""

    publication_id: str
    vocabulary: PaperVocabulary
    document_sha256: str
    vocabulary_digest: str
    term_count: int


class OntologySink(Protocol):
    """Where the vocabulary goes: the wire pass keeps it for the later stages."""

    def deliver(self, outcome: OntologyOutcome) -> None: ...


class InMemoryOntologySink:
    """The default sink: keeps the outcomes in run order."""

    def __init__(self) -> None:
        self._outcomes: list[OntologyOutcome] = []

    @property
    def outcomes(self) -> tuple[OntologyOutcome, ...]:
        return tuple(self._outcomes)

    @property
    def latest(self) -> OntologyOutcome:
        if not self._outcomes:
            raise LookupError("no vocabulary has been delivered")
        return self._outcomes[-1]

    def deliver(self, outcome: OntologyOutcome) -> None:
        self._outcomes.append(outcome)


@dataclass(frozen=True)
class OntologyStage:
    """The ``ontology`` stage: one grounded vocabulary document per publication.

    ``extraction`` is the record the ``extract`` stage delivered; only its ``asserted`` values
    are the spine the reply may name, because only those become graph nodes. ``audit`` is
    required: the audit row's ``row_hash`` is the run's ``vocabulary_digest``.
    """

    chat: IngestionChat
    database: Database
    store: ContentStore
    audit: AuditWriter
    extraction: Extraction
    sink: OntologySink = field(default_factory=InMemoryOntologySink)
    unit_equivalences: Mapping[str, str] = field(default_factory=dict)
    clock: Clock = time.monotonic

    async def run(self, context: Publication) -> StageRow:
        started = self.clock()
        try:
            outcome = await self.build(context)
        except _SubcallLatencyExceeded:
            # A repair sub-call's own measured wall reached the per-call budget (V14s-L). This is a
            # returned failed row, not a refusal: no ``_refused`` call, so the vocabulary counter
            # does not move. The reason maps to exit 4 in ``orchestrate.failure``.
            return self._row(
                context, started, state="failed", reason_code="ontology_subcall_latency_exceeded"
            )
        except OaEgressRefused:
            return self._refused(context, started, "egress_refused")
        except ExtractionError as refusal:
            return self._refused(context, started, refusal.reason_code)
        except OntologyRefused as refusal:
            return self._refused(context, started, refusal.reason_code)
        except TypedOutputFailed as failure:
            return self._refused(context, started, failure.reason_code)
        except CasRefused:
            return self._refused(context, started, "vocabulary_cas_refused")
        self.sink.deliver(outcome)
        for term in outcome.vocabulary.terms:
            # The in-process "by kind" carrier (FU-M3-86): one increment per generated term, the
            # same count the publication row persists. No label, definition or surface form is a
            # label value -- only the five closed term kinds.
            m3_counter("vocabulary_term_count").add(kind=term.kind)
        return self._row(context, started, state="ok", reason_code=None)

    async def build(self, context: Publication) -> OntologyOutcome:
        """Do the stage's work; refuse before writing rather than leave a partial vocabulary."""
        if self.extraction.publication_id != context.publication_id:
            raise OntologyRefused("extraction_publication_mismatch")
        granted = self._gate_pass(context)
        require_oa_egress(self._inbox_row(context))
        body, sidecar = self._inputs(context)
        sentences = read_sentences(body, sidecar)
        asserted = asserted_items(self.extraction)
        crops = read_crops_for_publication(self.database, context.publication_id)
        document = ontology_document(
            publication_id=context.publication_id,
            values=asserted,
            crops=crops,
            sentences=sentences,
        )
        terms_result = await self.chat.chat(
            MODEL_ROLE, ONTOLOGY_TERMS_PROMPT_ID, granted.carrying(document)
        )
        terms_raw = terms_result.output
        if not isinstance(terms_raw, VocabularyTermsReply):
            raise TypedOutputFailed("ontology", "typed_output_wrong_contract")
        assertions_document = ontology_assertions_document(
            publication_id=context.publication_id,
            values=asserted,
            crops=crops,
            sentences=sentences,
            terms=terms_raw.terms,
        )
        assertions_result = await self.chat.chat(
            MODEL_ROLE, ONTOLOGY_ASSERTIONS_PROMPT_ID, granted.carrying(assertions_document)
        )
        assertions_raw = assertions_result.output
        if not isinstance(assertions_raw, VocabularyAssertionsReply):
            raise TypedOutputFailed("ontology", "typed_output_wrong_contract")
        record = await self._ground(
            context=context,
            granted=granted,
            sentences=sentences,
            asserted=asserted,
            crops=crops,
            terms=list(terms_raw.terms),
            assertions=list(assertions_raw.assertions),
            terms_result=terms_result,
            unit_equivalences=self.unit_equivalences,
        )
        document_sha256 = self.store.put(
            record.model_dump_json().encode("utf-8"), kind="paper_vocabulary", tainted=False
        )
        write_term_occurrences(
            self.database, context.publication_id, [term.term_id for term in record.terms]
        )
        write_vocabulary_stats(
            self.database,
            context.publication_id,
            VocabularyStats(
                term_count=len(record.terms),
                # The mapping-derived numbers belong to the mapping layer (V10), which rewrites
                # them; at the ontology pass nothing is mapped yet.
                unmapped_count=0,
                conflicted_count=0,
                append_refused_count=0,
            ),
        )
        audit_row = self.audit.append(
            "paper_vocabulary",
            publication_id=context.publication_id,
            term_count=len(record.terms),
        )
        return OntologyOutcome(
            publication_id=context.publication_id,
            vocabulary=record,
            document_sha256=document_sha256,
            vocabulary_digest=audit_row.row_hash,
            term_count=len(record.terms),
        )

    async def _ground(
        self,
        *,
        context: Publication,
        granted: GatePass | DocumentPass,
        sentences: Sequence[Sentence],
        asserted: Sequence[ExtractedValue],
        crops: Sequence[Crop],
        terms: list[ReplyTerm],
        assertions: list[ReplyAssertion],
        terms_result: ChatResult,
        unit_equivalences: Mapping[str, str],
    ) -> PaperVocabulary:
        """Merge the two halves, then ground with at most two repair calls per half (V14p).

        Every merged ``VocabularyReply`` validation is where the cross-list checks run, exactly
        once. A merged ``ValidationError`` is the contract class: no conforming reply can address
        it, so it is refused unrepaired with the unchanged code and detail (C1), and no extra call
        is made. A grounding refusal is repaired half by half: the least-repaired half with a
        surviving cause is repaired, the reply is revalidated after each call, and the stage refuses
        after the last attempt -- at most two repairs per half, four repairs and six calls in total.
        There is no third retry layer.

        Provenance names the **terms** asset: ``terms_result`` is the last terms-half call's
        result (the generation call, or its latest repair), and ``content_digest`` hashes the terms
        plus that provenance. The assertions asset's triple is recorded by the LLM ledger.
        """
        repairs: dict[str, int] = {"assertions": 0, "terms": 0}
        attempt = 0
        while True:
            try:
                merged = _merged_reply(terms, assertions)
            except ValidationError:
                raise _contract_refusal(
                    publication_id=context.publication_id,
                    term_count=len(terms),
                    assertion_count=len(assertions),
                    sentences=sentences,
                    asserted=asserted,
                    crops=crops,
                ) from None
            try:
                return build_vocabulary(
                    merged,
                    publication_id=context.publication_id,
                    sentences=sentences,
                    extraction=self.extraction,
                    crops=crops,
                    result=terms_result,
                    unit_equivalences=unit_equivalences,
                )
            except ValidationError:
                # The closed record refuses the merged reply (a repeated assertion id, say). Like a
                # cross-list contract failure it is not repairable, never a partial write.
                raise _contract_refusal(
                    publication_id=context.publication_id,
                    term_count=len(terms),
                    assertion_count=len(assertions),
                    sentences=sentences,
                    asserted=asserted,
                    crops=crops,
                ) from None
            except OntologyRefused as refusal:
                # The failure list is built by a second, pure collect-mode pass -- no model call and
                # no debug write -- so the production path (fail-fast, no detail) yields the same
                # deterministic list the debug path would (V14h).
                causes = collect_ontology_causes(
                    merged,
                    publication_id=context.publication_id,
                    sentences=sentences,
                    extraction=self.extraction,
                    crops=crops,
                    result=terms_result,
                    unit_equivalences=unit_equivalences,
                )
                if not causes:
                    raise refusal
                half = _next_repair_half(causes, repairs)
                if half is None:
                    raise refusal
            attempt += 1
            half_causes = tuple(cause for cause in causes if _half_for_collection(cause[0]) == half)
            # The pre-repair summary is a debug record only (V14h/V14n): env-gated, text-free and
            # written through the same append-only sink. The repair document itself is a pass
            # payload only and is never persisted, logged or carried anywhere else.
            debug_path = ontology_debug_path()
            record_ontology_repair(
                debug_path,
                publication_id=context.publication_id,
                attempt=attempt,
                causes=half_causes,
                counts={
                    "terms": len(terms),
                    "assertions": len(assertions),
                    "sentences": len(sentences),
                    "asserted_values": len(asserted),
                    "crops": len(crops),
                },
                # The submitted grounding tuple per terms-grounding cause (V14s): ids, page and a
                # hash-membership boolean only. Built only when the dump is on, so the off path
                # stays a no-op and the pipeline is byte-identical.
                groundings=(
                    _grounding_records(merged, half_causes, sentences)
                    if debug_path is not None
                    else ()
                ),
            )
            if half == "terms":
                terms, terms_result = await self._repair_terms(
                    context=context,
                    granted=granted,
                    sentences=sentences,
                    asserted=asserted,
                    crops=crops,
                    previous_reply=merged,
                    causes=half_causes,
                )
                # A terms repair returns the complete terms half and may drop a term the
                # assertions still reference. Dropping those dangling assertions keeps the merged
                # document consistent; any value term left uncovered then surfaces as a grounding
                # cause for the assertions half. A literal cause is a function of the assertion's
                # own text, evidence and sentences, so a prune only shifts its index -- it can
                # neither create nor remove it -- and the bound stays <= 6 calls (V14p §2).
                assertions = _drop_dangling_assertions(terms, assertions)
            else:
                assertions = await self._repair_assertions(
                    context=context,
                    granted=granted,
                    sentences=sentences,
                    asserted=asserted,
                    crops=crops,
                    previous_reply=merged,
                    causes=half_causes,
                )
            repairs[half] = repairs.get(half, 0) + 1

    async def _repair_terms(
        self,
        *,
        context: Publication,
        granted: GatePass | DocumentPass,
        sentences: Sequence[Sentence],
        asserted: Sequence[ExtractedValue],
        crops: Sequence[Crop],
        previous_reply: VocabularyReply,
        causes: Sequence[RefusalCause],
    ) -> tuple[list[ReplyTerm], ChatResult]:
        """One bounded terms-half repair call; the reply must be the terms half's contract."""
        result = await self._repair_call(
            half="terms",
            context=context,
            granted=granted,
            sentences=sentences,
            asserted=asserted,
            crops=crops,
            previous_reply=previous_reply,
            causes=causes,
        )
        raw = result.output
        if not isinstance(raw, VocabularyTermsReply):
            raise TypedOutputFailed("ontology", "typed_output_wrong_contract")
        return list(raw.terms), result

    async def _repair_assertions(
        self,
        *,
        context: Publication,
        granted: GatePass | DocumentPass,
        sentences: Sequence[Sentence],
        asserted: Sequence[ExtractedValue],
        crops: Sequence[Crop],
        previous_reply: VocabularyReply,
        causes: Sequence[RefusalCause],
    ) -> list[ReplyAssertion]:
        """One bounded assertions-half repair call; the reply must be the assertions contract."""
        result = await self._repair_call(
            half="assertions",
            context=context,
            granted=granted,
            sentences=sentences,
            asserted=asserted,
            crops=crops,
            previous_reply=previous_reply,
            causes=causes,
        )
        raw = result.output
        if not isinstance(raw, VocabularyAssertionsReply):
            raise TypedOutputFailed("ontology", "typed_output_wrong_contract")
        return list(raw.assertions)

    async def _repair_call(
        self,
        *,
        half: str,
        context: Publication,
        granted: GatePass | DocumentPass,
        sentences: Sequence[Sentence],
        asserted: Sequence[ExtractedValue],
        crops: Sequence[Crop],
        previous_reply: VocabularyReply,
        causes: Sequence[RefusalCause],
    ) -> ChatResult:
        """Make one repair call for ``half``: its own asset and input, a ``repair`` block.

        A repair whose own document projects over the 240 s per-call budget (``ontology.split``
        ``subcall_count``) is split into ``N`` sequential sub-calls -- each carrying the whole
        ``spine``/``passages`` and one contiguous slice of the previous list -- and merged
        deterministically (V14s-L). ``N == 1`` dispatches the unsplit document exactly as before.
        """
        repair_document = ontology_repair_document(
            half=half,
            publication_id=context.publication_id,
            values=asserted,
            crops=crops,
            sentences=sentences,
            previous_reply=previous_reply,
            causes=causes,
        )
        prompt_id = ONTOLOGY_TERMS_PROMPT_ID if half == "terms" else ONTOLOGY_ASSERTIONS_PROMPT_ID
        units: Sequence[ReplyTerm | ReplyAssertion] = (
            previous_reply.terms if half == "terms" else previous_reply.assertions
        )
        previous_chars = len(
            json.dumps([unit.model_dump(mode="json") for unit in units], separators=(",", ":"))
        )
        count = subcall_count(previous_chars)
        if count == 1:
            return await self.chat.chat(MODEL_ROLE, prompt_id, granted.carrying(repair_document))
        if count > _MAX_SUBCALLS:
            # Over the sequential ceiling: an input-reduction problem, not a bigger split. Stop
            # before any dispatch.
            raise _SubcallLatencyExceeded()
        if half == "terms":
            return await self._split_terms(
                context=context,
                granted=granted,
                sentences=sentences,
                asserted=asserted,
                crops=crops,
                previous_reply=previous_reply,
                causes=causes,
                count=count,
                prompt_id=prompt_id,
            )
        return await self._split_assertions(
            context=context,
            granted=granted,
            sentences=sentences,
            asserted=asserted,
            crops=crops,
            previous_reply=previous_reply,
            causes=causes,
            count=count,
            prompt_id=prompt_id,
        )

    async def _split_terms(
        self,
        *,
        context: Publication,
        granted: GatePass | DocumentPass,
        sentences: Sequence[Sentence],
        asserted: Sequence[ExtractedValue],
        crops: Sequence[Crop],
        previous_reply: VocabularyReply,
        causes: Sequence[RefusalCause],
        count: int,
        prompt_id: str,
    ) -> ChatResult:
        """Dispatch the terms half as ``count`` sequential slices and merge them.

        Each slice's ``previous_reply`` is exactly its terms, ``failing`` carries the slice-local
        indices, and the whole ``spine``/``passages`` ride unchanged. A sub-call whose measured wall
        reaches the per-call budget stops before the next dispatch and before the merge. The merged
        reply is validated once as its own half contract; the cross-list validation still runs once,
        later, on the merged ``VocabularyReply``.
        """
        units: Sequence[ReplyTerm] = previous_reply.terms
        sized = [
            (unit, len(json.dumps(unit.model_dump(mode="json"), separators=(",", ":"))))
            for unit in units
        ]
        replies: dict[int, list[ReplyTerm]] = {}
        previous_ids: dict[int, list[str]] = {}
        result: ChatResult | None = None
        for index, (start, stop) in enumerate(partition_by_chars(sized, count)):
            slice_units = list(units[start:stop])
            slice_document = ontology_repair_document(
                half="terms",
                publication_id=context.publication_id,
                values=asserted,
                crops=crops,
                sentences=sentences,
                previous_reply=VocabularyReply.model_construct(
                    terms=slice_units, assertions=previous_reply.assertions
                ),
                causes=slice_causes(causes, start, stop),
            )
            started = self.clock()
            result = await self.chat.chat(MODEL_ROLE, prompt_id, granted.carrying(slice_document))
            if self.clock() - started >= _SUBCALL_BUDGET_S:
                raise _SubcallLatencyExceeded()
            if not isinstance(result.output, VocabularyTermsReply):
                raise TypedOutputFailed("ontology", "typed_output_wrong_contract")
            replies[index] = list(result.output.terms)
            previous_ids[index] = [unit.id for unit in slice_units]
        last = result
        if last is None:
            raise _SubcallLatencyExceeded()
        if not isinstance(last.output, VocabularyTermsReply):
            raise TypedOutputFailed("ontology", "typed_output_wrong_contract")
        try:
            merged_terms = merge_terms(replies, previous_ids)
        except MergeContractError:
            # A returned id outside its slice is a contract-class refusal, never a repair (C1).
            raise _contract_refusal(
                publication_id=context.publication_id,
                term_count=len(previous_reply.terms),
                assertion_count=len(previous_reply.assertions),
                sentences=sentences,
                asserted=asserted,
                crops=crops,
            ) from None
        merged = VocabularyTermsReply.model_validate(
            {
                "input": last.output.input,
                "publication_id": last.output.publication_id,
                "terms": merged_terms,
            }
        )
        return replace(last, output=merged)

    async def _split_assertions(
        self,
        *,
        context: Publication,
        granted: GatePass | DocumentPass,
        sentences: Sequence[Sentence],
        asserted: Sequence[ExtractedValue],
        crops: Sequence[Crop],
        previous_reply: VocabularyReply,
        causes: Sequence[RefusalCause],
        count: int,
        prompt_id: str,
    ) -> ChatResult:
        """Dispatch the assertions half as ``count`` sequential slices and merge them (§1.4).

        The terms half (which ``coverage`` causes index and the assertions document carries) rides
        every slice whole; only the assertions are partitioned, and a coverage cause rides every
        slice, deduped to one assertion by the merge. Same wall discipline as ``_split_terms``.
        """
        units: Sequence[ReplyAssertion] = previous_reply.assertions
        sized = [
            (unit, len(json.dumps(unit.model_dump(mode="json"), separators=(",", ":"))))
            for unit in units
        ]
        replies: dict[int, list[ReplyAssertion]] = {}
        result: ChatResult | None = None
        for index, (start, stop) in enumerate(partition_by_chars(sized, count)):
            slice_units = list(units[start:stop])
            slice_document = ontology_repair_document(
                half="assertions",
                publication_id=context.publication_id,
                values=asserted,
                crops=crops,
                sentences=sentences,
                previous_reply=VocabularyReply.model_construct(
                    terms=previous_reply.terms, assertions=slice_units
                ),
                causes=slice_causes(causes, start, stop),
            )
            started = self.clock()
            result = await self.chat.chat(MODEL_ROLE, prompt_id, granted.carrying(slice_document))
            if self.clock() - started >= _SUBCALL_BUDGET_S:
                raise _SubcallLatencyExceeded()
            if not isinstance(result.output, VocabularyAssertionsReply):
                raise TypedOutputFailed("ontology", "typed_output_wrong_contract")
            replies[index] = list(result.output.assertions)
        last = result
        if last is None:
            raise _SubcallLatencyExceeded()
        if not isinstance(last.output, VocabularyAssertionsReply):
            raise TypedOutputFailed("ontology", "typed_output_wrong_contract")
        merged = VocabularyAssertionsReply.model_validate(
            {
                "input": last.output.input,
                "publication_id": last.output.publication_id,
                "assertions": merge_assertions(replies),
            }
        )
        return replace(last, output=merged)


    def _gate_pass(self, context: Publication) -> GatePass | DocumentPass:
        row = self._inbox_row(context)
        admitted = admitted_pass_for_row(current_pass(), row)
        if admitted is None:
            raise DocumentPassRefused(
                "document_pass_required"
                if row.document_origin is not None
                else "gate_pass_required"
            )
        return admitted

    def _inbox_row(self, context: Publication) -> InboxJob:
        """The job's own inbox row; a publication that names no row fails closed."""
        row = read_inbox_job(self.database, context.inbox_job_id)
        if row is None:
            raise OaEgressRefused("oa_row_absent")
        return row

    def _inputs(self, context: Publication) -> tuple[bytes, Parse]:
        if context.markdown_sha256 is None:
            raise ExtractionError("markdown_unavailable")
        if context.parse_sha256 is None:
            raise ExtractionError("parse_unavailable")
        try:
            body = self.store.get(context.markdown_sha256)
            sidecar = Parse.from_untrusted_json(self.store.get(context.parse_sha256))
        except KeyError:
            raise ExtractionError("source_object_absent") from None
        except (ContractInvalid, CasCorrupt):
            raise ExtractionError("parse_invalid") from None
        return body, sidecar

    def _row(
        self, context: Publication, started: float, *, state: str, reason_code: str | None
    ) -> StageRow:
        return StageRow(
            publication_id=context.publication_id,
            stage="ontology",
            seq=STAGE_ORDER.index("ontology") + 1,
            state=state,  # type: ignore[arg-type]  # one of the three closed states
            reason_code=reason_code,
            duration_ms=max(0, int((self.clock() - started) * 1000)),
            started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )

    def _refused(self, context: Publication, started: float, reason_code: str) -> StageRow:
        """A refused run's row, and one ``vocabulary_refused_count`` increment for the reason.

        The failure counter is the in-process sibling of the persisted refusal (FU-M3-86); the
        reason is the stage's own closed code, never a free-text message.

        **The increment is non-fatal (FU-M3-88).** A reason legal under the stage's ``ReasonCode``
        shape (``^[a-z][a-z0-9_]{0,63}$``) can still be illegal under the counter's stricter label
        shape (``^[a-z][a-z0-9]*(_[a-z0-9]+)*$``; ``"a_"`` is such a case). The counter's
        ``ValueError`` must never mask the refusal and lose the failed row, so it is caught here:
        the row is still written and the counter simply does not move.
        """
        try:
            m3_counter("vocabulary_refused_count").add(reason=reason_code)
        except ValueError:
            pass
        return self._row(context, started, state="failed", reason_code=reason_code)


def _spine_payload(*, values: Sequence[ExtractedValue], crops: Sequence[Crop]) -> dict[str, object]:
    """The ``values``/``crops`` block both documents carry (the same spine anchors)."""
    return {
        "values": [
            {
                "id": item.value_id,
                "property": item.property_id,
                "unit": item.unit,
                "conditions": [condition.model_dump(mode="json") for condition in item.conditions],
            }
            for item in values
        ],
        "crops": [{"id": crop.crop_id} for crop in crops],
    }


def _passages_payload(sentences: Sequence[Sentence]) -> list[dict[str, object]]:
    """The paper's passages, grouped as the prompt's ``passages`` shape."""
    return [
        {
            "page": passage.page,
            "section": passage.section,
            "origin": passage.origin,
            "sentences": [
                {
                    "sentence_hash": sentence.sentence_hash,
                    "span_id": sentence.span_id,
                    "text": sentence.text,
                }
                for sentence in passage.sentences
            ],
        }
        for passage in passages(sentences)
    ]


def ontology_document(
    *,
    publication_id: str,
    values: Sequence[ExtractedValue],
    crops: Sequence[Crop],
    sentences: Sequence[Sentence],
) -> str:
    """The prompt's one user message: JSON, no pretty printing, only the paper's own text.

    ``values``/``crops`` are the extraction record's asserted values and the publication's crop
    rows; the caller passes them as their contracts, and this function reads only the fields the
    prompt names.
    """
    document = {
        "input": ONTOLOGY_INPUT_FORMAT,
        "publication_id": publication_id,
        "spine": _spine_payload(values=values, crops=crops),
        "passages": _passages_payload(sentences),
    }
    return json.dumps(document, separators=(",", ":"))


def ontology_assertions_document(
    *,
    publication_id: str,
    values: Sequence[ExtractedValue],
    crops: Sequence[Crop],
    sentences: Sequence[Sentence],
    terms: Sequence[ReplyTerm],
) -> str:
    """The assertions prompt's one user message (V14n): JSON, the spine, passages, the terms half.

    The terms ride under ``terms`` with their short ids verbatim (``t1..tN``), so the model can
    reference them without re-emitting the terms; its reply carries the assertions half only.
    """
    document = {
        "input": ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
        "publication_id": publication_id,
        "spine": _spine_payload(values=values, crops=crops),
        "passages": _passages_payload(sentences),
        "terms": [term.model_dump(mode="json") for term in terms],
    }
    return json.dumps(document, separators=(",", ":"))


# The failure classes whose fix needs a sentence the reply has not cited, which ``cited`` alone
# cannot supply, so the repair document carries ``passages``: the coverage/anchor class (V14h §4),
# the literal-mismatch class (V14p) -- a literal repair must re-cite the sentence that states the
# value -- and the grounding class (V14s), a terms cause whose cited sentence the reply never
# grounded, so ``cited`` is empty and the passages are the only text it can re-cite from.
_COVERAGE_ANCHOR_DETAILS: Final = frozenset({"term_not_covered", "term_anchor_unresolved"})
_LITERAL_DETAILS: Final = (
    frozenset({"assertion_literal_unmatched", "assertion_literal_whitespace_only"})
    | ONTOLOGY_LITERAL_SUBCODES
)
_GROUNDING_DETAILS: Final = frozenset({"term_grounding_unmatched"})


def _needs_passages(causes: Sequence[RefusalCause]) -> bool:
    """Whether the failure list needs the paper's passages (a pure function of the list)."""
    return any(
        collection == "coverage"
        or detail in _COVERAGE_ANCHOR_DETAILS
        or detail in _LITERAL_DETAILS
        or detail in _GROUNDING_DETAILS
        for collection, detail, _index in causes
    )


def _failing_item(
    previous_reply: VocabularyReply, collection: str, index: int | None
) -> dict[str, str] | None:
    """A term failure's identity (short id + closed kind); ``None`` for an assertion failure.

    ``index`` addresses ``previous_reply.terms`` for a ``terms`` or ``coverage`` failure; an
    assertion failure is identified by its index alone, as the repair prompt's ``item`` says.
    """
    if collection not in ("terms", "coverage") or index is None:
        return None
    if not 0 <= index < len(previous_reply.terms):
        return None
    term = previous_reply.terms[index]
    return {"id": term.id, "kind": term.kind}


def _cited_payload(
    previous_reply: VocabularyReply,
    causes: Sequence[RefusalCause],
    sentences: Sequence[Sentence],
) -> list[dict[str, str]]:
    """Every sentence a failing item cites, by hash then text, sorted and de-duplicated.

    A hash that resolves to no sentence is dropped: a grounding failure may cite a fabricated
    hash, and there is no text to send for it. Only closed identifiers and the paper's own
    sentence text ever enter the repair document, which is a pass payload only.
    """
    index = sentences_index(sentences)
    hashes: set[str] = set()
    for collection, _detail, position in causes:
        if position is None:
            continue
        if collection in ("terms", "coverage"):
            if 0 <= position < len(previous_reply.terms):
                hashes.add(previous_reply.terms[position].grounding.sentence_hash)
        elif collection == "assertions":
            if 0 <= position < len(previous_reply.assertions):
                hashes.add(previous_reply.assertions[position].evidence.sentence_hash)
    return [
        {"sentence_hash": digest, "text": index[digest][0].text}
        for digest in sorted(hashes)
        if digest in index
    ]


def _grounding_records(
    previous_reply: VocabularyReply,
    causes: Sequence[RefusalCause],
    sentences: Sequence[Sentence],
) -> list[dict[str, object]]:
    """The submitted grounding tuple per terms-half grounding cause (V14s).

    One entry per ``("terms", "term_grounding_unmatched", index)`` cause, carrying the reply's own
    ``{sentence_hash, span_id, page, origin}`` plus ``hash_known`` -- a boolean membership test,
    not a ``resolved`` flag: a grounding-unmatched tuple never resolves, so ``resolved`` would be
    vacuous and this instead says whether the sentence exists (a mis-fielded tuple) or not (a
    fabricated hash). Identifiers, a page integer and a boolean only; no text.
    """
    index = sentences_index(sentences)
    records: list[dict[str, object]] = []
    for collection, detail, position in causes:
        if collection != "terms" or detail != "term_grounding_unmatched" or position is None:
            continue
        if not 0 <= position < len(previous_reply.terms):
            continue
        grounding = previous_reply.terms[position].grounding
        records.append(
            {
                "sentence_hash": grounding.sentence_hash,
                "span_id": grounding.span_id,
                "page": grounding.page,
                "origin": grounding.origin,
                "hash_known": grounding.sentence_hash in index,
            }
        )
    return records


def _public_detail(detail: str) -> str:
    """The detail code the model-facing repair document carries (V14v).

    The refusal and the debug records keep the literal relation sub-code; the repair prompt
    enumerates only the fifteen original codes, so a sub-code folds back to
    ``assertion_literal_unmatched`` here. Every other code passes through unchanged.
    """
    if detail in ONTOLOGY_LITERAL_SUBCODES:
        return "assertion_literal_unmatched"
    return detail


def ontology_repair_document(
    *,
    half: str,
    publication_id: str,
    values: Sequence[ExtractedValue],
    crops: Sequence[Crop],
    sentences: Sequence[Sentence],
    previous_reply: VocabularyReply,
    causes: Sequence[RefusalCause],
) -> str:
    """One half's repair pass user message: JSON, deterministic, a pass payload only (V14n).

    The document reuses its half's generation input -- the spine for terms, the spine, passages and
    the current terms for assertions -- and adds a ``repair`` block: the half's own previous list
    (mandatory: the model returns the complete half, so it must copy the good items), ``failing``
    (this half's causes, in deterministic order), ``cited`` (the failing items' sentences), and
    ``passages`` **only** for the coverage/anchor, literal-mismatch and grounding classes. This
    document is never persisted: no CAS object, no debug record, no artifact and no log carries it.
    """
    ordered = tuple(sorted(causes, key=_cause_order))
    repair: dict[str, object] = {
        "previous_reply": [
            item.model_dump(mode="json")
            for item in (previous_reply.terms if half == "terms" else previous_reply.assertions)
        ],
        "failing": [
            {
                "collection": collection,
                "index": index,
                "detail": _public_detail(detail),
                "item": _failing_item(previous_reply, collection, index),
            }
            for collection, detail, index in ordered
        ],
        "cited": _cited_payload(previous_reply, ordered, sentences),
    }
    if _needs_passages(ordered):
        repair["passages"] = _passages_payload(sentences)
    document: dict[str, object] = {
        "input": ONTOLOGY_INPUT_FORMAT if half == "terms" else ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
        "publication_id": publication_id,
        "spine": _spine_payload(values=values, crops=crops),
    }
    if half != "terms":
        # The assertions half repairs against the terms it must reference, so they ride the input.
        document["terms"] = [term.model_dump(mode="json") for term in previous_reply.terms]
    document["repair"] = repair
    return json.dumps(document, separators=(",", ":"))


def _merged_reply(
    terms: Sequence[ReplyTerm], assertions: Sequence[ReplyAssertion]
) -> VocabularyReply:
    """The merge (V14n): the two lists, nothing else, into the one closed reply contract.

    ``VocabularyReply.model_validate`` is where every cross-list validator runs -- exactly once,
    over both halves: ``reply_term_repeated``, ``reply_domain_unknown``, ``reply_object_term``,
    ``reply_type_kind``, ``reply_class_untyped``. A ``ValidationError`` here is the contract class.
    """
    return VocabularyReply.model_validate({"terms": list(terms), "assertions": list(assertions)})


def _half_for_collection(collection: str) -> str:
    """The half a merged failure cause belongs to (V14n): assertion and coverage -> assertions."""
    return "terms" if collection == "terms" else "assertions"


_MAX_REPAIRS_PER_HALF: Final = 2


def _next_repair_half(causes: Sequence[RefusalCause], repairs: Mapping[str, int]) -> str | None:
    """The next half to repair: the least-repaired half with a surviving cause (V14p).

    A half may repair again while a cause maps to it and it has repaired fewer than
    ``_MAX_REPAIRS_PER_HALF`` times. Among the halves that may still repair, the one with the
    fewest repairs wins, so each half gets its first repair before either gets a second and the
    order within a level is merged-validation order (``assertions`` before ``terms``). ``None``
    when no half may repair again, which refuses the run with its code and causes unchanged.
    """
    candidates: list[str] = []
    for collection, _detail, _index in causes:
        half = _half_for_collection(collection)
        if half not in candidates and repairs.get(half, 0) < _MAX_REPAIRS_PER_HALF:
            candidates.append(half)
    if not candidates:
        return None
    return min(candidates, key=lambda half: repairs.get(half, 0))


def _drop_dangling_assertions(
    terms: Sequence[ReplyTerm], assertions: Sequence[ReplyAssertion]
) -> list[ReplyAssertion]:
    """Drop the assertions a terms repair left pointing at a term it removed (V14n).

    A terms repair returns the complete terms half and may drop a term the assertions still
    reference; those assertions can no longer be built. Dropping them keeps the merged document
    internally consistent, so the next validation reports a grounding cause (a value term the
    assertions no longer cover) rather than a cross-list contract failure that has no repair path.
    """
    known = {term.id for term in terms}
    return [
        assertion
        for assertion in assertions
        if assertion.term in known
        and not (
            isinstance(assertion.object, ReplyTermObject) and assertion.object.term not in known
        )
    ]


def collect_ontology_causes(
    reply: VocabularyReply,
    *,
    publication_id: str,
    sentences: Sequence[Sentence],
    extraction: Extraction,
    crops: Sequence[Crop],
    result: ChatResult,
    unit_equivalences: Mapping[str, str] | None = None,
) -> tuple[RefusalCause, ...]:
    """A pure collect-mode validation pass: the sorted failure list, or ``()`` when it passes.

    This is the repair loop's second pass (V14h): no model call and no debug write. It reuses the
    one validator, so the list it returns is exactly the checks the first pass failed; a reply with
    no grounding failure (including a contract-level one) yields ``()`` and is not repaired.
    """
    try:
        build_vocabulary(
            reply,
            publication_id=publication_id,
            sentences=sentences,
            extraction=extraction,
            crops=crops,
            result=result,
            collect=True,
            unit_equivalences=unit_equivalences,
        )
    except OntologyRefused as refusal:
        return refusal.causes
    except ValidationError:
        return ()
    return ()


def build_vocabulary(
    reply: VocabularyReply,
    *,
    publication_id: str,
    sentences: Sequence[Sentence],
    extraction: Extraction,
    crops: Sequence[Crop],
    result: ChatResult,
    collect: bool = False,
    unit_equivalences: Mapping[str, str] | None = None,
) -> PaperVocabulary:
    """Validate the untrusted reply into the closed ``martes.paper_vocabulary/1`` vocabulary.

    Every failure raises :class:`OntologyRefused`; the caller writes nothing. ``collect`` is the
    repair loop's explicit second-pass switch: ``True`` aggregates every failing check and never
    writes the debug record (a pure validation pass), while the default keeps the production path
    fail-fast and only collects under the opt-in debug sink (V14b). It never flips production to
    always-collect: with ``collect=False`` and no sink, the first failure raises exactly as before.
    """
    index = sentences_index(sentences)
    asserted = {item.value_id: item for item in asserted_items(extraction)}
    crop_ids = {crop.crop_id for crop in crops}
    term_ids = {
        term.id: term_id_for(term.kind, term.canonical_label, term.canonical_surface_forms)
        for term in reply.terms
    }
    # Opt-in diagnosis (V14b): a collector under the debug env, or when the repair loop asks for a
    # pure collect pass. With ``collector is None`` every ``_fail`` raises exactly as before, so the
    # production path is byte-identical; with a collector the failing checks are aggregated.
    debug_path = ontology_debug_path()
    collector: list[RefusalCause] | None = [] if (collect or debug_path is not None) else None
    if len(set(term_ids.values())) != len(term_ids):
        # Two reply terms with one linguistic identity are one term; the record would carry a
        # repeated id and cannot be written.
        _fail(collector, "terms", "term_identity_duplicate", None)
    unit_spellings = _spine_units(asserted.values())
    equivalences: Mapping[str, str] = unit_equivalences or {}
    asserted_ids = set(asserted)
    terms: list[VocabularyTerm] = []
    term_reply_indices: list[int] = []
    for position, term in enumerate(reply.terms):
        built_term = _build_term(
            term,
            index=position,
            term_ids=term_ids,
            sentences=index,
            asserted=asserted,
            unit_spellings=unit_spellings,
            unit_equivalences=equivalences,
            collector=collector,
        )
        if built_term is not None:
            terms.append(built_term)
            term_reply_indices.append(position)
    assertions: list[Assertion] = []
    for position, assertion in enumerate(reply.assertions):
        built_assertion = _build_assertion(
            assertion,
            index=position,
            term_ids=term_ids,
            sentences=index,
            asserted_ids=asserted_ids,
            crop_ids=crop_ids,
            publication_id=publication_id,
            unit_equivalences=equivalences,
            collector=collector,
        )
        if built_assertion is not None:
            assertions.append(built_assertion)
    uncovered_kinds = _validate_coverage(
        terms, assertions, collector=collector, reply_indices=term_reply_indices
    )
    if collector:
        # The debug path folds every failing check into one JSON line and one refusal. The
        # persisted code stays the default; the detail lives on the exception and the opt-in sink.
        # A pure collect pass (``collect=True``) never writes the record: it exists only to hand the
        # repair loop a deterministic failure list, so the sink and the persisted bytes are as they
        # were before the repair loop was added.
        histogram = _histogram(collector)
        first_collection, first_detail, first_index = collector[0]
        # Coverage diagnosis (V14d): the closed ``kind`` of every ``term_not_covered`` term,
        # keyed by its reply index as a string. Only ``kind`` values and indices, never text.
        kinds = {str(index): kind for index, kind in sorted(uncovered_kinds.items())}
        detail_counts = {
            "terms": len(reply.terms),
            "assertions": len(reply.assertions),
            "sentences": len(sentences),
            "asserted_values": len(asserted),
            "crops": len(crops),
        }
        causes = tuple(sorted(collector, key=_cause_order))
        if not collect:
            record_ontology_refusal(
                debug_path,
                publication_id=publication_id,
                detail=first_detail,
                collection=first_collection,
                index=first_index,
                histogram=histogram,
                counts=detail_counts,
                kinds=kinds,
            )
        raise OntologyRefused(
            detail=first_detail,
            collection=first_collection,
            index=first_index,
            histogram=histogram,
            counts=detail_counts,
            kinds=kinds,
            causes=causes,
        )
    counts = counts_for(terms)
    coverage = coverage_for(terms, len(assertions))
    provenance = VocabularyProvenance(
        prompt_id=result.prompt_id,
        prompt_version=result.prompt_version,
        prompt_sha256=result.prompt_sha256,
        model_tag=result.model_tag,
        model_digest=_model_digest(result.model_tag),
    )
    content_digest = _content_digest(
        publication_id=publication_id, provenance=provenance, terms=terms
    )
    return PaperVocabulary(
        document_kind="vocabulary",
        publication_id=publication_id,
        vocabulary_version=VOCABULARY_VERSION,
        base_content_digest=None,
        terms=terms,
        assertions=assertions,
        counts=counts,
        coverage=coverage,
        refused_by_reason={},
        provenance=provenance,
        content_digest=content_digest,
    )


def _contract_refusal(
    *,
    publication_id: str,
    term_count: int,
    assertion_count: int,
    sentences: Sequence[Sentence],
    asserted: Sequence[ExtractedValue],
    crops: Sequence[Crop],
) -> OntologyRefused:
    """The ``ValidationError`` wrap's refusal: record the closed detail, return the error to raise.

    The detail here is set-level (``collection="contract"``, no index). ``record_ontology_refusal``
    is a no-op when the debug variable is unset, so the production path only gains an unpersisted
    attribute on the exception it already raised. V14n: a merged cross-list failure (and the closed
    record's own ``ValidationError``) is this class, and it is never repaired -- no reply can be
    addressed by a cause list the model could act on (C1).
    """
    detail = "vocabulary_contract_invalid"
    histogram: dict[str, list[int]] = {detail: []}
    detail_counts = {
        "terms": term_count,
        "assertions": assertion_count,
        "sentences": len(sentences),
        "asserted_values": len(asserted),
        "crops": len(crops),
    }
    record_ontology_refusal(
        ontology_debug_path(),
        publication_id=publication_id,
        detail=detail,
        collection="contract",
        index=None,
        histogram=histogram,
        counts=detail_counts,
    )
    return OntologyRefused(
        detail=detail,
        collection="contract",
        index=None,
        histogram=histogram,
        counts=detail_counts,
    )


def _grounded(grounding: Grounding, index: Mapping[str, Sequence[Sentence]]) -> Sentence | None:
    """The sentence the grounding cites, or ``None`` when its hash/span/page/origin disagree."""
    for sentence in index.get(grounding.sentence_hash, ()):
        if (
            sentence.span_id == grounding.span_id
            and sentence.page == grounding.page
            and sentence.origin == grounding.origin
        ):
            return sentence
    return None


def _spine_units(values: Iterable[ExtractedValue]) -> set[str]:
    """The canonical unit spellings the asserted values and their typed conditions carry."""
    units: set[str] = set()
    for item in values:
        units.add(canonical_term_text(item.unit))
        for condition in item.conditions:
            if condition.unit is not None:
                units.add(canonical_term_text(condition.unit))
    return units


def _fail(
    collector: list[RefusalCause] | None, collection: str, detail: str, index: int | None
) -> None:
    """Record one refusal cause: raise on the production path, collect on the debug path.

    With ``collector is None`` this raises the same default :class:`OntologyRefused` the stage has
    always raised, so the production path is unchanged. With a collector it appends the cause and
    returns, letting the caller drop the failed item and keep diagnosing the rest.
    """
    if collector is None:
        raise OntologyRefused()
    collector.append((collection, detail, index))


def _histogram(causes: Sequence[RefusalCause]) -> dict[str, list[int]]:
    """Closed ``detail`` code -> sorted, de-duplicated reply indices (empty for set-level codes)."""
    indices: dict[str, set[int]] = {}
    for _collection, detail, index in causes:
        bucket = indices.setdefault(detail, set())
        if index is not None:
            bucket.add(index)
    return {detail: sorted(bucket) for detail, bucket in sorted(indices.items())}


def _build_term(
    term: ReplyTerm,
    *,
    index: int,
    term_ids: Mapping[str, str],
    sentences: Mapping[str, Sequence[Sentence]],
    asserted: Mapping[str, ExtractedValue],
    unit_spellings: set[str],
    unit_equivalences: Mapping[str, str],
    collector: list[RefusalCause] | None,
) -> VocabularyTerm | None:
    sentence = _grounded(term.grounding, sentences)
    if sentence is None:
        _fail(collector, "terms", "term_grounding_unmatched", index)
        return None
    text = canonical_term_text(sentence.text)
    if not any(canonical_term_text(form) in text for form in term.canonical_surface_forms):
        _fail(collector, "terms", "term_surface_form_unmatched", index)
        return None
    anchor = term.spine_anchor
    if anchor is not None:
        item = asserted.get(anchor.value_id)
        if item is None or not 0 <= anchor.condition_index < len(item.conditions):
            _fail(collector, "terms", "term_anchor_unresolved", index)
            return None
    if term.kind == "unit" and not any(
        canonical_term_text(form) in unit_spellings
        or any(units_equivalent(form, spine, unit_equivalences) for spine in unit_spellings)
        for form in term.canonical_surface_forms
    ):
        _fail(collector, "terms", "term_unit_not_in_spine", index)
        return None
    domain = None
    if term.domain_class is not None:
        domain = term_ids.get(term.domain_class)
        if domain is None:
            _fail(collector, "terms", "term_domain_class_unresolved", index)
            return None
    return VocabularyTerm(
        term_id=term_ids[term.id],
        kind=term.kind,
        applies_to=term.applies_to,
        canonical_label=term.canonical_label,
        canonical_surface_forms=sorted(term.canonical_surface_forms),
        definition=term.definition,
        grounding=term.grounding,
        domain_class_term_id=domain,
        spine_anchor=anchor,
    )


def _build_assertion(
    assertion: ReplyAssertion,
    *,
    index: int,
    term_ids: Mapping[str, str],
    sentences: Mapping[str, Sequence[Sentence]],
    asserted_ids: set[str],
    crop_ids: set[str],
    publication_id: str,
    unit_equivalences: Mapping[str, str],
    collector: list[RefusalCause] | None,
) -> Assertion | None:
    term_id = term_ids.get(assertion.term)
    if term_id is None:
        _fail(collector, "assertions", "assertion_term_unresolved", index)
        return None
    sentence = _grounded(assertion.evidence, sentences)
    if sentence is None:
        _fail(collector, "assertions", "assertion_evidence_unmatched", index)
        return None
    if not _spine_present(
        assertion.subject,
        asserted_ids=asserted_ids,
        crop_ids=crop_ids,
        publication_id=publication_id,
    ):
        _fail(collector, "assertions", "assertion_subject_unresolved", index)
        return None
    object_ok, obj = _assertion_object(
        assertion.object,
        index=index,
        term_ids=term_ids,
        sentence=sentence,
        asserted_ids=asserted_ids,
        crop_ids=crop_ids,
        publication_id=publication_id,
        unit_equivalences=unit_equivalences,
        collector=collector,
    )
    if not object_ok:
        return None
    return Assertion(
        assertion_id=assertion_id_for(publication_id, assertion.subject, term_id, obj),
        triple=assertion.triple,
        subject=assertion.subject,
        term_id=term_id,
        object=obj,
        evidence=assertion.evidence,
    )


def _without_whitespace(text: str) -> str:
    """The text with every whitespace character removed (the literal-grounding fallback fold)."""
    return "".join(text.split())


def _canonical_tokens(text: str) -> tuple[str, ...]:
    """The tokens of a canonical fold: split on the single spaces ``canonical_term_text`` leaves.

    Literal grounding is a token-run test, never a raw substring test, so ``50 mAh/g`` cannot be
    read out of the middle of a stated ``150 mAh/g``.
    """
    return tuple(text.split())


# Punctuation that may hang off a cited sentence's token without being part of the stated value.
# The two edges are deliberately asymmetric: only a closing bracket/quote or sentence punctuation
# may *trail* a token, and only an opening bracket/quote may *lead* one. Every mark that can carry
# value is excluded from both edges -- ``<`` and ``>`` (inequality), ``–``, ``—``, ``-`` and ``+``
# (sign), a leading ``.`` (``.5`` states 0.5), ``/`` (``mAh/g``), ``%`` (``99%``) and ``,``
# (``1,000``) stay whole -- so stripping can never turn a qualified, signed or differently-scaled
# value into the plain one (V14f; D2).
_SENTENCE_TRAILING_PUNCTUATION: Final = ")]}\"'”’.,;:!?"
_SENTENCE_LEADING_PUNCTUATION: Final = "([{\"'“‘"

# A bare relational operator standing as its own sentence token qualifies the run that follows it
# (``capacity > 150 mAh/g`` states an inequality, not the plain value). No strip can remove this one
# -- the operator is a separate token -- so the run matcher refuses a run that begins right after
# one. A bare dash is left out: standing alone it is prose punctuation, and an attached sign
# (``–150``) is already refused because it is never stripped.
_VALUE_QUALIFIER_TOKENS: Final = frozenset({"<", ">", "≤", "≥", "±"})


def _sentence_tokens(text: str) -> tuple[str, ...]:
    """``_canonical_tokens`` of a cited sentence, with only edge punctuation off each token.

    The strip is asymmetric and value-preserving, and a token that strips to empty is kept rather
    than dropped, so an emptied token can never shift a run into alignment (V14f).
    """
    return tuple(
        raw.rstrip(_SENTENCE_TRAILING_PUNCTUATION).lstrip(_SENTENCE_LEADING_PUNCTUATION)
        for raw in _canonical_tokens(text)
    )


def _run_is_unqualified(tokens: tuple[str, ...], start: int) -> bool:
    """Whether the run starting at ``start`` is not immediately preceded by a value qualifier."""
    return start == 0 or tokens[start - 1] not in _VALUE_QUALIFIER_TOKENS


def _literal_is_a_stated_token_run(
    literal: str, sentence: str, unit_equivalences: Mapping[str, str] | None = None
) -> bool:
    """Whether the literal's canonical tokens equal a contiguous run of the sentence's tokens.

    Both arguments are already canonical folds. Token equality is exact, so a literal spelled as the
    sentence states it passes, while ``50 mAh/g`` (the digits sit inside ``150``) and ``150mAh/g``
    (one token, not two) do not, and neither does a run immediately preceded by a bare ``<``/``>``
    (``capacity > 150 mAh/g`` states an inequality). Production grounding is this test alone;
    the second test below is the same grounding read through the profile's one unit fold.

    When a profile's ``unit_surface_equivalents`` are supplied, a second test admits a literal whose
    numeric prefix matches a run exactly and whose unit agrees under the shared unit fold
    (:func:`martes.extraction.normalise.units_equivalent`). ``150 mAh/g`` is then stated by
    ``150 mAh g-1``, while a genuinely different unit (``150 gram``) still refuses. The numeric
    prefix is compared token-for-token, so the value guards above are unchanged.
    """
    literal_tokens = _canonical_tokens(literal)
    if not literal_tokens:
        return False
    sentence_tokens = _sentence_tokens(sentence)
    width = len(literal_tokens)
    stated = any(
        sentence_tokens[start : start + width] == literal_tokens
        and _run_is_unqualified(sentence_tokens, start)
        for start in range(len(sentence_tokens) - width + 1)
    )
    if stated:
        return True
    if not unit_equivalences:
        return False
    return _literal_is_an_equivalent_unit_run(literal_tokens, sentence_tokens, unit_equivalences)


def _numeric_prefix_width(tokens: tuple[str, ...]) -> int:
    """The number of leading plain-numeric tokens in ``tokens``."""
    width = 0
    for token in tokens:
        if not _is_numeric_token(token):
            break
        width += 1
    return width


def _literal_is_an_equivalent_unit_run(
    literal_tokens: tuple[str, ...],
    sentence_tokens: tuple[str, ...],
    unit_equivalences: Mapping[str, str],
) -> bool:
    """Whether a literal's value and equivalently-spelled unit form a stated run.

    The literal must carry a numeric prefix and a trailing unit. At each sentence position whose
    numeric prefix equals the literal's exactly, the tokens after the value are joined into unit
    phrases of increasing width and compared to the literal's unit through the shared fold. A
    window is only read where the run is unqualified, so an inequality still refuses.
    """
    width = _numeric_prefix_width(literal_tokens)
    if width == 0 or width == len(literal_tokens):
        return False
    literal_unit = " ".join(literal_tokens[width:])
    for start in range(len(sentence_tokens) - width + 1):
        if sentence_tokens[start : start + width] != literal_tokens[:width]:
            continue
        if not _run_is_unqualified(sentence_tokens, start):
            continue
        unit_start = start + width
        for end in range(unit_start + 1, len(sentence_tokens) + 1):
            if units_equivalent(
                literal_unit, " ".join(sentence_tokens[unit_start:end]), unit_equivalences
            ):
                return True
    return False


def _literal_differs_only_by_whitespace(literal: str, sentence: str) -> bool:
    """Whether a literal is a cited token run spelled with different whitespace.

    Consulted only after production refuses. The literal's whitespace-free form must equal the
    whitespace-free concatenation of a *contiguous token run* of the sentence, so a different value
    whose digits happen to sit inside a longer token (``50mAh/g`` against ``150 mAh/g``) is not
    whitespace-only -- it is unmatched (V14e) -- and neither is a run qualified by a bare
    ``<``/``>`` (V14f).
    """
    stripped = _without_whitespace(literal)
    if not stripped:
        return False
    tokens = _sentence_tokens(sentence)
    for start in range(len(tokens)):
        acc = tokens[start]
        if acc == stripped and _run_is_unqualified(tokens, start):
            return True
        for token in tokens[start + 1 :]:
            acc += token
            if acc == stripped and _run_is_unqualified(tokens, start):
                return True
            if len(acc) >= len(stripped):
                break
    return False


# A leading sign or dash on a numeric token: the fold keeps it, so a literal without it states a
# different value and the sentence's sign is the only difference (V14v).
_SIGN_CHARACTERS: Final = "+-–—−"
_DIGITS: Final = "0123456789"


def _is_numeric_token(token: str) -> bool:
    """Whether a token is a plain decimal number: an optional sign, digits, an optional fraction."""
    body = token[1:] if token[:1] in _SIGN_CHARACTERS else token
    whole, dot, fraction = body.partition(".")
    if not whole or any(char not in _DIGITS for char in whole):
        return False
    if dot and (not fraction or any(char not in _DIGITS for char in fraction)):
        return False
    return True


def _decimal_places(token: str) -> int:
    """The digits after a numeric token's decimal point (0 when it carries none)."""
    _whole, dot, fraction = token.partition(".")
    return len(fraction) if dot else 0


def _numeric_rounding(left: str, right: str) -> bool:
    """Whether two distinct numeric tokens differ only by rounding to the coarser precision."""
    if left == right or not (_is_numeric_token(left) and _is_numeric_token(right)):
        return False
    precise, coarse = (
        (left, right) if _decimal_places(left) > _decimal_places(right) else (right, left)
    )
    if _decimal_places(precise) == _decimal_places(coarse):
        return False
    return round(float(precise), _decimal_places(coarse)) == float(coarse)


def _sign_or_dash(left: str, right: str) -> bool:
    """Whether one token carries a leading sign or dash the other does not, and nothing else."""
    if not left or not right or left == right:
        return False
    if left[0] in _SIGN_CHARACTERS and right[0] not in _SIGN_CHARACTERS:
        return left[1:] == right
    if right[0] in _SIGN_CHARACTERS and left[0] not in _SIGN_CHARACTERS:
        return right[1:] == left
    return False


def _value_inside_token(left: str, right: str) -> bool:
    """Whether the shorter token is a numeric value inside the longer one (``50`` in ``150``)."""
    if not left or not right or left == right:
        return False
    shorter, longer = (left, right) if len(left) < len(right) else (right, left)
    return shorter in longer and _is_numeric_token(shorter)


def _token_relation(literal_token: str, sentence_token: str) -> str:
    """The single relation one differing token pair admits, or ``""`` when none does (V14v)."""
    if _sign_or_dash(literal_token, sentence_token):
        return "assertion_literal_sign_or_dash"
    if _numeric_rounding(literal_token, sentence_token):
        return "assertion_literal_numeric_rounding"
    if _value_inside_token(literal_token, sentence_token):
        return "assertion_literal_value_inside_token"
    if (
        literal_token
        and sentence_token
        and not (_is_numeric_token(literal_token) or _is_numeric_token(sentence_token))
    ):
        return "assertion_literal_unit_variant"
    return ""


def _window_relation(literal_tokens: tuple[str, ...], window: tuple[str, ...]) -> str:
    """The single relation a same-width sentence window admits, or ``""`` when none does (V14v).

    A unit variant needs at least one stated token to agree: two unrelated non-numeric tokens are
    not a spelling difference, so a window that shares nothing with the literal is never one.
    """
    differing = [
        _token_relation(left, right)
        for left, right in zip(literal_tokens, window, strict=True)
        if left != right
    ]
    relations = set(differing)
    if not relations or "" in relations or len(relations) != 1:
        return ""
    code = next(iter(relations))
    if code == "assertion_literal_unit_variant" and len(differing) == len(literal_tokens):
        return ""
    return code


def _literal_relation_code(literal: str, sentence: str) -> str:
    """Classify a refused literal against its cited sentence into one closed relation code (V14v).

    A pure function of the two already-canonical strings, consulted only from the branch that has
    already refused the literal, so it never decides accept or reject. It returns one member of
    :data:`ONTOLOGY_LITERAL_SUBCODES`: the relation the fold's documented reach covers, or the
    explicit residual ``assertion_literal_no_overlap`` when no single enumerated relation reaches
    the pair. No reply, passage, model or environment is read.
    """
    literal_tokens = _canonical_tokens(literal)
    sentence_tokens = _sentence_tokens(sentence)
    width = len(literal_tokens)
    if width == 0 or width > len(sentence_tokens):
        return "assertion_literal_no_overlap"
    stripped = _without_whitespace(literal)
    unfolded = tuple(
        token.rstrip(_SENTENCE_TRAILING_PUNCTUATION).lstrip(_SENTENCE_LEADING_PUNCTUATION)
        for token in literal_tokens
    )
    windows = [
        sentence_tokens[start : start + width] for start in range(len(sentence_tokens) - width + 1)
    ]
    # A whole-window relation outranks any per-token one, wherever it sits in the sentence. A
    # span join is a run of a *different* width, so it is scanned independently of ``windows``.
    for start in range(len(sentence_tokens)):
        joined = ""
        for end in range(start, len(sentence_tokens)):
            joined += sentence_tokens[end]
            if joined == stripped and sentence_tokens[start : end + 1] != literal_tokens:
                # The whitespace-free form matches a stated run but the token boundaries differ.
                return "assertion_literal_span_join"
            if len(joined) > len(stripped):
                break
    for window in windows:
        if window != literal_tokens and window == unfolded:
            # The only difference is closing/opening punctuation left on a literal token.
            return "assertion_literal_punctuation_unfolded"
    for window in windows:
        if window == literal_tokens:
            # A stated run; its refusal is a qualification, not this helper's call.
            continue
        code = _window_relation(literal_tokens, window)
        if code:
            return code
    return "assertion_literal_no_overlap"


def _assertion_object(
    obj: ReplyObject | None,
    *,
    index: int,
    term_ids: Mapping[str, str],
    sentence: Sentence,
    asserted_ids: set[str],
    crop_ids: set[str],
    publication_id: str,
    unit_equivalences: Mapping[str, str],
    collector: list[RefusalCause] | None,
) -> tuple[bool, AssertionObject | None]:
    """Resolve one assertion object; ``(False, None)`` marks a collected (or raised) refusal."""
    if obj is None:
        return True, None
    if isinstance(obj, LiteralObject):
        literal = canonical_term_text(obj.text)
        sentence_text = canonical_term_text(sentence.text)
        if not _literal_is_a_stated_token_run(literal, sentence_text, unit_equivalences):
            # Distinguish "present but spelled with different whitespace" from "absent" (V14d);
            # an absent one records the closed relation code for the trace (V14v). The decision
            # is made above, so the code never changes accept or reject.
            detail = (
                "assertion_literal_whitespace_only"
                if _literal_differs_only_by_whitespace(literal, sentence_text)
                else _literal_relation_code(literal, sentence_text)
            )
            _fail(collector, "assertions", detail, index)
            return False, None
        return True, obj
    if isinstance(obj, ReplyTermObject):
        target = term_ids.get(obj.term)
        if target is None:
            _fail(collector, "assertions", "assertion_term_object_unresolved", index)
            return False, None
        return True, TermObject(type="term", term_id=target)
    # The remaining union member is a spine node.
    if not _spine_present(
        obj, asserted_ids=asserted_ids, crop_ids=crop_ids, publication_id=publication_id
    ):
        _fail(collector, "assertions", "assertion_object_unresolved", index)
        return False, None
    return True, obj


def _spine_present(
    node: AssertionSubject | SpineObject,
    *,
    asserted_ids: set[str],
    crop_ids: set[str],
    publication_id: str,
) -> bool:
    """Whether a subject/object names a core node this run writes (never an IRI, never claim)."""
    if node.kind == "publication":
        return node.id == publication_id
    if node.kind == "value":
        return node.id in asserted_ids
    if node.kind == "crop":
        return node.id in crop_ids
    return False


def _validate_coverage(
    terms: Sequence[VocabularyTerm],
    assertions: Sequence[Assertion],
    *,
    collector: list[RefusalCause] | None = None,
    reply_indices: Sequence[int] | None = None,
) -> dict[int, str]:
    """A term the paper uses on values must be instantiated in this document.

    ``claim`` terms are grounded in the ``claim_assertions`` document ``claimify`` appends;
    ``both`` may be grounded in either, so this document alone cannot refuse it.

    ``reply_indices`` maps each built term back to its 0-based position in ``reply.terms`` so a
    collected cause names the reply index even when earlier terms were dropped (debug path only).

    Returns the closed ``kind`` of every uncovered term keyed by its reply index (empty on the
    production path, where the first uncovered term raises instead). Only the term's closed ``kind``
    is returned — never its label or a surface form (V14d).
    """
    covered = {assertion.term_id for assertion in assertions}
    uncovered_kinds: dict[int, str] = {}
    for position, term in enumerate(terms):
        if term.applies_to == "value" and term.term_id not in covered:
            index = position if reply_indices is None else reply_indices[position]
            _fail(collector, "coverage", "term_not_covered", index)
            # Reached only on the debug path (``_fail`` raises when ``collector is None``).
            uncovered_kinds[index] = term.kind
    return uncovered_kinds


def _content_digest(
    *, publication_id: str, provenance: VocabularyProvenance, terms: Sequence[VocabularyTerm]
) -> str:
    """The design's exact digest inputs: ids, provenance and terms by term id."""
    payload = {
        "contract_id": PaperVocabulary.contract_id,
        "publication_id": publication_id,
        "vocabulary_version": VOCABULARY_VERSION,
        "provenance": provenance.model_dump(mode="json"),
        "terms": [
            term.model_dump(mode="json") for term in sorted(terms, key=lambda item: item.term_id)
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _model_digest(model_tag: str) -> str:
    """The recorded digest of the model identity actually used.

    Remote roles carry no configured digest pin (only local roles do), and ``ChatResult`` has
    no digest field, so the record derives a stable digest from the returned tag rather than
    inventing one. The tag itself is already recorded in ``model_tag``.
    """
    return hashlib.sha256(b"model:" + model_tag.encode("utf-8")).hexdigest()
