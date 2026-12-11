"""The ``extract`` stage: typed values, their provenance, nothing persisted unproven (S11).

The stage implements the S27 seam (``martes.orchestrate.stage.Stage``): a ``martes.publish/1``
row in, one ``martes.stage/1`` row out. It does its work and hands the result on; it neither
advances the publication row nor writes another stage's state — the wire pass (S28) records the
row and sends the extraction to the graph stage through the sink:

* read the canonical body and the ``martes.parse/1`` sidecar from CAS (their hashes come from the
  publication row), pair them (``martes.extraction.passages``), and build the prompt's one input
  document;
* call the ``extract`` role through ``martes.agents.ingestion`` (the verified ingestion call site)
  for the **compact reply** ``martes.extraction_reply/1``: the model states content only and
  points at a sentence by its stage-global short id (``s1..sN``), never at a ``value_id``, a
  ``span_id``, a quote, a source block or the prompt triple;
* map each reply item onto ``martes.extraction/2``: resolve ``sentence_id`` to exactly one
  sentence (an unknown or out-of-list id refuses), take ``quote`` and
  ``source.{page, section, sentence_hash, origin, span_id}`` from that sentence, and derive
  ``value_id``, the material key/entity, ``disposition``, ``conflict_group_id`` and the prompt
  triple from code's own sources (``_code_owned``/``_value_id``; ``martes.entity.key``);
* run the provenance limbs (``martes.extraction.provenance``) and drop every failure with its
  reason code, then resolve ``duplicate``/``disputed`` within the publication
  (``martes.extraction.conflicts``);
* write one review row per drop and per conflict group (``martes.state.review_schema``) and deliver
  the validated ``martes.extraction/2`` record to the sink.

**Closed drops, never exceptions.** A resolved sentence longer than the record's ``quote`` bound
(1,000 characters) is a drop carrying its own reason code (``quote_too_long``) into the drop
histogram — never an uncaught validation error and never a silent drop. A ``sentence_id`` the
input document does not number is the resolver's refusal under ``sentence_hash_unresolved``.

**A refusal is a row, not an exception.** A typed-output failure, an unusable input or a drop on
every limb returns a ``failed`` row with its closed reason code. Only a missing or mismatched pass
is left to propagate: that is a run-level failure (``DocumentPassRefused``), not a stage bound. So
are the dependency and spend errors the chat path raises; swallowing them here would lose exit 3
and 7.

**The pass.** The seam carries no pass, so the stage reads the run's pass from the call context
(``martes.egress.current_pass``) and requires the run's admitted pass for this row — a ``GatePass``
for a DOI row, a ``DocumentPass`` for a document row (``admitted_pass_for_row``). The wire pass
enters ``pass_scope(admitted)`` around the stage machine; a stage run outside a pass, or with a
pass of the wrong kind, fails closed rather than calling the provider without one.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from martes.agents.ingestion import EXTRACT_ROLE, IngestionChat, chat_ingestion
from martes.contracts import ContractInvalid, ExtractionReply
from martes.contracts.extraction import ExtractedValue, Extraction, SourceSpan
from martes.contracts.extraction_reply import ReplyItem
from martes.contracts.inbox_job import InboxJob
from martes.contracts.parse import Parse
from martes.contracts.publish import Publication
from martes.contracts.stage import STAGE_ORDER
from martes.contracts.stage import Stage as StageRow
from martes.egress import current_pass
from martes.entity.key import ResolvedMaterial, resolve_mention
from martes.evidence import CasCorrupt
from martes.evidence.cas import ContentStore
from martes.extraction.conflicts import label_material_identity, resolve_conflicts
from martes.extraction.debug import extraction_debug_path, record_item_disposition
from martes.extraction.errors import ExtractionError
from martes.extraction.normalise import conditions_stated, material_stated
from martes.extraction.passages import (
    Sentence,
    extraction_document,
    in_scope,
    passages,
    read_sentences,
    sentence_ids,
)
from martes.extraction.profile import M3Profile
from martes.extraction.provenance import (
    CROSSED_REASON,
    check_item,
    crossed_value_ids,
    sentences_index,
)
from martes.extraction.table import (
    NO_SCOPE,
    TableGeometry,
    TableScope,
    derive_table_geometry,
    resolve_table_scope,
)
from martes.llm import (
    ChatResult,
    DocumentPass,
    DocumentPassRefused,
    GatePass,
    OaEgressRefused,
    TypedOutputFailed,
)
from martes.llm.gate import admitted_pass_for_row
from martes.obs.counters import m3_counter
from martes.state.database import Database
from martes.state.inbox_schema import read_inbox_job
from martes.state.review_schema import ReviewRow, make_review_row, write_review

__all__ = [
    "EXTRACTION_PROMPT_ID",
    "ExtractionOutcome",
    "ExtractionSink",
    "ExtractionStage",
    "InMemoryExtractionSink",
]

EXTRACTION_PROMPT_ID = "martes.prompt.extraction"

# Ruling 2: a condition the reply supplies but the sentence does not state is a refused value,
# never a persisted one. The code names the drop the same way the provenance limbs do.
CONDITION_REASON = "condition_not_in_sentence"

# The record's ``quote`` is the ``Sentence`` type's 1,000-character bound. A resolved sentence over
# it cannot be a quote, so the value is dropped with its own closed reason (a review ruling).
MAX_QUOTE_CHARS = 1000
QUOTE_TOO_LONG_REASON = "quote_too_long"

Clock = Callable[[], float]


@dataclass(frozen=True)
class ExtractionOutcome:
    """One stage run's result: the validated record, its review rows and its labels."""

    publication_id: str
    extraction: Extraction
    review_rows: tuple[ReviewRow, ...]
    dropped: tuple[tuple[str, str], ...]  # (reason code, value id), never a value
    attestation_grade: tuple[str, ...]  # property ids whose surface limb is attestation-grade


@dataclass
class _ItemRecord:
    """One reply item's text-free carrier line; ``disposition`` is filled when it is final."""

    publication_id: str
    value_id: str
    property_id: str
    span_id: str
    sentence_hash: str
    disposition: str | None
    column_header_sentence_hash: str | None
    row_label_sentence_hash: str | None
    header_code: str | None
    row_code: str | None


class ExtractionSink(Protocol):
    """Where the extraction goes after the stage: the wire pass wires it to the graph stage."""

    def deliver(self, outcome: ExtractionOutcome) -> None: ...


class InMemoryExtractionSink:
    """The default sink: keeps the outcomes in run order."""

    def __init__(self) -> None:
        self._outcomes: list[ExtractionOutcome] = []

    @property
    def outcomes(self) -> tuple[ExtractionOutcome, ...]:
        return tuple(self._outcomes)

    @property
    def latest(self) -> ExtractionOutcome:
        if not self._outcomes:
            raise LookupError("no extraction has been delivered")
        return self._outcomes[-1]

    def deliver(self, outcome: ExtractionOutcome) -> None:
        self._outcomes.append(outcome)


class ExtractionStage:
    """The ``extract`` stage over the S27 seam."""

    def __init__(
        self,
        *,
        chat: IngestionChat,
        database: Database,
        store: ContentStore,
        profile: M3Profile | None = None,
        sink: ExtractionSink | None = None,
        clock: Clock = time.monotonic,
    ) -> None:
        self._chat = chat
        self._database = database
        self._store = store
        self._profile = M3Profile.from_package() if profile is None else profile
        self._sink: ExtractionSink = InMemoryExtractionSink() if sink is None else sink
        self._clock = clock

    async def run(self, context: Publication) -> StageRow:
        started = self._clock()
        try:
            outcome = await self.extract(context)
        except OaEgressRefused:
            return self._row(context, started, state="failed", reason_code="egress_refused")
        except ExtractionError as refusal:
            return self._row(context, started, state="failed", reason_code=refusal.reason_code)
        except TypedOutputFailed as failure:
            m3_counter("extract_typed_output_failed_count").add()
            return self._row(context, started, state="failed", reason_code=failure.reason_code)
        self._write_reviews(outcome)
        self._sink.deliver(outcome)
        return self._row(context, started, state="ok", reason_code=None)

    async def extract(self, context: Publication) -> ExtractionOutcome:
        """Do the stage's work; raise a refusal rather than return a half-made record."""
        granted = self._gate_pass(context)
        body, sidecar = self._inputs(context)
        sentences = read_sentences(body, sidecar)
        # Derive the table geometry once over the **full** paired list (before in-scope filtering)
        # so a header that fell outside the scoped passages is still geometrically available.
        table_geometry = derive_table_geometry(sentences, sidecar)
        scoped = in_scope(passages(sentences), self._profile)
        document = extraction_document(
            self._profile,
            publication_id=context.publication_id,
            grouped=scoped,
        )
        numbered = sentence_ids(scoped)
        result = await chat_ingestion(
            self._chat,
            role=EXTRACT_ROLE,
            prompt_id=EXTRACTION_PROMPT_ID,
            granted=granted.carrying(document),
            row=self._inbox_row(context),
        )
        raw = result.output
        if not isinstance(raw, ExtractionReply):
            raise TypedOutputFailed("extraction", "typed_output_wrong_contract")
        return self._reconcile(
            raw,
            context=context,
            result=result,
            numbered=numbered,
            table_geometry=table_geometry,
        )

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
        row = read_inbox_job(self._database, context.inbox_job_id)
        if row is None:
            raise OaEgressRefused("oa_row_absent")
        return row

    def _inputs(self, context: Publication) -> tuple[bytes, Parse]:
        if context.markdown_sha256 is None:
            raise ExtractionError("markdown_unavailable")
        if context.parse_sha256 is None:
            raise ExtractionError("parse_unavailable")
        try:
            body = self._store.get(context.markdown_sha256)
            sidecar = Parse.from_untrusted_json(self._store.get(context.parse_sha256))
        except KeyError:
            raise ExtractionError("source_object_absent") from None
        except (ContractInvalid, CasCorrupt):
            raise ExtractionError("parse_invalid") from None
        return body, sidecar

    def _reconcile(
        self,
        reply: ExtractionReply,
        *,
        context: Publication,
        result: ChatResult,
        numbered: Mapping[str, Sentence],
        table_geometry: Mapping[str, TableGeometry] | None = None,
    ) -> ExtractionOutcome:
        """Map each reply item onto the record; the provenance limbs run once, globally."""
        debug_path = extraction_debug_path()
        by_hash = sentences_index(list(numbered.values()))
        seen: dict[tuple[str, str], int] = {}
        checked: list[tuple[ExtractedValue, Sentence, bool]] = []
        dropped: list[tuple[str, str, str]] = []  # (reason, property id, value id)
        attestation: set[str] = set()
        records: list[_ItemRecord] = []
        for item in reply.items:
            sentence = _resolve(item.sentence_id, numbered)
            key = (sentence.sentence_hash, item.property_id)
            index = seen.get(key, 0)
            seen[key] = index + 1
            value_id = _value_id(
                context.publication_id, item.property_id, sentence.sentence_hash, index
            )
            record = _item_record(
                context.publication_id, value_id, item, sentence, table_geometry, self._profile
            )
            records.append(record)
            if len(sentence.text) > MAX_QUOTE_CHARS:
                dropped.append((QUOTE_TOO_LONG_REASON, item.property_id, value_id))
                record.disposition = QUOTE_TOO_LONG_REASON
                continue
            candidate = _code_owned(item, sentence, value_id=value_id, result=result)
            verdict = check_item(
                candidate,
                sentences_by_hash=by_hash,
                profile=self._profile,
                table_geometry=table_geometry,
            )
            if not verdict.ok:
                reason = _reason(verdict.reason_code)
                dropped.append((reason, item.property_id, value_id))
                record.disposition = reason
                continue
            if not conditions_stated(sentence.text, candidate.conditions, self._profile):
                dropped.append((CONDITION_REASON, item.property_id, value_id))
                record.disposition = CONDITION_REASON
                continue
            if verdict.attestation_grade:
                attestation.add(item.property_id)
            checked.append((candidate, sentence, verdict.attestation_grade))
        record_by_id = {record.value_id: record for record in records}
        crossed = set(crossed_value_ids([(item, sentence) for item, sentence, _ in checked]))
        surviving: list[ExtractedValue] = []
        for candidate, _sentence, _ in checked:
            if candidate.value_id in crossed:
                dropped.append((CROSSED_REASON, candidate.property_id, candidate.value_id))
                record_by_id[candidate.value_id].disposition = CROSSED_REASON
                continue
            surviving.append(candidate)
        table_materials = _table_materials(surviving, table_geometry, self._profile)
        resolved = resolve_conflicts(
            surviving,
            publication_id=context.publication_id,
            profile=self._profile,
            table_materials=table_materials,
        )
        for resolved_item in resolved.items:
            record_by_id[resolved_item.value_id].disposition = resolved_item.disposition
        review_rows = [
            make_review_row(
                publication_id=context.publication_id,
                property_id=property_id,
                reason_code=reason,
                member_count=1,
                discriminator=value_id,
            )
            for reason, property_id, value_id in dropped
        ]
        extraction = Extraction(
            profile_id=self._profile.profile_id,
            publication_id=context.publication_id,
            items=list(resolved.items),
        )
        outcome = ExtractionOutcome(
            publication_id=context.publication_id,
            extraction=extraction,
            review_rows=(*review_rows, *resolved.review_rows),
            dropped=tuple((reason, value_id) for reason, _, value_id in dropped),
            attestation_grade=tuple(sorted(attestation)),
        )
        if debug_path is not None:
            _write_debug_records(debug_path, records)
        return outcome

    def _write_reviews(self, outcome: ExtractionOutcome) -> None:
        for row in outcome.review_rows:
            if write_review(self._database, row):
                m3_counter("review_rows_written_count").add(reason=row.reason_code)
        for reason, _ in outcome.dropped:
            m3_counter("provenance_drop_count").add(reason=reason)

    def _row(
        self, context: Publication, started: float, *, state: str, reason_code: str | None
    ) -> StageRow:
        return StageRow(
            publication_id=context.publication_id,
            stage="extract",
            seq=STAGE_ORDER.index("extract") + 1,
            state=state,  # type: ignore[arg-type]  # one of the three closed states
            reason_code=reason_code,
            duration_ms=max(0, int((self._clock() - started) * 1000)),
            started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )


def _resolve(sentence_id: str, numbered: Mapping[str, Sentence]) -> Sentence:
    """The one sentence a reply's short id names; an unknown or out-of-list id refuses.

    ``passages.sentence_ids`` numbers the stage's in-scope passages ``s1..sN`` in body order, so a
    reply that cites any other id names no sentence. That is the resolver's refusal under the
    ``sentence_hash_unresolved`` code (a review ruling) — never a silent skip.
    """
    sentence = numbered.get(sentence_id)
    if sentence is None:
        raise ExtractionError("sentence_hash_unresolved")
    return sentence


def _code_owned(
    item: ReplyItem, sentence: Sentence, *, value_id: str, result: ChatResult
) -> ExtractedValue:
    """Build the record value from the reply's content and the resolved sentence's provenance."""
    mention = item.material_mention
    resolution = None if mention is None else resolve_mention(mention)
    resolved = resolution if isinstance(resolution, ResolvedMaterial) else None
    return ExtractedValue(
        value_id=value_id,
        property_id=item.property_id,
        value=item.value,
        unit=item.unit,
        conditions=item.conditions,
        quote=sentence.text,
        confidence=item.confidence,
        material_mention=mention,
        material_key=None if resolved is None else resolved.material_key,
        material_entity_id=None if resolved is None else resolved.entity_id,
        source=SourceSpan(
            page=sentence.page,
            section=sentence.section,
            sentence_hash=sentence.sentence_hash,
            origin=sentence.origin,
            span_id=sentence.span_id,
        ),
        disposition="asserted",
        conflict_group_id=None,
        prompt_id=result.prompt_id,
        prompt_version=result.prompt_version,
        model_tag=result.model_tag,
    )


def _value_id(publication_id: str, property_id: str, sentence_hash: str, index: int) -> str:
    """``"val_" + sha256(publication id, property id, sentence hash, index)[:32]`` (§B.4.1)."""
    payload = json.dumps(
        {
            "publication_id": publication_id,
            "property_id": property_id,
            "sentence_hash": sentence_hash,
            "index": index,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "val_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _reason(reason_code: str | None) -> str:
    if reason_code is None:  # pragma: no cover - a failed verdict always names its reason
        raise ExtractionError("provenance_reason_absent")
    return reason_code


def _declares(profile: M3Profile, property_id: str) -> Callable[[str], bool]:
    """Whether a sentence declares the property (``.matches``, not ``.declared``)."""

    def declares(text: str) -> bool:
        return profile.surface_verdict(property_id, text).matches

    return declares


def _material_check(mention: str | None, sentence: str) -> Callable[[], bool] | None:
    """The item-aware sentence route (3b), bound to the item's non-empty mention."""
    if mention is None or not mention.strip():
        return None
    return lambda: material_stated(sentence, mention)


def _cell_scope(
    table_geometry: Mapping[str, TableGeometry] | None,
    sentence: Sentence,
    item: ReplyItem,
    profile: M3Profile,
) -> TableScope | None:
    """The item's resolved table scope, or ``None`` when its span does not participate."""
    if table_geometry is None:
        return None
    geometry = table_geometry.get(sentence.span_id)
    if geometry is None:
        return None
    return resolve_table_scope(
        geometry,
        declares=_declares(profile, item.property_id),
        material_check=_material_check(item.material_mention, sentence.text),
    )


def _table_materials(
    items: Sequence[ExtractedValue],
    table_geometry: Mapping[str, TableGeometry] | None,
    profile: M3Profile,
) -> dict[str, str | None]:
    """The row-label material key per item that carries no material identity of its own.

    The conflict reader's union is the cited sentence **or** the resolved row label (V14r-S2 §2),
    so it keys on the label alone: a cell whose row side resolves one nearest left label contributes
    that label's identity — the composition key when the label parses, else its normalised text
    (``label_material_identity``); a label whose normalisation is empty contributes nothing, leaving
    the conflict key's material component ``""`` (fail-closed). An item with a mention/key of its
    own is skipped — its own identity takes precedence in ``conflicts._material_identity``.
    """
    if table_geometry is None:
        return {}
    materials: dict[str, str | None] = {}
    for item in items:
        if item.material_key is not None or item.material_mention is not None:
            continue
        geometry = table_geometry.get(item.source.span_id)
        if geometry is None:
            continue
        scope = resolve_table_scope(
            geometry,
            declares=_declares(profile, item.property_id),
            material_check=None,
        )
        if scope.row_label is None:
            continue
        identity = label_material_identity(scope.row_label.text)
        if identity is not None:
            materials[item.value_id] = identity
    return materials


def _item_record(
    publication_id: str,
    value_id: str,
    item: ReplyItem,
    sentence: Sentence,
    table_geometry: Mapping[str, TableGeometry] | None,
    profile: M3Profile,
) -> _ItemRecord:
    """One reply item's text-free carrier line; the scope is recomputed from the derivation."""
    scope = _cell_scope(table_geometry, sentence, item, profile)
    if scope is None:
        return _ItemRecord(
            publication_id=publication_id,
            value_id=value_id,
            property_id=item.property_id,
            span_id=sentence.span_id,
            sentence_hash=sentence.sentence_hash,
            disposition=None,
            column_header_sentence_hash=None,
            row_label_sentence_hash=None,
            header_code=NO_SCOPE,
            row_code=NO_SCOPE,
        )
    return _ItemRecord(
        publication_id=publication_id,
        value_id=value_id,
        property_id=item.property_id,
        span_id=sentence.span_id,
        sentence_hash=sentence.sentence_hash,
        disposition=None,
        column_header_sentence_hash=(
            scope.column_header.sentence_hash if scope.column_header is not None else None
        ),
        row_label_sentence_hash=(
            scope.row_label.sentence_hash if scope.row_label is not None else None
        ),
        header_code=scope.header_code,
        row_code=scope.row_code,
    )


def _write_debug_records(path: Path, records: Sequence[_ItemRecord]) -> None:
    for record in records:
        disposition = record.disposition
        if disposition is None:  # pragma: no cover - every record ends resolved, dropped or crossed
            continue
        record_item_disposition(
            path,
            publication_id=record.publication_id,
            value_id=record.value_id,
            property_id=record.property_id,
            span_id=record.span_id,
            sentence_hash=record.sentence_hash,
            disposition=disposition,
            column_header_sentence_hash=record.column_header_sentence_hash,
            row_label_sentence_hash=record.row_label_sentence_hash,
            header_code=record.header_code,
            row_code=record.row_code,
        )
