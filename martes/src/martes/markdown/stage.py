"""The ``transcribe`` and ``markdown`` stages over the S27 seam (plan S09; design §B.1, §B.4).

Two stages, in the fixed order ``transcribe`` → ``markdown`` (``STAGE_ORDER``). ``transcribe`` runs
the one vision call for each page the parser flagged, reconciles its numbers and records the
outcome; ``markdown`` assembles the body (adding a transcribed page's sentences), maps the closed
sections, detects the captioned figures, and commits the three writes its outputs name: the
``markdown`` CAS object, the corrected ``parse`` sidecar and the ``crops`` rows.

**Why one pipeline object and two stages.** The seam (``martes.orchestrate.stage.Stage``) passes a
publication row in and a stage row out; it carries no artifact channel. The transcribed sentences
have to reach the markdown assembly, and the honest place for that hand-off is the object both
stages are built over — not a private attribute on either stage. The wire pass constructs one
:class:`MarkdownPipeline` and both stages over it, in stage order. Calling them out of order does
not corrupt anything: :meth:`MarkdownPipeline.transcribe` is memoised and
:meth:`MarkdownPipeline.assemble` re-derives from the bundle.

**What the stage writes, and what it refuses.** The body is put to CAS as ``markdown``; the
sidecar, re-derived with the section map, the transcription pages and the new body hash, is put as
``parse``; the crop rows go to the ``crops`` component. Before any row is written, every crop's
``image_sha256`` is checked against the content store: a row whose CAS object is absent is refused
with ``crop_object_absent``, so "no crop row exists without a hash" is enforced rather than
asserted.

**A bounds breach is a row, not an exception.** A pipeline refusal returns a ``failed`` row with
its closed reason code; the seam's contract says a stage does not raise across it. An unexpected
exception is a bug and is left to propagate, because the wire pass's crash path is where it
belongs.

**What this stage needs and does not derive.** The parser names each figure PNG by its hash in the
spool and records no page or box for it in ``martes.parse/1``, and it renders no full page for a
scanned one. So the figure regions (:class:`RenderedFigure`) and the page renders
(:class:`PageRender`) are supplied to this pipeline by the parse-stage ingestion, and the stage
refuses to invent either: a caption with no region stays unpaired, a page with no render fails
``page_render_absent``.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import ClassVar

from martes.contracts.crop import Crop
from martes.contracts.inbox_job import InboxJob
from martes.contracts.parse import PageOffset, Parse, ParseSpan, SectionOffset
from martes.contracts.publish import Publication
from martes.contracts.stage import STAGE_ORDER
from martes.contracts.stage import Stage as StageRow
from martes.evidence.cas import ContentStore
from martes.llm import OaEgressRefused
from martes.llm.oa_gate import require_oa_egress
from martes.markdown.canonical import (
    CanonicalMismatch,
    assemble_body,
    body_sha256,
    read_body,
    sentences_by_page,
    verify_body,
)
from martes.markdown.crops import CropError, RenderedFigure, detect_crops
from martes.markdown.sections import section_offsets, spans_with_sections
from martes.markdown.transcription import (
    PageRender,
    Transcriber,
    TranscriptionBundle,
    TranscriptionOutcome,
    pages_needing_transcription,
    reconcile,
    sentence_lines,
    text_layer,
)
from martes.parse.worker import sentence_hash, span_id
from martes.state.crop_schema import write_crops
from martes.state.database import Database
from martes.state.inbox_schema import read_inbox_job

__all__ = [
    "MarkdownAssembly",
    "MarkdownError",
    "MarkdownPipeline",
    "MarkdownStage",
    "TranscribeStage",
]

Clock = Callable[[], float]


class MarkdownError(Exception):  # noqa: N818 -- a stage's "invalid" signal, not an Error
    """A markdown-stage refusal. Carries a closed reason code; never paper text."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True)
class MarkdownAssembly:
    """Everything the markdown stage derived from one body, before it is committed."""

    body: bytes
    page_offsets: Sequence[PageOffset]
    sections: Sequence[SectionOffset]
    spans: Sequence[ParseSpan]
    crops: Sequence[Crop]
    transcription_applied: tuple[int, ...]
    corrected_sidecar: Parse


class MarkdownPipeline:
    """The two stages' shared work: transcribe the flagged pages, assemble and commit the body."""

    def __init__(
        self,
        *,
        sidecar: Parse,
        body: bytes,
        store: ContentStore,
        database: Database,
        figures: Sequence[RenderedFigure] = (),
        renders: Sequence[PageRender] = (),
        transcriber: Transcriber | None = None,
    ) -> None:
        self._sidecar = sidecar
        self._body = body
        self._store = store
        self._database = database
        self._figures = tuple(figures)
        self._renders: Mapping[int, PageRender] = {render.page: render for render in renders}
        self._transcriber = transcriber
        self._bundle: TranscriptionBundle | None = None

    async def transcribe(self, *, row: InboxJob) -> TranscriptionBundle:
        """Transcribe every page that needs it, once; a page with no render is refused.

        ``row`` is the job's own ``martes.inbox/2`` row. When a page needs a vision call the
        O-SEC-3 gate runs over it **before** the request is constructed, so a refused row makes
        no vision call. A paper with nothing to transcribe makes no call and is not gated.
        """
        if self._bundle is not None:
            return self._bundle
        needed = pages_needing_transcription(self._sidecar)
        if not needed:
            self._bundle = TranscriptionBundle(outcomes=(), lines_by_page={})
            return self._bundle
        require_oa_egress(row)
        if self._transcriber is None:
            raise MarkdownError("transcription_unavailable")
        outcomes: list[TranscriptionOutcome] = []
        lines: dict[int, tuple[str, ...]] = {}
        for page in needed:
            render = self._renders.get(page)
            if render is None:
                raise MarkdownError("page_render_absent")
            transcription = await self._transcriber.transcribe(render)
            reconciliation = reconcile(text_layer(self._body, page), transcription)
            outcomes.append(
                TranscriptionOutcome(
                    page=page,
                    page_id=render.page_id,
                    transcription=transcription,
                    reconciliation=reconciliation,
                )
            )
            lines[page] = sentence_lines(transcription.text)
        self._bundle = TranscriptionBundle(outcomes=tuple(outcomes), lines_by_page=lines)
        return self._bundle

    def assemble(self, bundle: TranscriptionBundle) -> MarkdownAssembly:
        """Assemble the body, its sections and its crops; verify it when nothing was transcribed.

        With no transcription the body must equal the one the sidecar describes, so the body is
        compared to its own re-derivation and a drift fails ``markdown_not_canonical``. With a
        transcription a page has gained sentences by construction, so the body is re-derived and
        the sidecar is corrected instead: comparing the two to the old hash would be vacuous.

        A transcribed sentence has no text-layer geometry, so it is anchored to the box of the
        region the transcription came from — the render's ``bbox`` (:class:`PageRender`). That
        keeps ``martes.parse/1``'s rule that every body sentence has at least one span; with no
        supplied region box the stage could not honour it, refusing ``transcription_span_absent``.
        """
        _, lines = read_body(self._body)
        grouped = sentences_by_page(lines)
        for page, sentences in bundle.lines_by_page.items():
            grouped[page] = list(sentences)
        body, offsets = assemble_body(self._sidecar.page_count, grouped)
        if not bundle.outcomes:
            try:
                verify_body(body, self._sidecar)
            except CanonicalMismatch as mismatch:
                raise MarkdownError(mismatch.reason_code) from None
        spans = self._spans_with_transcription(bundle)
        spans = spans_with_sections(spans, body)
        crops = detect_crops(self._sidecar.publication_id, body, spans, self._figures)
        corrected = _corrected_sidecar(
            self._sidecar,
            body=body,
            page_offsets=offsets,
            sections=section_offsets(body),
            spans=spans,
            transcription_applied=tuple(sorted(bundle.lines_by_page)),
        )
        return MarkdownAssembly(
            body=body,
            page_offsets=offsets,
            sections=corrected.sections,
            spans=spans,
            crops=crops,
            transcription_applied=tuple(sorted(bundle.lines_by_page)),
            corrected_sidecar=corrected,
        )

    def _spans_with_transcription(self, bundle: TranscriptionBundle) -> list[ParseSpan]:
        """The sidecar's spans plus one page-box span per transcribed sentence the parser lacked.

        The page box is the render's own box. A page with no render cannot have been transcribed
        (the transcription stage refuses first); this method still refuses rather than inventing a
        box, so the invariant never rests on an assumption about call order.
        """
        spans = list(self._sidecar.spans)
        recorded = {span.sentence_hash for span in spans}
        for outcome in bundle.outcomes:
            render = self._renders.get(outcome.page)
            if render is None:
                raise MarkdownError("transcription_span_absent")
            for sentence in bundle.lines_by_page.get(outcome.page, ()):
                hashed = sentence_hash(sentence)
                if hashed in recorded:
                    continue
                spans.append(
                    ParseSpan(
                        span_id=span_id(
                            self._sidecar.publication_id, outcome.page, render.bbox, hashed
                        ),
                        page=outcome.page,
                        section=None,
                        origin="text",
                        bbox=[float(value) for value in render.bbox],
                        sentence_hash=hashed,
                    )
                )
                recorded.add(hashed)
        return spans

    def commit(self, assembly: MarkdownAssembly) -> None:
        """Put the body to CAS and write the crop rows.

        Every crop's image must already be a CAS object: the parse stage ingested the parser's
        crops, so a digest with no object is a hole this stage will not paper over.

        **The corrected sidecar is derived, not written.** It travels on
        :attr:`MarkdownAssembly.corrected_sidecar` for the wire pass: the core stage derives it onto
        the assembly and does not write it; the wire pass stores it under ``parse``. The shipped
        store **has** a ``parse`` kind — ``martes.evidence.cas.CAS_KINDS`` is ``("pdf", "render",
        "crop", "markdown", "llm_text", "parse", "visuals", "jsonld", "shacl",
        "paper_vocabulary")`` — so the sidecar is stored as design §B.1 describes, not mislabelled
        under another kind.
        """
        for crop in assembly.crops:
            if not self._store.has(crop.image_sha256):
                raise MarkdownError("crop_object_absent")
        digest = self._store.put(assembly.body, kind="markdown", tainted=False)
        if digest != body_sha256(assembly.body):
            raise MarkdownError("markdown_digest_mismatch")
        write_crops(self._database, assembly.crops)

    def inbox_row(self, context: Publication) -> InboxJob:
        """The job's own inbox row; a publication that names no row fails closed."""
        row = read_inbox_job(self._database, context.inbox_job_id)
        if row is None:
            raise OaEgressRefused("oa_row_absent")
        return row


def _corrected_sidecar(
    sidecar: Parse,
    *,
    body: bytes,
    page_offsets: Sequence[PageOffset],
    sections: Sequence[SectionOffset],
    spans: Sequence[ParseSpan],
    transcription_applied: tuple[int, ...],
) -> Parse:
    """The sidecar re-derived from the assembled body (sections, spans, hash, applied pages)."""
    values = sidecar.model_dump()
    values["markdown_sha256"] = body_sha256(body)
    values["page_offsets"] = [offset.model_dump() for offset in page_offsets]
    values["sections"] = [section.model_dump() for section in sections]
    values["spans"] = [span.model_dump() for span in spans]
    values["sentence_count"] = _sentence_count(body)
    values["span_count"] = len(spans)
    values["transcription_applied"] = list(transcription_applied)
    return Parse.model_validate(values)


def _sentence_count(body: bytes) -> int:
    _, lines = read_body(body)
    return len(lines)


class _StageBase:
    """The row shape both stages share: a publication row in, one terminal-state row out."""

    _STAGE: ClassVar[str] = ""

    def __init__(self, pipeline: MarkdownPipeline, *, clock: Clock = time.monotonic) -> None:
        self._pipeline = pipeline
        self._clock = clock

    async def run(self, context: Publication) -> StageRow:
        started = self._clock()
        try:
            state = await self._work(context)
        except OaEgressRefused:
            return self._row(context, started, state="failed", reason_code="egress_refused")
        except (MarkdownError, CropError) as refusal:
            return self._row(context, started, state="failed", reason_code=refusal.reason_code)
        return self._row(context, started, state=state, reason_code=None)

    async def _work(self, context: Publication) -> str:
        raise NotImplementedError

    def _row(
        self, context: Publication, started: float, *, state: str, reason_code: str | None
    ) -> StageRow:
        return StageRow(
            publication_id=context.publication_id,
            stage=self._STAGE,  # type: ignore[arg-type]  # a constant the subclass fixes
            seq=STAGE_ORDER.index(self._STAGE) + 1,
            state=state,  # type: ignore[arg-type]  # one of the three closed states
            reason_code=reason_code,
            duration_ms=max(0, int((self._clock() - started) * 1000)),
            started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )


class TranscribeStage(_StageBase):
    """The ``transcribe`` stage: the one vision call, per flagged page; ``skipped`` if none."""

    _STAGE: ClassVar[str] = "transcribe"

    async def _work(self, context: Publication) -> str:
        bundle = await self._pipeline.transcribe(row=self._pipeline.inbox_row(context))
        return "ok" if bundle.outcomes else "skipped"


class MarkdownStage(_StageBase):
    """The ``markdown`` stage: assemble the body, sections and crops, then commit them."""

    _STAGE: ClassVar[str] = "markdown"

    async def _work(self, context: Publication) -> str:
        bundle = await self._pipeline.transcribe(row=self._pipeline.inbox_row(context))
        assembly = self._pipeline.assemble(bundle)
        self._pipeline.commit(assembly)
        return "ok"
