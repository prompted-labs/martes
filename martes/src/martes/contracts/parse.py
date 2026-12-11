"""``martes.parse/1``: the parser sidecar — geometry and hashes, never paper text (design §B.1).

Written by the engine after markdown assembly and stored as CAS kind ``parse``. The body itself
is the ``martes.markdown/1`` CAS object; this record carries hashes, page and section offsets,
and one span per sentence, whose ``bbox`` is the union of the text segments that sentence came
from. A span id is recomputable from the record alone and a ``bbox`` is a positive-area box in
PDF points, so a zero-area or inverted span fails the contract.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import ConfigDict, Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import Bbox, ContractRef, Identifier, PublicationId, Sha256Hex, SpanId, VersionLabel

CONTRACT_ID: Final = "martes.parse/1"

PageKind = Literal["digital", "scanned", "mixed"]
SpanOrigin = Literal["text", "table", "figure"]


class ParsedPage(ContractModel):
    """One page's class, and the reason code when it needed transcription."""

    model_config = ConfigDict(populate_by_name=True, serialize_by_alias=True)

    page: Annotated[int, Field(ge=1)]
    page_class: PageKind = Field(alias="class")
    reason_code: Identifier | None = None


class PageOffset(ContractModel):
    """Where one page starts in the markdown body, in bytes."""

    page: Annotated[int, Field(ge=1)]
    byte_offset: Annotated[int, Field(ge=0)]


class SectionOffset(ContractModel):
    """Where one closed-vocabulary section starts in the markdown body, in bytes."""

    section: Identifier
    byte_offset: Annotated[int, Field(ge=0)]


class ParseSpan(ContractModel):
    """One sentence: identity, the union box of the text segments it came from, and its hash."""

    span_id: SpanId
    page: Annotated[int, Field(ge=1)]
    section: Identifier | None = None
    origin: SpanOrigin
    bbox: Bbox
    sentence_hash: Sha256Hex


class Parse(ContractModel):
    """The ``martes.parse/1`` sidecar for one publication."""

    contract_id: ClassVar[str] = CONTRACT_ID

    publication_id: PublicationId
    pdf_sha256: Sha256Hex
    parser_version: VersionLabel
    splitter_version: ContractRef
    markdown_sha256: Sha256Hex
    page_count: Annotated[int, Field(ge=1, le=500)]
    transcription_applied: Annotated[list[int], Field(max_length=500)]
    pages: Annotated[list[ParsedPage], Field(min_length=1, max_length=500)]
    page_offsets: Annotated[list[PageOffset], Field(min_length=1, max_length=500)]
    sections: Annotated[list[SectionOffset], Field(max_length=64)]
    sentence_count: Annotated[int, Field(ge=0)]
    span_count: Annotated[int, Field(ge=0)]
    # ``sha256(normalise(page 1's first line))`` -- a layout fact, not a title guarantee: a
    # running header can be the first line (FU-M3-127). The admission compare re-derives title
    # candidates from the markdown itself; no ingestion consumer trusts this field.
    title_sha256: Sha256Hex
    abstract_sha256: Sha256Hex
    spans: Annotated[list[ParseSpan], Field(max_length=200_000)]

    @model_validator(mode="after")
    def _consistent(self) -> Parse:
        if len(self.pages) != self.page_count:
            raise PydanticCustomError("parse_page_count", "one page entry per page")
        numbers = [page.page for page in self.pages]
        if numbers != list(range(1, self.page_count + 1)):
            raise PydanticCustomError("parse_pages_not_contiguous", "pages are 1..page_count")
        if sorted(offset.page for offset in self.page_offsets) != numbers:
            raise PydanticCustomError("parse_offset_pages", "one offset per page")
        applied = self.transcription_applied
        if len(set(applied)) != len(applied) or any(
            page < 1 or page > self.page_count for page in applied
        ):
            raise PydanticCustomError("parse_transcription_pages", "transcribed pages are distinct")
        if len(self.spans) != self.span_count:
            raise PydanticCustomError("parse_span_count", "span_count matches the span list")
        span_ids = [span.span_id for span in self.spans]
        if len(set(span_ids)) != len(span_ids):
            raise PydanticCustomError("parse_span_id_repeated", "a span id appears once")
        if any(span.page > self.page_count for span in self.spans):
            raise PydanticCustomError("parse_span_page", "a span page is within the document")
        if self.span_count < self.sentence_count:
            raise PydanticCustomError("parse_span_sentence_count", "every sentence has a span")
        return self
