"""``martes.parse_job/1``: the closed engine <-> parser protocol, two kinds (design §B.2).

``kind = "request"`` is written by the engine into ``spool/admit/<parse_job_id>/request.json``;
``kind = "status"`` is written by the parser into ``spool/out/<parse_job_id>/status.json``. No
paper text appears in either kind: hashes, counts, a closed reason enum and a filename only.

The reason-code enums live here. ``PARSER_REASON_CODES`` are the parser's (``status.json``);
``ENGINE_PARSE_REASON_CODES`` are the engine's parse-stage reasons and never appear in the
status document. ``parse_job_id`` is a spool path component and never a log field.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import ContractRef, ParseJobId, PublicationId, Sha256Hex

CONTRACT_ID: Final = "martes.parse_job/1"

PARSER_REASON_CODES: Final = (
    "pdf_sha256_mismatch",
    "pdf_unreadable",
    "pdf_encrypted",
    "pdf_bytes_over_budget",
    "pages_over_budget",
    "wall_clock_exceeded",
    "spans_over_budget",
    "decoded_px_over_budget",
    "decompression_ratio_exceeded",
    "out_bytes_over_budget",
    "crops_over_budget",
    "markdown_empty",
    "parser_crashed",
)

ENGINE_PARSE_REASON_CODES: Final = (
    "parser_timeout",
    "parser_failed",
    "parser_output_hash_mismatch",
    "parser_output_bytes_mismatch",
    "parser_output_incomplete",
    "parser_output_oversized",
    "parser_output_unexpected_extra",
)

ParserReasonCode = Literal[
    "pdf_sha256_mismatch",
    "pdf_unreadable",
    "pdf_encrypted",
    "pdf_bytes_over_budget",
    "pages_over_budget",
    "wall_clock_exceeded",
    "spans_over_budget",
    "decoded_px_over_budget",
    "decompression_ratio_exceeded",
    "out_bytes_over_budget",
    "crops_over_budget",
    "markdown_empty",
    "parser_crashed",
]

ParseJobKind = Literal["request", "status"]

PdfFilename = Annotated[
    str, StringConstraints(pattern=r"^[^/\\\s]{1,255}$", min_length=1, max_length=255)
]


class ParseCaps(ContractModel):
    """The parser's product-constant bounds, carried in the request so it can enforce them."""

    pdf_bytes: Annotated[int, Field(ge=1)]
    pages: Annotated[int, Field(ge=1)]
    wall_clock_s: Annotated[int, Field(ge=1)]
    spans: Annotated[int, Field(ge=1)]
    decoded_px_per_page: Annotated[int, Field(ge=1)]
    decompression_ratio: Annotated[int, Field(ge=1)]
    out_bytes: Annotated[int, Field(ge=1)]
    crops: Annotated[int, Field(ge=1)]


class ParseJob(ContractModel):
    """One ``martes.parse_job/1`` document, its half chosen by ``kind``."""

    contract_id: ClassVar[str] = CONTRACT_ID

    kind: ParseJobKind
    parse_job_id: ParseJobId
    publication_id: PublicationId

    # kind = "request"
    pdf_filename: PdfFilename | None = None
    pdf_sha256: Sha256Hex | None = None
    pdf_bytes: Annotated[int, Field(ge=1)] | None = None
    caps: ParseCaps | None = None
    splitter_version: ContractRef | None = None

    # kind = "status"
    state: Literal["ok", "failed"] | None = None
    reason_code: ParserReasonCode | None = None
    sidecar_sha256: Sha256Hex | None = None
    markdown_sha256: Sha256Hex | None = None
    markdown_bytes: Annotated[int, Field(ge=0)] | None = None
    crop_count: Annotated[int, Field(ge=0)] | None = None
    span_count: Annotated[int, Field(ge=0)] | None = None
    sentence_count: Annotated[int, Field(ge=0)] | None = None
    page_count: Annotated[int, Field(ge=0)] | None = None
    duration_ms: Annotated[int, Field(ge=0)] | None = None

    @model_validator(mode="after")
    def _consistent(self) -> ParseJob:
        request_fields = (
            self.pdf_filename,
            self.pdf_sha256,
            self.pdf_bytes,
            self.caps,
            self.splitter_version,
        )
        status_fields = (
            self.state,
            self.sidecar_sha256,
            self.markdown_sha256,
            self.markdown_bytes,
            self.crop_count,
            self.span_count,
            self.sentence_count,
            self.page_count,
            self.duration_ms,
        )
        if self.kind == "request":
            if any(value is None for value in request_fields):
                raise PydanticCustomError(
                    "parse_job_request_shape", "a request carries its pdf facts and caps"
                )
            if any(value is not None for value in status_fields) or self.reason_code is not None:
                raise PydanticCustomError(
                    "parse_job_request_status_fields", "a request carries no status facts"
                )
        else:
            if any(value is None for value in status_fields):
                raise PydanticCustomError(
                    "parse_job_status_shape", "a status carries its counts and state"
                )
            if any(value is not None for value in request_fields):
                raise PydanticCustomError(
                    "parse_job_status_request_fields", "a status carries no request facts"
                )
            if self.state == "ok":
                if self.reason_code is not None:
                    raise PydanticCustomError(
                        "parse_job_ok_reason", "an ok status carries no reason code"
                    )
                if self.sidecar_sha256 is None or self.markdown_sha256 is None:
                    raise PydanticCustomError(
                        "parse_job_ok_hashes", "an ok status carries both output hashes"
                    )
            elif self.reason_code is None:
                raise PydanticCustomError(
                    "parse_job_failed_reason", "a failed status names its parser reason"
                )
        return self
