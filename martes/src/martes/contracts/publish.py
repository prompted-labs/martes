"""``martes.publish/2``: the one publication row and its cross-store commit point (design §B.6.2).

The row states the write path ``staged -> graph_written -> claims_written -> vectors_written ->
committed``; a failure records ``failed`` with its stage and reason code and is swept to
``abandoned``. The validator ties each state to the facts it implies, so a ``committed`` row
without its commit timestamp, or a ``staged`` row that already names a graph, fails the shape.
Version 2 only grows the closed ``StageName`` vocabulary with ``ontology`` (``stage/1 -> /2``); no
field is added, renamed or reordered.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import (
    MartesIri,
    PublicationId,
    ReasonCode,
    RecordId,
    Sha256Hex,
    UtcTimestamp,
    VersionLabel,
)
from .inbox_job import DocumentOrigin
from .provider import Doi
from .stage import StageName

CONTRACT_ID: Final = "martes.publish/2"

PublishState = Literal[
    "staged",
    "graph_written",
    "claims_written",
    "vectors_written",
    "committed",
    "failed",
    "abandoned",
]

_WRITTEN = frozenset({"graph_written", "claims_written", "vectors_written", "committed"})
_CLAIMS_WRITTEN = frozenset({"claims_written", "vectors_written", "committed"})


class Publication(ContractModel):
    """The ``martes.publish/2`` row for one publication."""

    contract_id: ClassVar[str] = CONTRACT_ID

    publication_id: PublicationId
    doi: Doi | None
    document_origin: DocumentOrigin | None = None
    inbox_job_id: RecordId
    pdf_sha256: Sha256Hex | None
    parse_sha256: Sha256Hex | None
    markdown_sha256: Sha256Hex | None
    jsonld_sha256: Sha256Hex | None
    ontology_version: VersionLabel | None
    graph_iri: MartesIri | None
    value_count: Annotated[int, Field(ge=0)]
    crop_count: Annotated[int, Field(ge=0)]
    claim_count: Annotated[int, Field(ge=0)]
    point_count: Annotated[int, Field(ge=0)]
    state: PublishState
    failed_stage: StageName | None
    reason_code: ReasonCode | None
    staged_at: UtcTimestamp
    committed_at: UtcTimestamp | None

    @model_validator(mode="after")
    def _consistent(self) -> Publication:
        if (self.doi is None) == (self.document_origin is None):
            raise PydanticCustomError(
                "publish_origin_exactly_one", "a publication names exactly one origin"
            )
        if (self.failed_stage is None) != (self.reason_code is None):
            raise PydanticCustomError(
                "publish_failure_shape", "a failed stage and a reason code travel together"
            )
        if self.state == "staged":
            if self.committed_at is not None or self.graph_iri is not None:
                raise PydanticCustomError(
                    "publish_staged_shape", "a staged row has neither a graph nor a commit"
                )
            if self.failed_stage is not None:
                raise PydanticCustomError("publish_staged_failure", "a staged row has not failed")
        elif self.state == "failed":
            if self.failed_stage is None or self.committed_at is not None:
                raise PydanticCustomError("publish_failed_shape", "a failed row names its stage")
        elif self.state == "abandoned":
            if self.failed_stage is None or self.committed_at is not None:
                raise PydanticCustomError(
                    "publish_abandoned_shape", "an abandoned row carries its failure"
                )
        else:
            if self.failed_stage is not None or self.committed_at is None:
                raise PydanticCustomError(
                    "publish_written_shape", "a written row carries its commit timestamp"
                )
            if self.graph_iri is None or self.pdf_sha256 is None:
                raise PydanticCustomError("publish_graph_shape", "a written row names its graph")
            if self.parse_sha256 is None or self.markdown_sha256 is None:
                raise PydanticCustomError(
                    "publish_source_hashes", "a written row carries its source hashes"
                )
            if self.state in _CLAIMS_WRITTEN and self.jsonld_sha256 is None:
                raise PydanticCustomError(
                    "publish_jsonld_hash", "a claims-written row carries its JSON-LD hash"
                )
        if self.state not in _WRITTEN and self.jsonld_sha256 is not None:
            raise PydanticCustomError(
                "publish_jsonld_early", "JSON-LD is hashed once the claims are written"
            )
        return self
