"""``martes.vector_point/1``: one Qdrant payload, claim or crop, chosen by ``kind`` (design §B.5).

One contract id, two closed shapes. The claim payload carries the sentence/span reference the
card requires; the crop payload carries the crop identity instead. The per-kind validator is
what keeps this a union rather than one nullable bag: a claim point cannot carry crop fields
and a crop point cannot carry claim fields, so D7's per-kind assertions stay falsifiable.
"""

from __future__ import annotations

import re
from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractInvalid, ContractModel
from ._types import (
    ClaimId,
    ContractRef,
    CropId,
    EmbeddingDigest,
    Identifier,
    PublicationId,
    RecordId,
    SemVer,
    Sha256Hex,
    SpanId,
)
from .inbox_job import DocumentId
from .provider import Doi

CONTRACT_ID: Final = "martes.vector_point/1"

__all__ = ["CONTRACT_ID", "VectorPoint", "contract_embedding_digest"]

PointKind = Literal["claim", "crop"]
EmbeddingSource = Literal["text", "image"]

_CLAIM_IRI: Final = re.compile(
    r"^https://martes\.invalid/publication/pub_[0-9a-f]{32}/claim/clm_[0-9a-f]{32}$"
)
_CROP_IRI: Final = re.compile(
    r"^https://martes\.invalid/publication/pub_[0-9a-f]{32}/crop/crp_[0-9a-f]{32}$"
)

# The bare identity form (``_types.Sha256Hex``): 64 lowercase hex, no prefix.
_BARE_SHA256: Final = re.compile(r"^[0-9a-f]{64}$")


def contract_embedding_digest(bare: Sha256Hex) -> EmbeddingDigest:
    """The published-vector digest: ``"sha256:"`` joined to the bare 64-hex identity (D1).

    Bare hex is the identity form every internal producer and consumer carries; the prefixed
    :data:`EmbeddingDigest` is the published point's form. The two meet here, once, at the point
    constructor. Strict by design: a prefixed, upper-case or otherwise non-conforming value is
    refused rather than normalised, so the two forms cannot silently drift.
    """
    if _BARE_SHA256.fullmatch(bare) is None:
        raise ContractInvalid(CONTRACT_ID, "embedding_digest_not_bare", 1)
    return "sha256:" + bare


class VectorPoint(ContractModel):
    """The ``martes.vector_point/1`` payload; ``kind`` decides which half must be present."""

    contract_id: ClassVar[str] = CONTRACT_ID

    kind: PointKind
    graph_node_id: str
    publication_id: PublicationId
    publication_origin: Literal["doi", "document"] = "doi"
    doi: Doi | None = None
    document_id: DocumentId | None = None
    page: Annotated[int, Field(ge=1)]
    origin: Literal["text", "table", "figure"] | None = None

    # claim kind
    claim_id: ClaimId | None = None
    sentence_hash: Sha256Hex | None = None
    span_id: SpanId | None = None
    section: Identifier | None = None
    claim_text_sha256: Sha256Hex | None = None
    prompt_id: RecordId | None = None
    prompt_version: SemVer | None = None
    model_tag: RecordId | None = None

    # crop kind
    crop_id: CropId | None = None
    image_sha256: Sha256Hex | None = None
    caption_sha256: Sha256Hex | None = None
    detector_version: ContractRef | None = None

    embedding_tag: RecordId
    embedding_digest: EmbeddingDigest
    embedding_dim: Literal[768]
    embedding_source: EmbeddingSource

    @model_validator(mode="after")
    def _consistent(self) -> VectorPoint:
        if self.publication_origin == "doi":
            if self.doi is None or self.document_id is not None:
                raise PydanticCustomError(
                    "point_origin_shape", "a DOI point names its DOI and no document"
                )
        elif self.document_id is None or self.doi is not None:
            raise PydanticCustomError(
                "point_origin_shape", "a document point names its document and no DOI"
            )
        if self.kind == "claim":
            if self.claim_id is None or self.sentence_hash is None:
                raise PydanticCustomError("point_claim_shape", "a claim point names its claim")
            if self.span_id is None or self.origin != "text" or self.claim_text_sha256 is None:
                raise PydanticCustomError(
                    "point_claim_provenance", "a claim point carries its span reference"
                )
            if self.prompt_id is None or self.prompt_version is None or self.model_tag is None:
                raise PydanticCustomError("point_claim_prompt", "a claim point names its prompts")
            if any(
                field is not None
                for field in (
                    self.crop_id,
                    self.image_sha256,
                    self.caption_sha256,
                    self.detector_version,
                )
            ):
                raise PydanticCustomError("point_claim_crop_fields", "a claim point has no crop")
            if self.embedding_source != "text":
                raise PydanticCustomError("point_claim_embedding", "a claim is embedded as text")
            if _CLAIM_IRI.fullmatch(self.graph_node_id) is None:
                raise PydanticCustomError("point_claim_iri", "the IRI is a claim IRI")
        else:
            if self.crop_id is None or self.image_sha256 is None:
                raise PydanticCustomError("point_crop_shape", "a crop point names its crop")
            if self.caption_sha256 is None or self.detector_version is None:
                raise PydanticCustomError("point_crop_caption", "a crop point carries its caption")
            if self.origin != "figure":
                raise PydanticCustomError("point_crop_origin", "a crop point has figure origin")
            if any(
                field is not None
                for field in (
                    self.claim_id,
                    self.sentence_hash,
                    self.span_id,
                    self.section,
                    self.claim_text_sha256,
                    self.prompt_id,
                    self.prompt_version,
                    self.model_tag,
                )
            ):
                raise PydanticCustomError("point_crop_claim_fields", "a crop point has no claim")
            if self.embedding_source != "image":
                raise PydanticCustomError("point_crop_embedding", "a crop is embedded as an image")
            if _CROP_IRI.fullmatch(self.graph_node_id) is None:
                raise PydanticCustomError("point_crop_iri", "the IRI is a crop IRI")
        return self
