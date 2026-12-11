"""``martes.crop/1``: one captioned figure, its panel children and their CAS image (design §B.2).

A crop is a record, not a sidecar entry: the ``crops`` table speaks of a crop row and D7's
measurement counts crops. The parent crop carries the whole captioned figure; a panel child
names its parent. Caption text stays in the canonical markdown — this record carries its hash
only, so the row is a metadata sink.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import Bbox, ContractRef, CropId, PublicationId, Sha256Hex

CONTRACT_ID: Final = "martes.crop/1"

CropKind = Literal["figure_parent", "panel_child"]

CropIri = Annotated[
    str,
    StringConstraints(
        pattern=(
            r"^https://martes\.invalid/publication/pub_[0-9a-f]{32}"
            r"/crop/crp_[0-9a-f]{32}$"
        ),
        min_length=113,
        max_length=113,
    ),
]


class Crop(ContractModel):
    """The ``martes.crop/1`` row for one parent figure or one panel child."""

    contract_id: ClassVar[str] = CONTRACT_ID

    crop_id: CropId
    publication_id: PublicationId
    kind: CropKind
    parent_crop_id: CropId | None = None
    page: Annotated[int, Field(ge=1)]
    bbox: Bbox
    caption_sha256: Sha256Hex
    caption_page: Annotated[int, Field(ge=1)]
    caption_bbox: Bbox
    image_sha256: Sha256Hex
    pixel_width: Annotated[int, Field(ge=1)]
    pixel_height: Annotated[int, Field(ge=1)]
    dpi: Annotated[int, Field(ge=1)]
    detector_version: ContractRef
    graph_node_id: CropIri

    @model_validator(mode="after")
    def _consistent(self) -> Crop:
        is_child = self.kind == "panel_child"
        if is_child != (self.parent_crop_id is not None):
            raise PydanticCustomError(
                "crop_parent_shape", "a panel child names its parent and a parent names none"
            )
        if self.parent_crop_id == self.crop_id:
            raise PydanticCustomError("crop_parent_self", "a crop is not its own parent")
        if not self.graph_node_id.endswith(f"/crop/{self.crop_id}"):
            raise PydanticCustomError("crop_iri_id", "the IRI ends with the crop id")
        if self.publication_id not in self.graph_node_id:
            raise PydanticCustomError("crop_iri_publication", "the IRI names the publication")
        return self
