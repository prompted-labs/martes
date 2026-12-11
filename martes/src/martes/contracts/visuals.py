"""``martes.visuals/1``: the parser's rendered-figure document, closed-parsed (M3 S84).

The parser writes ``visuals.json`` beside its sidecar and markdown: one region per figure
crop it rendered, carrying the page, the source box in PDF points, the crop's own sha256 and
the crop's pixel size. The engine reads the document back through :func:`parse_visuals` and
cross-checks every ``image_sha256`` against the crops it hashed for the same job, so a region
can only name a blob that job produced.

The document is **unanchored** by design: ``ParseJob`` carries no ``visuals_sha256``, so a
valid-JSON tamper of ``page``/``bbox`` is contained to audit-integrity by the crop-set
cross-check, not refused here (recorded residual, SEC-A24-4).

``CONTRACT_ID`` and ``Visuals.contract_id`` are mandatory even though the module is
unregistered and not re-exported. ``ContractModel.from_untrusted_json`` raises
``ContractInvalid(cls.contract_id, ...)`` on its failure path, *outside* its ``try``
(``_base.py:59,68``); a standalone-parsed model without ``contract_id`` therefore raises
``AttributeError`` for every malformed document, which escapes every ``except
ContractInvalid`` and, at the engine's loader, abandons the whole run.

Finiteness is structural, not hand-written: ``bbox`` is a ``tuple[float, float, float,
float]`` and ``ContractModel`` sets ``allow_inf_nan=False``, so ``Infinity``/``1e400``/``NaN``
refuse with ``reason_code == "finite_number"``. No ``math.isfinite`` check is written; its
removal would prove nothing.
"""

from __future__ import annotations

import warnings
from typing import Annotated, ClassVar, Final, Literal, Self

from pydantic import AfterValidator, Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import Sha256Hex

CONTRACT_ID: Final = "martes.visuals/1"

__all__ = ["CONTRACT_ID", "VisualBbox", "VisualRegion", "Visuals", "parse_visuals"]


def _check_visual_bbox(
    value: tuple[float, float, float, float],
) -> tuple[float, float, float, float]:
    """Refuse a box with no area or a negative origin; finiteness is the base's, not this."""
    x0, y0, x1, y1 = value
    if not (x0 < x1 and y0 < y1):
        raise PydanticCustomError("bbox_not_positive_area", "the box has positive area")
    if x0 < 0 or y0 < 0:
        raise PydanticCustomError("bbox_negative_origin", "the box has a non-negative origin")
    return value


# A figure box ``(x0, y0, x1, y1)`` in PDF points, typed ``float`` so ``allow_inf_nan=False``
# binds to it. ``_types.Bbox`` is considered and rejected: it checks positive area only and
# accepts ``[-1, 0, 5, 5]`` (8d §F; interop Q4).
VisualBbox = Annotated[tuple[float, float, float, float], AfterValidator(_check_visual_bbox)]


class VisualRegion(ContractModel):
    """One rendered figure crop: page, source box, crop sha256 and the crop's pixel size."""

    page: Annotated[int, Field(ge=1)]
    bbox: VisualBbox
    image_sha256: Sha256Hex
    pixel_width: Annotated[int, Field(ge=1)]
    pixel_height: Annotated[int, Field(ge=1)]
    dpi: Annotated[int, Field(ge=1)]


# ``schema`` is the document's own version key. Pydantic warns that it shadows the deprecated
# ``BaseModel.schema`` method; the key is part of the frozen shape (8c §1), so the warning is
# suppressed here rather than renaming the field away from the contract.
with warnings.catch_warnings():
    warnings.filterwarnings("ignore", message='Field name "schema"', category=UserWarning)

    class Visuals(ContractModel):
        """The ``visuals.json`` document: its version and its closed set of regions."""

        contract_id: ClassVar[str] = CONTRACT_ID

        schema: Literal["martes.visuals/1"]  # type: ignore[assignment]
        figures: tuple[VisualRegion, ...]

        @model_validator(mode="after")
        def _no_duplicate_regions(self) -> Self:
            keys = [(region.page, region.bbox) for region in self.figures]
            if len(set(keys)) != len(keys):
                raise PydanticCustomError(
                    "visuals_duplicate_region", "one region per (page, bbox)"
                )
            return self


def parse_visuals(raw: str | bytes) -> Visuals:
    """The one closed parse of a ``visuals.json`` document (``S84b`` and ``S70`` both call it).

    Any failure — unparseable JSON, wrong schema, extra or missing key, wrong type, a
    non-finite or negative ``bbox``, a ``page`` below 1, a non-hex ``image_sha256``, a pixel
    size below 1, or a duplicate ``(page, bbox)`` — raises :class:`ContractInvalid` with a
    fixed reason code. ``page`` is bounded above by the sidecar's page count at the caller
    (this parse has no page count); below by 1 here.
    """
    return Visuals.from_untrusted_json(raw)
