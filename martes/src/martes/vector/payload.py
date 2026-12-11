"""The closed per-kind Qdrant payload (design §B.5; plan S18).

One contract id, two shapes. ``martes.vector_point/1`` already fixes each field and the
per-kind validator that makes the union closed (a claim point cannot carry a crop field and the
reverse); this module does not restate that validation. It derives the two **payload sets** from
the contract and is the only place that turns a ``VectorPoint`` into the dict Qdrant stores and
back, so the wire shape and the readback cannot drift from ``vector_point.py``:

* ``CLAIM_PAYLOAD_FIELDS`` / ``CROP_PAYLOAD_FIELDS`` are the closed key sets. They partition the
  contract's fields, and a test asserts that partition against ``VectorPoint.model_fields`` — a
  field added to the contract without a decision here turns that test red rather than silently
  appearing in (or vanishing from) the payload.
* :func:`payload_for` emits only the point's own kind's keys, plus ``contract_id``. A field that
  is absent in the point's own half is omitted rather than stored as a null — ``section`` is
  optional for a claim — so the metadata sink never carries a nullable bag, and a reader gets
  the contract's own default back when the key is missing.
* :func:`point_from_payload` requires the contract id and hands the rest to the contract's own
  ``from_untrusted`` validator, which refuses an unknown field, a foreign-kind field and a
  missing one with fixed codes. There is exactly one validator, not two that can disagree.

Nothing here holds the claim text, the crop image or a caption: the payload carries the hashes
and the span reference only (design §B.10.1, the metadata sink).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final, cast

from martes.contracts._base import ContractInvalid
from martes.contracts.vector_point import CONTRACT_ID, PointKind, VectorPoint

__all__ = [
    "CLAIM_PAYLOAD_FIELDS",
    "CROP_PAYLOAD_FIELDS",
    "PAYLOAD_FIELDS_BY_KIND",
    "claim_payload",
    "crop_payload",
    "payload_for",
    "point_from_payload",
]

_COMMON_FIELDS: Final = frozenset(
    {
        "kind",
        "graph_node_id",
        "publication_id",
        "publication_origin",
        "doi",
        "document_id",
        "page",
        "origin",
        "embedding_tag",
        "embedding_digest",
        "embedding_dim",
        "embedding_source",
    }
)

CLAIM_PAYLOAD_FIELDS: Final = _COMMON_FIELDS | frozenset(
    {
        "claim_id",
        "sentence_hash",
        "span_id",
        "section",
        "claim_text_sha256",
        "prompt_id",
        "prompt_version",
        "model_tag",
    }
)

CROP_PAYLOAD_FIELDS: Final = _COMMON_FIELDS | frozenset(
    {"crop_id", "image_sha256", "caption_sha256", "detector_version"}
)

PAYLOAD_FIELDS_BY_KIND: Final[Mapping[PointKind, frozenset[str]]] = {
    "claim": CLAIM_PAYLOAD_FIELDS,
    "crop": CROP_PAYLOAD_FIELDS,
}

# The key order of design §B.5's two JSON blocks, with ``contract_id`` first. A stable order is
# what makes a stored payload byte-comparable across runs; it is not part of the contract.
_ORDER_BY_KIND: Final[Mapping[PointKind, tuple[str, ...]]] = {
    "claim": (
        "kind",
        "claim_id",
        "graph_node_id",
        "publication_id",
        "publication_origin",
        "doi",
        "document_id",
        "sentence_hash",
        "span_id",
        "page",
        "section",
        "origin",
        "claim_text_sha256",
        "embedding_tag",
        "embedding_digest",
        "embedding_dim",
        "embedding_source",
        "prompt_id",
        "prompt_version",
        "model_tag",
    ),
    "crop": (
        "kind",
        "crop_id",
        "graph_node_id",
        "publication_id",
        "publication_origin",
        "doi",
        "document_id",
        "page",
        "origin",
        "image_sha256",
        "caption_sha256",
        "embedding_tag",
        "embedding_digest",
        "embedding_dim",
        "embedding_source",
        "detector_version",
    ),
}


def payload_for(point: VectorPoint) -> dict[str, object]:
    """The point's closed payload: its own kind's keys only, plus the contract id.

    ``point`` is a validated ``VectorPoint``. The explicit field set is the fence: a key that is
    not in the point's kind's set is never read from the model, even if a future field appears
    there. An absent optional field (``section`` on a claim) is omitted, not nulled.
    """
    fields = PAYLOAD_FIELDS_BY_KIND[point.kind]
    dumped = point.model_dump()
    payload: dict[str, object] = {"contract_id": CONTRACT_ID}
    for name in _ORDER_BY_KIND[point.kind]:
        if name not in fields:
            continue
        value = dumped[name]
        if value is not None:
            payload[name] = value
    return payload


def claim_payload(point: VectorPoint) -> dict[str, object]:
    """The claim payload, refusing a crop point (an explicit per-kind door for the caller)."""
    if point.kind != "claim":
        raise ValueError("a claim payload needs a claim point")
    return payload_for(point)


def crop_payload(point: VectorPoint) -> dict[str, object]:
    """The crop payload, refusing a claim point (an explicit per-kind door for the caller)."""
    if point.kind != "crop":
        raise ValueError("a crop payload needs a crop point")
    return payload_for(point)


def point_from_payload(payload: Mapping[str, object]) -> VectorPoint:
    """Validate a stored payload back into ``martes.vector_point/1``.

    The contract id must be exactly this contract's; the kind must be one of the two; and the
    keys must be a subset of that kind's closed set. The contract's own validator then applies
    every per-kind rule, so this function adds no second reading of the shape.
    """
    data = dict(payload)
    if data.pop("contract_id", None) != CONTRACT_ID:
        raise ContractInvalid(CONTRACT_ID, "point_contract_id", 1)
    kind = data.get("kind")
    if not isinstance(kind, str) or kind not in PAYLOAD_FIELDS_BY_KIND:
        raise ContractInvalid(CONTRACT_ID, "point_kind_unknown", 1)
    foreign = frozenset(data) - PAYLOAD_FIELDS_BY_KIND[cast(PointKind, kind)]
    if foreign:
        raise ContractInvalid(CONTRACT_ID, "point_payload_extra", len(foreign))
    return VectorPoint.from_untrusted(data)
