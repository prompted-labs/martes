"""Deterministic Qdrant point ids (design §B.5; plan S18).

A point id is a version-5 UUID over the design's fixed origin and the point's kind and local id::

    uuid5(NAMESPACE_URL, "https://martes.invalid/claim/" + claim_id)
    uuid5(NAMESPACE_URL, "https://martes.invalid/crop/"  + crop_id)

The same claim or crop always yields the same id, so a re-run upserts onto the same point rather
than duplicating it; and two different nodes cannot collide short of a UUIDv5 collision, because
the kind and the local id (itself a sha256 over the publication and provenance) are both in the
hashed name. ``claim_id`` and ``crop_id`` already contain the publication, so the same local id
cannot recur under another publication.

The id is returned as the canonical lowercase string. ``martes.claim_set/1``'s ``PointId`` type
pins exactly that form — version 5 in the third group, RFC 4122 variant in the fourth — which is
what ``uuid5`` produces.

:func:`point_id_for_node` is the graph-side door: it parses the local id out of the publication
node IRI the graph wrote (``<graph>/claim/clm_…``) and derives the same id, so a point can be
found from its graph node without an index. An IRI that is not the kind's node shape raises
``InvalidPointId`` rather than deriving an id from an arbitrary string.
"""

from __future__ import annotations

import re
import uuid
from typing import Final, cast

from martes.contracts.vector_point import PointKind, VectorPoint
from martes.vector.errors import InvalidPointId

__all__ = [
    "POINT_NAMESPACE",
    "local_id_for_node",
    "point_id_for",
    "point_id_for_node",
    "point_id_for_point",
]

POINT_NAMESPACE: Final = uuid.NAMESPACE_URL
_POINT_URL: Final = "https://martes.invalid/{kind}/{local_id}"

_LOCAL_ID: Final = {
    "claim": re.compile(r"clm_[0-9a-f]{32}", re.ASCII),
    "crop": re.compile(r"crp_[0-9a-f]{32}", re.ASCII),
}
_NODE_ID: Final = {
    "claim": re.compile(
        r"https://martes\.invalid/publication/pub_[0-9a-f]{32}/claim/(clm_[0-9a-f]{32})",
        re.ASCII,
    ),
    "crop": re.compile(
        r"https://martes\.invalid/publication/pub_[0-9a-f]{32}/crop/(crp_[0-9a-f]{32})",
        re.ASCII,
    ),
}


def _checked_kind(kind: object) -> PointKind:
    if not isinstance(kind, str) or kind not in _LOCAL_ID:
        raise InvalidPointId()
    return cast(PointKind, kind)


def point_id_for(kind: PointKind, local_id: str) -> str:
    """The point id of one kind's local id (``clm_…`` or ``crp_…``); no other shape is accepted."""
    kind = _checked_kind(kind)
    if _LOCAL_ID[kind].fullmatch(local_id) is None:
        raise InvalidPointId()
    name = _POINT_URL.format(kind=kind, local_id=local_id)
    return str(uuid.uuid5(POINT_NAMESPACE, name))


def point_id_for_point(point: VectorPoint) -> str:
    """The point id of a validated point, derived from its own claim/crop id."""
    if point.kind == "claim":
        if point.claim_id is None:  # guaranteed by the contract; keeps mypy honest
            raise InvalidPointId()
        return point_id_for("claim", point.claim_id)
    if point.crop_id is None:
        raise InvalidPointId()
    return point_id_for("crop", point.crop_id)


def local_id_for_node(kind: PointKind, graph_node_id: str) -> str:
    """The ``clm_…``/``crp_…`` local id inside the kind's publication-node IRI."""
    kind = _checked_kind(kind)
    match = _NODE_ID[kind].fullmatch(graph_node_id)
    if match is None:
        raise InvalidPointId()
    return match.group(1)


def point_id_for_node(kind: PointKind, graph_node_id: str) -> str:
    """The point id derived from a graph node IRI, without consulting the store."""
    return point_id_for(kind, local_id_for_node(kind, graph_node_id))
