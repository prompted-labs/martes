"""The M3 vector surface: embedding identity and the Qdrant store (plan S17–S18; D7).

``identity`` is the boot assertion for the local embedding role: the configured tag's
``/api/tags`` digest must equal the site pin, ``/api/embed`` must return exactly 768 floats, and
an image must move the vector. A text-only tag fails the last limb.

``store`` is the Qdrant side: the two collections (``martes_claims``, ``martes_crops``), the
preflight that creates an absent collection at 768/Cosine and refuses any other configuration
with exit 6, deterministic ``uuid5`` point ids, the closed per-kind payload, upsert, the
per-publication count assertion and the id round-trip against the graph.

``identity`` imports ``martes.llm.client`` only for typing so the product import graph stays
one-way (``vector`` → ``llm``, never ``llm`` → ``vector``).
"""

from __future__ import annotations

from martes.vector.errors import (
    COLLECTION_CONFIG_MISMATCH_REASON,
    EMBEDDING_IDENTITY_REASON,
    CollectionConfigMismatch,
    EmbeddingIdentityMismatch,
    InvalidPointId,
    PointCountMismatch,
    PointGraphMismatch,
    VectorStoreError,
    VectorStoreNotReady,
)
from martes.vector.graph_index import GraphNodeIndex, OxigraphNodeIndex
from martes.vector.identity import (
    BOOT_IMAGE_FIXTURE,
    BOOT_TEXT,
    EMBEDDING_DIMENSION,
    EmbeddingIdentity,
    assert_embedding_identity,
)
from martes.vector.payload import (
    CLAIM_PAYLOAD_FIELDS,
    CROP_PAYLOAD_FIELDS,
    claim_payload,
    crop_payload,
    payload_for,
    point_from_payload,
)
from martes.vector.points import (
    local_id_for_node,
    point_id_for,
    point_id_for_node,
    point_id_for_point,
)
from martes.vector.store import (
    CLAIMS_COLLECTION,
    COLLECTION_BY_KIND,
    COLLECTIONS,
    CROPS_COLLECTION,
    VECTOR_DIMENSION,
    PendingPoint,
    StoredPoint,
    VectorStore,
)

__all__ = [
    "BOOT_IMAGE_FIXTURE",
    "BOOT_TEXT",
    "CLAIM_PAYLOAD_FIELDS",
    "CLAIMS_COLLECTION",
    "COLLECTION_BY_KIND",
    "COLLECTION_CONFIG_MISMATCH_REASON",
    "COLLECTIONS",
    "CROP_PAYLOAD_FIELDS",
    "CROPS_COLLECTION",
    "EMBEDDING_DIMENSION",
    "EMBEDDING_IDENTITY_REASON",
    "VECTOR_DIMENSION",
    "CollectionConfigMismatch",
    "EmbeddingIdentity",
    "EmbeddingIdentityMismatch",
    "GraphNodeIndex",
    "InvalidPointId",
    "OxigraphNodeIndex",
    "PendingPoint",
    "PointCountMismatch",
    "PointGraphMismatch",
    "StoredPoint",
    "VectorStore",
    "VectorStoreError",
    "VectorStoreNotReady",
    "assert_embedding_identity",
    "claim_payload",
    "crop_payload",
    "local_id_for_node",
    "payload_for",
    "point_from_payload",
    "point_id_for",
    "point_id_for_node",
    "point_id_for_point",
]
