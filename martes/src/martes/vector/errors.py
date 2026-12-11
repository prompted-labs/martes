"""The named errors of the vector package (plan S17–S18; design §B.5, §B.9.2, §B.9.4).

``EmbeddingIdentityMismatch`` is the boot assertion's refusal: the configured embedding model is
not the identity S03 measured. It subclasses ``ModelIdentityChanged`` so ``martes.cli`` maps it
to exit 6 by class name (``exit_codes.NAMED_ERROR_EXIT_CODES``) without a second table entry —
a local model whose identity is wrong is a configuration error, and a run that cannot establish
its vector space must refuse rather than write points in the wrong one.

``CollectionConfigMismatch`` is the collection preflight's refusal (design §B.9.2): an existing
collection is not ``(size=768, distance=Cosine)``. It subclasses ``ConfigError`` for the same
reason — exit 6 by class name, with no second table entry — and its ``reason_code`` is exactly
``collection_config_mismatch``. The preflight raises it **before** any point is written; the
store's ``upsert`` additionally refuses to run before a successful preflight, so "no point
written" does not depend on the caller's ordering.

The other classes extend ``VectorStoreError`` and carry no stored value: a point/graph mismatch
(absent node, wrong type, or an id that does not derive from its node), a count that does not
match the publication's claims/crops, an unready store, and an id built from a malformed node.
Their ``reason_code`` is what the stage row records. Messages are fixed and carry no IRI, id,
payload or vector: the C-23 filter reduces an exception to its type and ``reason_code`` anyway,
and the fixed text keeps every other reader equally safe.
"""

from __future__ import annotations

from typing import Final

from martes.config.errors import ConfigError
from martes.llm.errors import ModelIdentityChanged

__all__ = [
    "COLLECTION_CONFIG_MISMATCH_REASON",
    "EMBEDDING_IDENTITY_REASON",
    "CollectionConfigMismatch",
    "EmbeddingIdentityMismatch",
    "InvalidPointId",
    "PointCountMismatch",
    "PointGraphMismatch",
    "VectorStoreError",
    "VectorStoreNotReady",
]

EMBEDDING_IDENTITY_REASON: Final = "embedding_identity_mismatch"
COLLECTION_CONFIG_MISMATCH_REASON: Final = "collection_config_mismatch"
_LIMBS: Final = frozenset({"pin", "digest", "dimension", "image"})


class EmbeddingIdentityMismatch(ModelIdentityChanged):
    """The embedding model is not the identity S03 measured (exit 6; design §B.9.4)."""

    reason_code = EMBEDDING_IDENTITY_REASON

    def __init__(self, limb: str) -> None:
        if limb not in _LIMBS:
            raise ValueError("unknown embedding identity limb")
        super().__init__("embedding", EMBEDDING_IDENTITY_REASON, possible_disclosure=False)
        self.limb = limb


class CollectionConfigMismatch(ConfigError):
    """An existing Qdrant collection is not ``(768, Cosine)`` (exit 6; design §B.9.2).

    The key names the fixed setting, not the collection: the collection's name is one of the
    two constants in ``vector.store`` and the stage row already carries the stage. ``collection``
    is kept beside the message for the caller and the test, never inside it.
    """

    reason_code = COLLECTION_CONFIG_MISMATCH_REASON

    def __init__(self, collection: str) -> None:
        super().__init__(
            "qdrant.collection",
            layer="environment",
            reason_code=COLLECTION_CONFIG_MISMATCH_REASON,
            message="collection configuration mismatch",
        )
        self.collection = collection


class VectorStoreError(Exception):
    """Base of the Qdrant store's refusals. ``reason_code`` names the failure; messages fixed."""

    reason_code = "vector_store_error"


class VectorStoreNotReady(VectorStoreError):
    """A write was attempted before the collection preflight succeeded (no point is written)."""

    reason_code = "collection_preflight_required"

    def __init__(self) -> None:
        super().__init__("the collection preflight has not succeeded")


class PointGraphMismatch(VectorStoreError):
    """A point does not resolve to its graph node, or the node does not resolve back (D7)."""

    reason_code = "point_graph_mismatch"

    def __init__(self) -> None:
        super().__init__("a vector point and its graph node do not resolve to each other")


class PointCountMismatch(VectorStoreError):
    """A collection's point count is not the publication's publishable/published count (D7)."""

    reason_code = "point_count_mismatch"

    def __init__(self) -> None:
        super().__init__("a collection's point count is not the publication's count")


class InvalidPointId(VectorStoreError):
    """A graph node IRI does not have the kind's node shape, so no point id can derive."""

    reason_code = "point_id_invalid"

    def __init__(self) -> None:
        super().__init__("a graph node does not have the shape its kind requires")
