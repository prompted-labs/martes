"""``martes.entity``: the deterministic material key and its merge path (design §B.3; plan S12).

Pure functions only. :mod:`martes.entity.key` normalizes a mention to a composition key and
derives the entity id the key names; :mod:`martes.entity.merge` proposes the one model-assisted
path the DoD permits, refuses a merge that would override a deterministic key, and moves a merge
through review. The recorded rows live in :mod:`martes.state.entity_merge_schema`; this package
imports no store.
"""

from martes.entity.key import (
    COMPOSITE_SEPARATOR,
    KEY_SEPARATOR,
    MORPHOLOGY_DESCRIPTORS,
    MORPHOLOGY_DESCRIPTORS_VERSION,
    RESOLUTION_REASONS,
    MaterialResolution,
    ResolvedMaterial,
    UnresolvedMaterial,
    material_entity_id,
    material_key,
    resolve_mention,
)
from martes.entity.merge import (
    MERGE_REFUSAL_REASONS,
    MergeOutcome,
    MergeRefusal,
    merge_entity_id,
    propose_merge,
    with_review_status,
)

__all__ = [
    "COMPOSITE_SEPARATOR",
    "KEY_SEPARATOR",
    "MERGE_REFUSAL_REASONS",
    "MORPHOLOGY_DESCRIPTORS",
    "MORPHOLOGY_DESCRIPTORS_VERSION",
    "RESOLUTION_REASONS",
    "MaterialResolution",
    "MergeOutcome",
    "MergeRefusal",
    "ResolvedMaterial",
    "UnresolvedMaterial",
    "material_entity_id",
    "material_key",
    "merge_entity_id",
    "propose_merge",
    "resolve_mention",
    "with_review_status",
]
