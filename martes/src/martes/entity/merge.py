"""The model-assisted merge: deterministic failure only, provenance, review (design §2.5; plan S12).

A merge is proposed only when at least one source mention has **no** deterministic key. The merge
is anchored to the exactly one deterministic key among its sources, so the row's key is
recomputable from the sources' mentions; two differing deterministic keys refuse the merge
outright and can never be overridden. The merged identity gets its own ``mat_`` id derived from
its rule, key and source ids (never the id of a source), starts ``pending``, and is publishable
only once a review moves it to ``confirmed`` (design H-2: the publish gate is the conjunction of
verification and merge review).

**What is refused, and why.** ``merge_without_recomputable_key`` is the case where every source is
a name with no formula: there is no exact key to anchor the merge to, so D4's "a transitive merge
chain without an exact key fails" applies and the names stay distinct. ``merge_not_needed`` is
the case where every source already resolves deterministically — the deterministic key did not
fail, so no model-assisted path may run. ``merge_conflicting_deterministic_key`` is two different
compositions: never merged, never overridden. ``merge_source_collision`` is the defensive refusal
of an id that would make the identity its own source.

**The store is elsewhere.** This module is pure (design P-4: ``martes.entity`` needs no store for
D4's arm). The recorded merge rows are ``martes.state.entity_merge_schema``; the review row for an
unresolved mention is the extraction stage's ``review`` table.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from martes.contracts._types import EntityId, MaterialKey, ReasonCode
from martes.contracts.entity_identity import EntityIdentity, ReviewStatus

from .key import ResolvedMaterial, UnresolvedMaterial, resolve_mention

__all__ = [
    "MERGE_REFUSAL_REASONS",
    "MergeOutcome",
    "MergeRefusal",
    "merge_entity_id",
    "propose_merge",
    "with_review_status",
]

MERGE_REFUSAL_REASONS: Final[frozenset[str]] = frozenset(
    {
        "merge_conflicting_deterministic_key",
        "merge_not_needed",
        "merge_source_collision",
        "merge_sources_insufficient",
        "merge_without_recomputable_key",
    }
)


@dataclass(frozen=True, slots=True)
class MergeRefusal:
    """A merge the deterministic rules refuse; the source entity ids stay distinct."""

    reason_code: ReasonCode
    source_entity_ids: tuple[EntityId, ...]


MergeOutcome = EntityIdentity | MergeRefusal


def merge_entity_id(
    *,
    rule_id: str,
    material_key: MaterialKey,
    source_entity_ids: Sequence[EntityId],
) -> EntityId:
    """The merged identity's own id: a hash of the rule, the exact key and the sorted sources."""
    payload = "\x1f".join(("merge", rule_id, material_key, *sorted(source_entity_ids)))
    return "mat_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def propose_merge(
    mentions: Sequence[str],
    *,
    rule_id: str,
    rule_version: str,
    prompt_id: str,
    prompt_version: str,
    model_tag: str,
    evidence_ids: Sequence[str] = (),
    review_status: ReviewStatus = "pending",
    created_at: str | None = None,
) -> MergeOutcome:
    """Propose one model-assisted merge; return the contract row or the closed refusal.

    ``mentions`` are the source mentions (the extraction value's or claim's ``material_mention``).
    A mention without a deterministic key may be aliased to a formula; the formula supplies the
    one exact key the row records. The row carries the rule, prompt and model provenance the
    contract requires, and starts ``pending`` unless the caller passes a review outcome.
    """
    distinct = tuple(dict.fromkeys(mentions))
    if len(distinct) < 2:
        return MergeRefusal("merge_sources_insufficient", ())
    resolutions = tuple(resolve_mention(mention) for mention in distinct)
    resolved = tuple(r for r in resolutions if isinstance(r, ResolvedMaterial))
    unresolved = tuple(r for r in resolutions if isinstance(r, UnresolvedMaterial))
    source_ids = tuple(sorted({r.entity_id for r in resolved}))
    keys = {r.material_key for r in resolved}
    if len(keys) > 1:
        return MergeRefusal("merge_conflicting_deterministic_key", source_ids)
    if not keys:
        return MergeRefusal("merge_without_recomputable_key", source_ids)
    if not unresolved:
        return MergeRefusal("merge_not_needed", source_ids)
    key = next(iter(keys))
    entity_id = merge_entity_id(
        rule_id=rule_id, material_key=key, source_entity_ids=source_ids
    )
    if entity_id in source_ids:  # defensive: an identity is not its own source (the contract)
        return MergeRefusal("merge_source_collision", source_ids)
    return EntityIdentity(
        entity_id=entity_id,
        material_key=key,
        model_assisted=True,
        source_entity_ids=list(source_ids),
        rule_id=rule_id,
        rule_version=rule_version,
        evidence_ids=list(evidence_ids),
        review_status=review_status,
        prompt_id=prompt_id,
        prompt_version=prompt_version,
        model_tag=model_tag,
        created_at=created_at or _utc_seconds(),
    )


def with_review_status(identity: EntityIdentity, status: ReviewStatus) -> EntityIdentity:
    """Move a merge through review without moving its id or provenance.

    Only ``review_status`` changes, so a confirmed merge keeps the identity the graph and the
    claims already name. A deterministic identity has no review transition and is refused.
    """
    if not identity.model_assisted:
        raise ValueError("a deterministic identity has no review transition")
    return EntityIdentity.model_validate({**identity.model_dump(), "review_status": status})


def _utc_seconds() -> str:
    """The contract's ``UtcTimestamp``: UTC, second precision."""
    return datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
