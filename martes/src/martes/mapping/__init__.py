"""The mapping layer: the global ``term_mapping/1`` log and the cross-paper query path (V10).

The log is the ``term_mappings`` state table (DDL owned by V2) plus one keyed ``term_mapping``
audit row per append; ``mapping_digest`` is the audit row's HMAC ``row_hash``. Activation is
code's rule: ``exact_label`` (deterministic same-kind label fold) and ``review_confirmed`` (only
for the publications named in ``confirmed_for``) are active, ``mapped_core`` is model-proposed and
inert, and ``refused`` revokes. Unmappable terms stay local and are returned in a separate
``unmapped`` bucket, never guessed and never silently unioned into an answer.
"""

from __future__ import annotations

from martes.mapping.activation import TermView, active_target, effective_views
from martes.mapping.core import (
    CoreIdentity,
    canonical_label,
    core_identities,
    exact_label_target,
    is_core_target,
    target_kind_for,
    target_ref_for,
    unit_local,
)
from martes.mapping.errors import MappingRefused
from martes.mapping.log import (
    MappingAppend,
    append_mapping,
    created_at_now,
    mapping_log_head,
    revoke_mapping,
)
from martes.mapping.mapping_pass import MappingPassResult, MappingRefusal, run_mapping_pass
from martes.mapping.query import (
    cross_paper_answer,
    paper_term_triples,
    paper_vocabulary_of_publication,
)
from martes.mapping.results import CrossPaperAnswer, MappedTerm, TermTriple, UnmappedTerm

__all__ = [
    "CoreIdentity",
    "CrossPaperAnswer",
    "MappedTerm",
    "MappingAppend",
    "MappingPassResult",
    "MappingRefusal",
    "MappingRefused",
    "TermTriple",
    "TermView",
    "UnmappedTerm",
    "active_target",
    "append_mapping",
    "canonical_label",
    "core_identities",
    "created_at_now",
    "cross_paper_answer",
    "effective_views",
    "exact_label_target",
    "is_core_target",
    "mapping_log_head",
    "paper_term_triples",
    "paper_vocabulary_of_publication",
    "revoke_mapping",
    "run_mapping_pass",
    "target_kind_for",
    "target_ref_for",
    "unit_local",
]
