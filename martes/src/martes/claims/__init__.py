"""The claims lane: Claimify's four stages, claim verification and the publishability gate (S16).

The package consumes the contract types S04 froze and builds nothing new across the S27 seam:

* ``sentences`` -- sentence splitting with context, deterministic from the canonical body and its
  sidecar (D6's first Claimify stage);
* ``documents`` -- the three prompt inputs, in exactly the shapes the shipped prompt assets name;
* ``verification`` -- the post-decomposition gate (``verified``/``contradicted``/``unverifiable``)
  and the publishability conjunction (verified and entity ok and source not disputed and
  provenance resolves) with its single ``withheld_reason``;
* ``stage`` -- the ``claimify`` stage over the S27 seam, its outcome counts and the sink the wire
  pass wires to the graph and vector stores.

The modules import by submodule path until S28 adds the package re-exports (lane rule 2). The
graph stage, the Qdrant point ids and the stage rows are the wire pass's; this package decides
what may be published and leaves the store ids null.
"""

from martes.claims.errors import ClaimError
from martes.claims.sentences import CONTEXT_SENTENCES, ClaimCandidate, claim_candidates
from martes.claims.stage import (
    CLAIMIFY_DECOMPOSE_PROMPT_ID,
    CLAIMIFY_DISAMBIGUATE_PROMPT_ID,
    CLAIMIFY_SELECT_PROMPT_ID,
    ClaimCounts,
    ClaimOutcome,
    ClaimSink,
    ClaimsStage,
    InMemoryClaimSink,
)
from martes.claims.verification import (
    ClaimContext,
    claim_publishability,
    entity_ok,
    provenance_resolves,
    resolve_claim_entity,
    source_value_disputed,
    verify_claim,
)

__all__ = [
    "CLAIMIFY_DECOMPOSE_PROMPT_ID",
    "CLAIMIFY_DISAMBIGUATE_PROMPT_ID",
    "CLAIMIFY_SELECT_PROMPT_ID",
    "CONTEXT_SENTENCES",
    "ClaimCandidate",
    "ClaimContext",
    "ClaimCounts",
    "ClaimError",
    "ClaimOutcome",
    "ClaimSink",
    "ClaimsStage",
    "InMemoryClaimSink",
    "claim_candidates",
    "claim_publishability",
    "entity_ok",
    "provenance_resolves",
    "resolve_claim_entity",
    "source_value_disputed",
    "verify_claim",
]
