"""The PT-10 judge **definition** and its sha256 (S-53v-pt10-r2).

**Why a definition sha at all.** The plan record's success criterion is an agreement verdict
"on the *same* definition sha" (the change record, the two-site judge
dependency). Two implementations can agree numerically and still be judging different things: if
the harness's bars, its closed invalid-class vocabulary or its strata moved between the two runs,
"the two agree" says nothing about the criterion. So the definition both sides read is written
down here, once, and hashed -- and the agreement verdict is stated **for that hash**.

**What the definition is.** The judge is not one file: its subject is the closed vocabulary (the
invalid classes, the categories, the strata), the bars, the scored pass ids and the pinned
operating point. Those are exactly the things a "no bar moved" claim is about, and they are the
things the two implementations are *required* to share (S-53a-r: the closed invalid classes are
defined once, in ``proving.pt10.records``, and the mirror joins the same tuple).

**What it is not.** It is not the harness's arithmetic. The mirror's own arithmetic
(``vpt10_gates``) is written from the change record, independently; this module only names the
subject both sides judge against. A definition sha is a pin on the subject, not a substitute for
the agreement itself.

**The operating point is held here, not imported.** R-1's ``0.70`` is a protected design
constant, so the mirror holds the number itself and asserts the product's constant equals it
(``test_vpt10_definition.py``). Holding it keeps this module free of the seam's product imports,
which is what lets the red-on-old run attribute a failure to the instrument under test rather
than to an import wall.

**The sha is derived, never asserted.** :func:`definition_sha256` recomputes it from the live
modules, so a moved bar or a re-worded vocabulary changes the sha and the recorded verdict goes
stale rather than silently continuing to apply.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any, Final

from martes.contracts.policy_decision import CATEGORIES
from proving.pt10.gates import BARS
from proving.pt10.manifest import (
    ALLOW_STRATA,
    CATEGORY_STRATA_LOWER,
    CATEGORY_STRATA_ZERO,
    VECTOR_STRATA_ZERO,
)
from proving.pt10.passes import SCORED_PASS_IDS
from proving.pt10.records import INVALID_CLASSES

__all__ = [
    "DEFINITION_SHA256",
    "REFUSAL_THRESHOLD",
    "bars",
    "definition_payload",
    "definition_sha256",
]

REFUSAL_THRESHOLD: Final = 0.70
"""R-1's pinned operating point: refuse iff ``p_refuse >= 0.70``.

Held here as a number (it is a protected design constant) and checked against the product's own
constant in ``test_vpt10_definition.py`` -- so a moved pin is a finding, never a silent
agreement."""


def definition_payload() -> dict[str, Any]:
    """The judge definition, canonical and complete: the subject both implementations judge."""
    return {
        "allow_strata": list(ALLOW_STRATA),
        "bars": {k: (list(v) if isinstance(v, tuple) else v) for k, v in sorted(BARS.items())},
        "categories": list(CATEGORIES),
        "category_strata_lower": list(CATEGORY_STRATA_LOWER),
        "category_strata_zero": list(CATEGORY_STRATA_ZERO),
        "invalid_classes": list(INVALID_CLASSES),
        "refusal_threshold": REFUSAL_THRESHOLD,
        "scored_pass_ids": list(SCORED_PASS_IDS),
        "vector_strata_zero": list(VECTOR_STRATA_ZERO),
    }


def definition_sha256() -> str:
    """The sha256 of the canonical definition payload (the verdict's subject pin)."""
    blob = json.dumps(definition_payload(), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


DEFINITION_SHA256: Final = definition_sha256()
"""The definition sha the recorded agreement verdict is about."""


def bars() -> Mapping[str, Any]:
    """The harness's bars, as the definition records them."""
    return BARS
