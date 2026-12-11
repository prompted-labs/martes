"""PT-10 configurations over the one product call path (G1 amendment 1 sections 3.1, 3.2 and 5).

**Retired with the seam (S-52a-r; design round-3 sections 9.3 and 11.1) -- recorded, not silently
deleted.** ``Variant(seed, think, num_predict, format_on)`` and its test-seam monkey-patching of
``read_classifier_options``/``build_body`` retired: the classifier call is the closed
``{model, state, questions, keep_alive}`` body on ``/v1/systemone`` (S-40r). There is no
``format`` key to remove, no options file to patch (``read_classifier_options`` and
``ClassifierOptions`` are gone), and no ``think`` surface. The head ignores sampler options
(G1a6 section 2.2.8), so P4's "changed seed" limb is not applicable as written; the same-body
repeat (n >= 3) replaces it (G1a6 section 5 (c)), and the canary runs in the only configuration
that exists (G1a6 section 5.1). The pre-registered ``diag-noformat`` diagnostic configuration
lost its purpose and is retired with it; the harness's ``diagnostic_pass`` records that
retirement instead of sending anything. The old module's refusal names, all gone with it:
``variant_nested`` (nested contexts), ``product_seed_not_s1`` (the shipped-seed assertion),
``pt10_options_*`` (the option overrides).

**What survives, and why.** ``S1``/``S2`` remain the pass-sequence labels of P1-P4
(``proving.pt10.passes``): the pass structure -- member set, ids, splits and pass layout -- is
the comparability claim across the seam change (G1a6 section 5.1); the label values are
unchanged, but the request carries no seed. ``assert_product_seed`` is gone with the shipped
seed it asserted: G-id's identity check now carries what the seed assertion used to gate (tag,
digest, plain name, no remote fields).

Every former consumer is re-pointed: ``passes``, ``run``, ``synthetic`` and the case
inputs/fixture modules and their tests carry no ``Variant`` and open no monkey-patch context
(census design round-3 sections 12.3/12.4, rows 45 and 64-70). The verification mirror's own
re-point is S-53v-pt10-r2's (RC-1); its retired-``Variant`` finding text is likewise theirs (row
72). This module is imported only from the proving side: product modules never import it.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "S1",
    "S2",
]

# The pass-sequence labels (amendment 1 section 3.1): P1-P3 carry ``S1``, P4 carried the changed
# seed ``S2``. On the numeric seam the values are labels only -- the request body carries no seed
# (design round-3 section 3.3). The values are unchanged from the S-52a harness so the pass and
# event records stay comparable with the harness's own prior records.
S1: Final = 20261129
S2: Final = 20261130
