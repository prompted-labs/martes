"""A planted violation: the sealed reply's mint arrives under an alias and is called here.

The verifier's own plant (S-53v-pt10-r2, RC-3). The scan author planted a **direct** import of
``mint_reply``; this one is an **aliased** import, called under the alias.
"""

from martes.llm.classifier import mint_reply as seal


def issue(envelope, answers, run_id):
    return seal(envelope, answers, run_id=run_id)
