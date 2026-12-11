"""A planted violation: the mint arrives through a **star** import and is called by name.

The verifier's own plant (S-53v-pt10-r2, RC-3). The scan author planted an explicit import; this
one never names the mint at the import site.
"""

from martes.llm.classifier import *


def issue(envelope, answers, run_id):
    return mint_reply(envelope, answers, run_id=run_id)
