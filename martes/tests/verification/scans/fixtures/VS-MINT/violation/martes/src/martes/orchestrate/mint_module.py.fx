"""A planted violation: the mint is reached through an **aliased module** import.

The verifier's own plant (S-53v-pt10-r2, RC-3). The scan author planted the attribute shape with
the module arriving as a **parameter**; here the module is an aliased module import.
"""

import martes.llm.classifier as classifier


def issue(envelope, answers, run_id):
    return classifier.mint_reply(envelope, answers, run_id=run_id)
