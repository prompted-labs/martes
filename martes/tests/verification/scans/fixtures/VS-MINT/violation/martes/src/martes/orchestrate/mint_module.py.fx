"""A planted violation: the mint is reached through an **aliased module** import.

A further plant. The first scan planted the attribute shape with
the module arriving as a **parameter**; here the module is an aliased module import.
"""

import martes.llm.classifier as classifier


def issue(envelope, answers, run_id):
    return classifier.mint_reply(envelope, answers, run_id=run_id)
