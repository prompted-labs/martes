"""A planted violation: the mint is **redefined locally**, outside ``llm/``, and called.

The verifier's own plant (S-53v-pt10-r2, RC-3). The scan author planted a local redefinition for
the *route* symbol; this one is the **mint**, whose owner is ``llm/``.
"""


def mint_reply(envelope, answers, *, run_id):
    return (run_id, envelope, answers)


def issue(envelope, answers, run_id):
    return mint_reply(envelope, answers, run_id=run_id)
