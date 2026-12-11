"""A planted violation: the mint is **redefined locally**, outside ``llm/``, and called.

A further plant. The first scan planted a local redefinition for
the *route* symbol; this one is the **mint**, whose owner is ``llm/``.
"""


def mint_reply(envelope, answers, *, run_id):
    return (run_id, envelope, answers)


def issue(envelope, answers, run_id):
    return mint_reply(envelope, answers, run_id=run_id)
