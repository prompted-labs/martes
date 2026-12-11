"""A planted violation: the mint arrives through a **star** import and is called by name.

A further plant. The first scan planted an explicit import; this
one never names the mint at the import site.
"""

from martes.llm.classifier import *


def issue(envelope, answers, run_id):
    return mint_reply(envelope, answers, run_id=run_id)
