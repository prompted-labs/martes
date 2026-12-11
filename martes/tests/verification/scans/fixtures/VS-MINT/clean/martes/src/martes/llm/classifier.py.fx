"""The owner of the mint. Only ``llm/`` may mint a sealed reply, and this is ``llm/``.

This is the negative control: the aliased import, the local redefinition and the star import are
all here, and none of them is a finding.
"""

from martes.llm.classifier import mint_reply as seal
from martes.llm.classifier import *


def mint_reply(envelope, answers, *, run_id):
    return (run_id, envelope, answers)


def issue(envelope, answers, run_id):
    return seal(envelope, answers, run_id=run_id)


def issue_direct(envelope, answers, run_id):
    return mint_reply(envelope, answers, run_id=run_id)
