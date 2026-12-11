import weakref
from typing import Final

_MINTED: weakref.WeakSet = weakref.WeakSet()
_MINT: Final = object()


def reply_minted(value) -> bool:
    return value in _MINTED


def mint_reply(envelope, answers, *, run_id):
    # the one builder of a sealed reply, inside ``llm/`` (S-50r): the keyword's ``_mint`` is the
    # private mint key, and the class refuses anything else.
    return _build(envelope, answers, run_id=run_id, _mint=_MINT)


def _build(envelope, answers, *, run_id, _mint):
    assert _mint is _MINT
    return (run_id, envelope, answers)
