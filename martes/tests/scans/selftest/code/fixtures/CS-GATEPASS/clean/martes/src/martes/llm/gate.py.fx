import weakref
from typing import Final

_MINT: Final = object()
_MINTED: weakref.WeakSet = weakref.WeakSet()


class GatePass:
    def __init__(self, *, run_id, _mint=None):
        if _mint is not _MINT:
            raise TypeError("issued by the issuer only")
        self._run_id = run_id
        _MINTED.add(self)

    def carrying(self, *payload):
        return GatePass(run_id=self._run_id, _mint=_MINT)


def gate_pass_minted(value) -> bool:
    return type(value) is GatePass and value in _MINTED


class GatePassIssuer:
    def issue(self, run_id):
        return GatePass(run_id=run_id, _mint=_MINT)
