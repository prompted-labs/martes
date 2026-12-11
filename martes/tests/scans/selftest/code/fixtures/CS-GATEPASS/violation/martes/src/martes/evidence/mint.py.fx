import functools

from martes.llm.classifier import mint_reply
from martes.llm.gate import GatePass, GatePassIssuer, _MINT
from martes.llm.gate import GatePass as GP


def a():
    return GatePassIssuer(run_id="r")


def b():
    return GatePass(run_id="r", _mint=_MINT)


def c():
    return GP(run_id="r")


def d():
    return functools.partial(GatePass, run_id="r")


def e():
    return GatePass.__new__(GatePass)


def f(mod):
    return mod._MINT


def g(mod):
    return getattr(mod, "GatePass")


def h(namespace):
    return namespace["GatePassIssuer"]


def i(mod):
    return getattr(mod, "_MINT")


def j(envelope, answers, run_id):
    return mint_reply(envelope, answers, run_id=run_id)


def k(mod, envelope, answers):
    return mod.mint_reply(envelope, answers)


def l(mod):
    return getattr(mod, "mint_reply")


class Sub(GatePass):
    pass

