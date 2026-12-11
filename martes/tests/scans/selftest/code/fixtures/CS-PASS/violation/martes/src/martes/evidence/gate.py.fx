from martes.contracts import StructuredInputPass
from martes.contracts import StructuredInputPass as SIP


def a():
    return StructuredInputPass(kind="x")


def b():
    return SIP.from_fixture("f")


def c():
    return StructuredInputPass.model_construct()


class Sub(StructuredInputPass):
    ...


def d():
    return SIP(kind="y")
