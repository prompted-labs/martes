import martes.egress as eg
from martes.egress import info_probe_degraded
from martes.egress.services import info_probe_degraded as ipd


def a(e):
    return info_probe_degraded(e, service="x")


def b(e):
    return eg.info_probe_degraded(e, service="x")


def c():
    return getattr(eg, "info_probe_degraded")


def d():
    return getattr(eg, "info_probe_" + "degraded")
