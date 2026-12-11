import martes.egress.services as s

N = "info_probe"


def a(e):
    return vars(s)[f"{N}_degraded"](e, service="x")


def b(e):
    name = "_".join("degraded_probe_info".split("_")[::-1])
    return getattr(s, name)(e, service="x")


def c(e, name):
    return s.__dict__[name]
