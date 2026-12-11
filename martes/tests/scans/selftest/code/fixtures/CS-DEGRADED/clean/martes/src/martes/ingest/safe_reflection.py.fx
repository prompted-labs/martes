import martes.egress.services as s


def a():
    return getattr(s, "OptimadeClient")
