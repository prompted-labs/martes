import martes.egress.services as s

def f(e):
    return s.info_probe_degraded(e, service='optimade-x')
