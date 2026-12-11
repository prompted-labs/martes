from martes.egress import info_probe_degraded as ok

def f(e):
    return ok(e, service='optimade-x')
