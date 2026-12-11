from martes.egress import info_probe_degraded

def f(e):
    return info_probe_degraded(e, service='optimade-x')
