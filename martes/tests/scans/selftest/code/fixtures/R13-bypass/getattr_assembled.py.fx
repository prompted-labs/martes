import martes.egress.services as s

def f(e):
    return getattr(s, 'info_probe_' + 'degraded')(e, service='optimade-x')
