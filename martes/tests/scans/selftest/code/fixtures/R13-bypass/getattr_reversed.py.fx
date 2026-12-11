import martes.egress.services as s

def f(e):
    return getattr(s, 'degraded_probe_info'.split('_')[::-1] and '_'.join('degraded_probe_info'.split('_')[::-1]))(e, service='optimade-x')
