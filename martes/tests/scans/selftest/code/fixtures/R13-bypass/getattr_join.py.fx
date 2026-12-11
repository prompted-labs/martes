import martes.egress.services as s

def f(e):
    return getattr(s, '_'.join(['info', 'probe', 'degraded']))(e, service='optimade-x')
