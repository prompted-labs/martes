import martes.egress.services as s
N = 'info_probe'

def f(e):
    return vars(s)[f'{N}_degraded'](e, service='optimade-x')
