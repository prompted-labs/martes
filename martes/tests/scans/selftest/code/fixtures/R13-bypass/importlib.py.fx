import importlib

def f(e):
    m = importlib.import_module('martes.egress.services')
    return m.__dict__['info_probe_' 'degraded'](e, service='optimade-x')
