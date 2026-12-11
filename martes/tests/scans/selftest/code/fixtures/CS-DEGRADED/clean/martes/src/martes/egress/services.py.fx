def info_probe_degraded(error, *, service):
    return False


class InfoProbe:
    degraded: bool


class OptimadeClient:
    def probe(self, error):
        return info_probe_degraded(error, service="x")

    def flag(self, p):
        return p.degraded
