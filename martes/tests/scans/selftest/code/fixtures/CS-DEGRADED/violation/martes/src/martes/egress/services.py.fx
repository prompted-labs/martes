def info_probe_degraded(error, *, service):
    return False


class OptimadeClient:
    def probe(self, error):
        return info_probe_degraded(error, service="x")


def stray(error):
    return info_probe_degraded(error, service="x")
