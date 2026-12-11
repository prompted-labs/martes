from martes.egress import info_probe_degraded


def _optimade_failure(client, error):
    if info_probe_degraded(error, service=client.service_id):
        return 1
    return 0


def other(error):
    return info_probe_degraded(error, service="x")
