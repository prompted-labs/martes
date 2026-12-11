from martes.egress import info_probe_degraded


async def _optimade_failure(client, error):
    probe = await client.probe()
    if probe.degraded or info_probe_degraded(error, service=client.service_id):
        return 1
    return 0
