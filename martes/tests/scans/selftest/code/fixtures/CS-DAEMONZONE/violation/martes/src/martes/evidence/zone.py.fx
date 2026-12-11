from martes.egress import DaemonZone, EgressTransport
from martes.egress import pin_daemon_endpoint as pin


def build(policy, audit, endpoint):
    zone = DaemonZone(endpoint)
    return EgressTransport(policy=policy, zone=zone, audit=audit)


async def pinned(url):
    return await pin(url)


def via_module(egress, endpoint):
    return egress.DaemonZone(endpoint)


def reach(daemon):
    return daemon._http


def reflect(egress):
    return getattr(egress, "DaemonZone")


def private(client):
    return getattr(client, "_http")
