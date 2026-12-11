from martes.egress import DaemonZone, EgressTransport, egress_client, pin_daemon_endpoint
from martes.llm.roles import SYSTEMONE_PATH


class DaemonClient:
    def __init__(self, http):
        self._http = http

    @classmethod
    async def connect(cls, config, policy, audit):
        endpoint = await pin_daemon_endpoint(config.url)
        transport = EgressTransport(policy=policy, zone=DaemonZone(endpoint), audit=audit)
        return cls(egress_client(transport))

    async def tags(self):
        return await self._http.get("/api/tags")

    async def decide(self, body):
        # the one route, spoken only from here (amendment 5): the constant comes from llm/roles
        return await self._http.post(SYSTEMONE_PATH, content=body)

    def lookup(self):
        return getattr(self, "_http")
