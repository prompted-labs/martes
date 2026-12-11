"""A planted second client: it builds its own transport to the systemone route."""

from martes.llm.roles import SYSTEMONE_PATH


class SecondClient:
    def __init__(self, http):
        self._http = http

    async def decide(self, body):
        return await self._http.post(SYSTEMONE_PATH, content=body)

    async def decide_via_module(self, roles, body):
        return await self._http.post(roles.SYSTEMONE_PATH, content=body)

    def reflect(self, mod):
        return getattr(mod, "SYSTEMONE_PATH")
