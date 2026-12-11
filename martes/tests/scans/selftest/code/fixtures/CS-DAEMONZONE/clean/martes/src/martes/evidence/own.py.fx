"""A client of another service: it mentions DaemonZone only here, in prose."""


class MaterialsClient:
    def __init__(self, http):
        self._http = http

    async def get(self, path):
        return await self._http.get(path)
