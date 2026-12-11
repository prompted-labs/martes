async def probe(client):
    return await client._http.get("/api/version")
