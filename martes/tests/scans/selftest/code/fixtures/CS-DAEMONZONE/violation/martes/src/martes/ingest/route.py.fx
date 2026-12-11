"""A planted second definition: the route is re-spoken with a local alias and a literal."""

SYSTEMONE_PATH = "/v1/systemone"


async def post(http, body):
    return await http.post(SYSTEMONE_PATH, content=body)
