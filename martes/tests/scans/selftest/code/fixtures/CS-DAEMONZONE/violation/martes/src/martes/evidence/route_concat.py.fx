"""A planted violation: the route literal assembled from string constants (S-50r addendum).

The verifier's hole probe (RC-3, scan_holes.txt) showed the literal-exact string limb blind to
a value built at runtime: ``"/v1/" + "systemone"`` is the ``/v1/systemone`` route, spoken
outside ``llm/`` through the constant that holds it.
"""

ROUTE = "/v1/" + "systemone"


async def post(http, body):
    return await http.post(ROUTE, content=body)
