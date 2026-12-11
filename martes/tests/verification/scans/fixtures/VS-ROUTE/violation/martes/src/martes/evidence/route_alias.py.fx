"""A planted violation: the route symbol arrives under an alias and is spoken here.

The verifier's own plant (S-53v-pt10-r2, RC-3). The scan author planted a **direct** import of
``SYSTEMONE_PATH``; this one is an **aliased** import, so a scan written only to satisfy that
example would miss it.
"""

from martes.llm.roles import SYSTEMONE_PATH as ROUTE


async def decide(http, body):
    return await http.post(ROUTE, content=body)
