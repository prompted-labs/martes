"""A planted violation: the route symbol arrives under an alias and is spoken here.

A further plant. The first scan planted a **direct** import of
``SYSTEMONE_PATH``; this one is an **aliased** import, so a scan written only to satisfy that
example would miss it.
"""

from martes.llm.roles import SYSTEMONE_PATH as ROUTE


async def decide(http, body):
    return await http.post(ROUTE, content=body)
