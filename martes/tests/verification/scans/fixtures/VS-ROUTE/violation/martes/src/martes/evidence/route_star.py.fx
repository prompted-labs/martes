"""A planted violation: the route symbol arrives through a star import.

The verifier's own plant (S-53v-pt10-r2, RC-3). The scan author planted an explicit import; this
one is a **star** import, so the symbol is never named at the import site at all.
"""

from martes.llm.roles import *


async def decide(http, body):
    return await http.post(SYSTEMONE_PATH, content=body)
