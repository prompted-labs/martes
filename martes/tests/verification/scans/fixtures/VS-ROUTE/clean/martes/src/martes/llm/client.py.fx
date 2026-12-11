"""The one client, in ``llm/``: the same shapes the violation tree plants, in the allowed owner.

This is the negative control: the alias import, the star import and the literal are all here,
and none of them is a finding, because ``llm/`` owns the route.
"""

from martes.llm.roles import SYSTEMONE_PATH as ROUTE
from martes.llm.roles import *


async def decide(http, body):
    return await http.post(ROUTE, content=body)


async def decide_direct(http, body):
    return await http.post(SYSTEMONE_PATH, content=body)


LITERAL = "/v1/systemone"
