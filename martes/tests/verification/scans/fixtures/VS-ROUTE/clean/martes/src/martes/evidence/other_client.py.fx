"""A client of another service: it mentions the route and the symbol only in prose.

The rule reads identifiers and non-docstring strings; a docstring is prose, and this module
speaks no route.
"""


async def get(http, path):
    return await http.get(path)
