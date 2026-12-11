from martes.egress import OptimadeClient

async def f(c: OptimadeClient):
    return (await c.probe()).degraded
