from martes.egress import OptimadeClient


async def f(c: OptimadeClient):
    return (await c.probe()).degraded


async def g(c: OptimadeClient):
    fn = c.probe
    return fn, getattr(c, "degraded"), getattr(c, "pro" + "be")
