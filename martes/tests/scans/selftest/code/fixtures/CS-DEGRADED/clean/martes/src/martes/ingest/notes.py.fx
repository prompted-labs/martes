"""Mentions info_probe_degraded in prose only; this module never calls it."""

from martes.egress import OptimadeClient


def label(degraded: bool) -> str:
    return "degraded" if degraded else "ok"
