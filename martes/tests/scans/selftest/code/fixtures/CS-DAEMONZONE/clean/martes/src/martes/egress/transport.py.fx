from dataclasses import dataclass


@dataclass(frozen=True)
class DaemonZone:
    endpoint: object


@dataclass(frozen=True)
class InternalZone:
    endpoint: object


ZoneBinding = DaemonZone | InternalZone


def is_daemon(zone: ZoneBinding) -> bool:
    return isinstance(zone, DaemonZone)


async def pin_daemon_endpoint(url: str) -> object:
    return url
