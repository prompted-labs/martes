"""Whether an OTLP receiver container is running around the real-key legs (S28-02, R1-02).

The real-key legs (PT-3's Materials Project leg, DOCTOR's real-key runs) pass the engine no
telemetry token, but the user's secrets file is never opened, so it could supply one through the
engine's ``env_file``. The engine would then export, and an ``otlp-receiver`` left running by
another step (S-24 shares the off-daemon lane) could store spans. So each real-key leg observes,
before and after, that no receiver container is running, records what it saw (container **names
and states only**), and derives ``receiver_ran`` for the real-key counter from that observation.

The look is the runner's ``ComposeLauncher.service_state("otlp-receiver")`` (R1-02): a
non-rendering ``docker ps --all`` listing of that service's containers, ids and states only (never
``inspect``, never ``config``). ``observation_from`` reads it and never assumes: a listing the
runner refused or could not read is ``unobservable``; otherwise the look is ``running`` exactly
when ``ServiceState.running`` is (the runner's one definition: a ``running``, ``restarting`` or
``paused`` container). Only two ``not_running`` looks (before and after) give
``receiver_ran = False``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

from proving.runner.compose import ServiceState

__all__ = [
    "RECEIVER_SERVICE",
    "ReceiverObservation",
    "observation_from",
    "receiver_ran",
    "receiver_verdict",
]

RECEIVER_SERVICE: Final = "otlp-receiver"
_SHORT_ID: Final = 12

State = Literal["not_running", "running", "unobservable"]


@dataclass(frozen=True)
class ReceiverObservation:
    """One look at the receiver containers: short ids and states only."""

    state: State
    seen: tuple[tuple[str, str], ...] = ()
    reason: str | None = None

    def as_data(self) -> dict[str, str | None]:
        return {
            "state": self.state,
            "seen": ",".join(f"{ident}:{status}" for ident, status in self.seen),
            "reason": self.reason,
        }


def observation_from(
    listing: ServiceState | None = None, *, refused: str | None = None
) -> ReceiverObservation:
    """Read one ``service_state`` result; ``refused`` is the runner's reason code when the
    listing could not be made or read (then there is no ``listing``)."""
    if refused is not None or listing is None:
        return ReceiverObservation("unobservable", reason=refused or "listing_missing")
    seen = tuple((ident[:_SHORT_ID], status) for ident, status in listing.containers)
    return ReceiverObservation("running" if listing.running else "not_running", seen=seen)


def receiver_ran(before: ReceiverObservation, after: ReceiverObservation) -> bool:
    """``False`` only when both looks saw no running receiver; anything else may have run."""
    return not (before.state == "not_running" and after.state == "not_running")


def receiver_verdict(
    before: ReceiverObservation | None, after: ReceiverObservation | None
) -> str | None:
    """``None`` when both looks saw no running receiver; otherwise the reason it is not clean."""
    for when, seen in (("before", before), ("after", after)):
        if seen is None:
            return f"receiver_unobserved_{when}"
        if seen.state == "running":
            return f"receiver_running_{when}"
        if seen.state == "unobservable":
            return f"receiver_unobservable_{when}: {seen.reason}"
    return None
