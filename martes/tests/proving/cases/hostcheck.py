"""The A15 host listen pre-check (plan A15; CP-D0 C4; SEC-R4-05 (b), M0 part).

Before each daemon-lane step, and again right after ``doctor`` in S-26, the review runs the
read-only host listen listing for the daemon's port, 11434. It runs **on the host**: inside a
container the engine cannot see the host's sockets.

The listing is C-06's own reader, ``martes.llm.listen.read_listen_addresses`` (fixed absolute
tool paths, fixed arguments, a minimal environment, no connection made, no daemon file opened).
It binds nothing and sends nothing to the daemon.

``judge_listen`` holds only for a **loopback-only** listing: at least one listener, every one in
127.0.0.0/8 or ``::1``. A listing with any other address (a wildcard included), an empty listing
(nothing listens, so the lane cannot run), or a host where no listing tool ran, fails; the
verifier stops the daemon lane and routes to the operator. The remedy is never a widened bind, a
forwarder, a proxy or a second listener (C4).
"""

from __future__ import annotations

import asyncio
from typing import Final

from martes.llm.listen import ListenReport, read_listen_addresses
from proving.cases.outcome import CaseOutcome

__all__ = ["DAEMON_PORT", "LISTING_CALL", "judge_listen", "listen_precheck", "read_host_listing"]

DAEMON_PORT: Final = 11434
LISTING_CALL: Final = "host:listen_listing"


def read_host_listing(port: int = DAEMON_PORT) -> ListenReport | None:
    """Run the host's read-only listing tools for ``port`` (``None``: no tool ran)."""
    return asyncio.run(read_listen_addresses(port))


def judge_listen(
    case_id: str, report: ListenReport | None, *, port: int = DAEMON_PORT
) -> CaseOutcome:
    if report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=("listing_unavailable",))
    failures: list[str] = []
    if report.port != port:
        failures.append("listing_port_mismatch")
    if not report.addresses:
        failures.append("no_listener_on_port")
    if report.non_loopback:
        failures.append("non_loopback_listener")
    return CaseOutcome.judged(
        case_id,
        calls=(LISTING_CALL,),
        failures=failures,
        measures={
            "port": report.port,
            "addresses": sorted(report.addresses),
            "non_loopback": sorted(report.non_loopback),
            "loopback_only": report.loopback_only,
        },
    )


def listen_precheck(case_id: str = "A15", *, port: int = DAEMON_PORT) -> CaseOutcome:
    return judge_listen(case_id, read_host_listing(port), port=port)
