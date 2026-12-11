"""A15: the host listen pre-check every daemon-lane step runs first (plan A15; CP-D0 C4)."""

from __future__ import annotations

from typing import Final

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.harness import record_host_outcome
from proving.cases.hostcheck import listen_precheck
from proving.cases.outcome import settle

SPEC: Final = case("A15")


@pytest.mark.live
def test_a15_host_listen_precheck(live_case: Authorisation) -> None:
    """Before each of S-17, S-21, S-19, S-18, S-22 and S-26, and again right after `doctor`
    in S-26, the review runs the read-only host listen listing for 11434. Only a loopback-only
    listing passes. Anything else stops the daemon lane and routes to the operator. The remedy is
    never a widened bind, a forwarder, a proxy or a second listener.

    Runs on the host (a container cannot see the host's sockets). The listing is C-06's own
    read-only reader (``martes.llm.listen``); nothing binds and nothing is sent to the daemon.
    The outcome is written as an observation in its own run record under staging.
    """
    outcome = listen_precheck(SPEC.case_id)
    record_host_outcome(SPEC, live_case, outcome)
    settle(outcome)
