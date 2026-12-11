"""PT-11 (a) to (e) (S-16): the daemon through the host gateway.

(a) and (e) run an engine container (stdlib only, avoiding C-04); (b), (c) and (d) run on the host
with read-only reads of the host's own sockets, process table and the daemon log's approved limb.
The user's daemon is never stopped, restarted or reconfigured (A9, C6); no chat request is sent;
no ``Authorization`` header is sent. The daemon-log access-line limb and the foreign-header limb
are approved and are named as constants in ``proving.cases.pt11``.
"""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from typing import Final

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.counts import daemon_log_observer
from proving.cases.engine_controls import summarise_run
from proving.cases.harness import LiveHarness, record_host_outcome
from proving.cases.host_controls import read_origins
from proving.cases.hostcheck import DAEMON_PORT, read_host_listing
from proving.cases.outcome import CaseOutcome, settle
from proving.cases.pt11 import (
    ACCESS_APPROVAL,
    APPROVED_LIMBS,
    DECLINED,
    PROBE_APPROVAL,
    host_probe_statuses,
    host_version,
    host_version_requests,
    judge_pt11_a,
    judge_pt11_b,
    judge_pt11_c,
    judge_pt11_d,
    judge_pt11_e,
    read_listener_identity,
    window_for,
)
from proving.runner.windows import Interval

_MARGIN: Final = timedelta(seconds=1)


@pytest.mark.live
def test_pt11_a_version_through_the_gateway(live_case: Authorisation) -> None:
    """(a) From the engine container, `/api/version` answers through `host.docker.internal`, and the resolved address is recorded. Fail → routed to the operator (Q-F).

    One engine container runs ``prog_pt11_gateway``: it resolves the host of ``MARTES_OLLAMA_URL``
    (``host.docker.internal`` in the container profile), sends one read-only ``GET /api/version`` to
    the resolved address and reports the endpoint host, the address, the status and the version. It
    holds iff the endpoint host is the gateway name, the daemon answers 200 with a version, and the
    resolved address is not a public one. The address is recorded either way.
    """  # noqa: E501
    spec = case("PT-11.a")
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("pt11a", {})) as launcher:
        h.record_images(launcher)
        run = h.run_program(launcher, "prog_pt11_gateway", (), label="pt11-gateway")
        outcome = judge_pt11_a(summarise_run(run, h.session.canaries()))
        settle(h.conclude(spec, outcome, image="engine"))


@pytest.mark.live
def test_pt11_b_on_host_listen_and_origins(live_case: Authorisation) -> None:
    """PT-11 (b) on-host half gates PT-1. The listen listing for 11434 shows loopback only, and `OLLAMA_ORIGINS` is unset or default. A non-loopback listen address stops the daemon lane and routes to the operator; the bind is never widened (SEC-R4-05 (c)).

    The listing is C-06's own read-only reader on port 11434; ``OLLAMA_ORIGINS`` is read from the
    test's own environment and classified (unset, default or widened; the value is not kept).
    Conservative reading: the daemon's own origins setting is not established, since reading its
    process environment, service definition or files is outside C6; the record says so.
    """  # noqa: E501
    spec = case("PT-11.b")
    outcome = judge_pt11_b(read_host_listing(DAEMON_PORT), read_origins(os.environ))
    record_host_outcome(spec, live_case, outcome)
    settle(outcome)


@pytest.mark.live
def test_pt11_c_listener_identity(live_case: Authorisation) -> None:
    """(c) Listener identity: the operator records the executable that owns the 11434 listener and confirms it is the installed Ollama. The daemon's reported version is recorded as `daemon.expected_version`.

    Read-only ``lsof`` at its fixed path names the process listening on 11434 and its executable
    (the home directory masked, no pid recorded). Holds iff the executable's base name is
    ``ollama``; the daemon's version from ``GET /api/version`` is recorded as
    ``daemon.expected_version``. Conservative reading: a base-name match does not prove the
    installed Ollama (no package or signature check is made), and the record says so.
    """  # noqa: E501
    spec = case("PT-11.c")
    outcome = judge_pt11_c(read_listener_identity(DAEMON_PORT), host_version(DAEMON_PORT))
    record_host_outcome(spec, live_case, outcome)
    settle(outcome)


@pytest.mark.live
def test_pt11_d_access_line_fields(live_case: Authorisation) -> None:
    """PT-11 (d): recorded: whether the daemon log has one access line per API request with its path; whether a model field appears; whether a timestamp appears, with its timezone and resolution r.

    Three read-only ``GET /api/version`` requests from the host; the daemon log (the default path or
    ``MARTES_DAEMON_LOG``) is read for the approved access-line limb only over the
    request window padded by 2 s and the margin, and each field is recorded yes or no with the zone
    and the resolution r. A log that cannot be read or does not cover the window is recorded as
    unobservable and logged as a weakening, not as a failure. A declined limb reads
    "not run (user declined)".
    """  # noqa: E501
    spec = case("PT-11.d")
    if ACCESS_APPROVAL not in APPROVED_LIMBS:
        outcome = CaseOutcome.not_run("PT-11.d", DECLINED)
    else:
        answered, first, last = host_version_requests(DAEMON_PORT)
        start, end = window_for(first, last)
        try:
            report = daemon_log_observer(os.environ).access_fields(
                Interval(start - _MARGIN, end + _MARGIN)
            )
            readable = True
        except OSError:
            report, readable = None, False
        outcome = judge_pt11_d(report, requests_made=answered, log_readable=readable)
    record_host_outcome(spec, live_case, outcome)
    settle(outcome)


@pytest.mark.live
def test_pt11_e_second_process_and_probes(live_case: Authorisation) -> None:
    """PT-11 (e): recorded: a second process in the engine container, avoiding C-04, reaches `GET /api/tags`. If CP-U3 (iii) is approved, also recorded: the status of `POST /api/show` on a nonexistent `martes-test-` name, and the status codes for foreign `Origin` and `Host` headers on both routes, from the host and from the engine container. No chat request is sent. A limb CP-U3 did not approve reads "not run (user declined)". This is not a failure.

    A second process in the engine container (``prog_pt11_second_process``; stdlib only, so it
    avoids C-04, and no ``Authorization`` header) reaches ``GET /api/tags``: status and entry count
    only, no tag name. If the foreign-header limb is approved it then checks that a ``martes-test-`` name is
    absent from ``/api/tags``, and records the status of ``POST /api/show`` on it and of both routes
    with a foreign ``Origin`` and a foreign ``Host``, from the engine and from the host. No chat
    request is sent. A limb not approved reads "not run (user declined)"; that is not a failure.
    """  # noqa: E501
    spec = case("PT-11.e")
    approved = PROBE_APPROVAL in APPROVED_LIMBS
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("pt11e", {})) as launcher:
        h.record_images(launcher)
        name = f"martes-test-{h.run_id}-{secrets.token_hex(4)}"
        run = h.run_program(
            launcher,
            "prog_pt11_second_process",
            (name, "yes" if approved else "no"),
            label="pt11-second",
        )
        host = host_probe_statuses(DAEMON_PORT, name) if approved else None
        outcome = judge_pt11_e(
            summarise_run(run, h.session.canaries()), host, probes_approved=approved
        )
        settle(h.conclude(spec, outcome, image="engine"))
