"""F-07, F-23 and DoD 2 service-zone: the egress controls on the S-17 lane (plan S-13).

Each case is one test-runner leg (``legs_egress_controls``) running the real C-04 transport
in-process: the package policy, the real address rule, ``pin_internal_endpoint``. Canary
credentials only. No request is aimed at the user's daemon (its port is never connected to; the
daemon-looking target uses port 11435 and is refused before any connect), and no host listener is
opened by the host: capture listeners and the redirect adversary run inside the leg, on loopback.
The judges are in ``proving.cases.egress_controls`` and are proven offline.

Three scenarios need a host the package does not list (a public name that resolves to a refused
address; the public echo service): they use a test-constructed service policy built with
``dataclasses.replace`` over the package policy, the same construction ``proving.overlay`` uses,
with the same ``test_overlay_active`` row; the refused address set and every transport rule are the
package's. Those scenarios need public DNS and the echo service. F-07 judges them per target
(V14-20): a name that does not resolve, or a redirect the echo host did not issue (or an echo host
that cannot be reached), is a target that did not run, so its required limb is ``not_run`` and
F-07 is incomplete for it -- never passed, and never failed with a false cause. A redirect the
transport refuses to follow holds; one it follows to the target is the falsifier. Qdrant (F-23)
must pass the runner's readiness probe first; ``qdrant_not_ready:<why>`` ends the case not passed.
"""

from __future__ import annotations

import secrets

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.egress_controls import judge_f07, judge_f23, judge_service_zone
from proving.cases.engine_controls import summarise_run
from proving.cases.harness import LiveHarness, not_ready_outcome
from proving.cases.outcome import settle


@pytest.mark.live
def test_f07_refused_destinations(live_case: Authorisation) -> None:
    """F-07: Egress tests: each refused range by IP, DNS answer and redirect, incl. embedded forms; blocklisted redirect; non-resolver `acquire` URL; an LLM tool addressing an internal or daemon endpoint. Falsified if any request succeeds. At M0 the zones are `service`, `daemon` and `internal`, exercised with public DNS names and public redirect services.

    Groups: every refused range and embedded form by the product's own address rule; IP literals
    (every range and embedded form) through the service-zone transport (``host_not_listed``, zero
    connects); public ``sslip.io`` names resolving to loopback, private, link-local, CGNAT, IPv6
    loopback, IPv4-mapped and unique-local addresses, refused at pin time on the DNS answer; a
    public redirect service sending the client to a public name, loopback, an IPv4-mapped form and
    the metadata address (``redirect_off_host``; one connect address only); an LLM tool addressing
    a loopback capture listener, a daemon-looking host (port 11435) and Qdrant by name through its
    only transport, the service zone (all refused; the capture listener sees no connection and no
    byte). The blocklisted-redirect case and the non-resolver ``acquire`` URL case cannot run at M0
    (the package has no ``web`` or ``acquire`` zone and no blocklisted host); the pin requires
    both, so each is a required limb recorded ``not_run`` and F-07 is INCOMPLETE (not passed)
    until they can run. Falsified if any request succeeds.
    """  # noqa: E501
    spec = case("F-07")
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("f07", {})) as launcher:
        h.record_images(launcher)
        run = h.run_leg(
            launcher,
            "legs_egress_controls.f07",
            label="f07",
        )
        settle(h.conclude(spec, judge_f07(run.report), image="test_runner"))


@pytest.mark.live
def test_f23_internal_pinning_and_keyless_qdrant(live_case: Authorisation) -> None:
    """F-23: `internal` pinning; keyless Qdrant client refused. Falsified by: redirect followed, re-resolution, or keyless success.

    Qdrant is started with the ephemeral session key (``up -d --wait qdrant``) and always stopped
    afterwards. The leg pins ``http://qdrant:6333`` once (the answer must be non-global), then:
    a keyed request succeeds (the control); a keyless one reaches Qdrant and is refused by it
    (401 or 403, not by the egress layer); a request to an unpinned host name or a public address is
    refused (``endpoint_not_pinned``); pinning a public address is refused; name lookups after the
    pin are zero and exactly one connect address is used; and a loopback adversary (the leg's own
    302 server, under ``martes/tests/``, answering no other test) redirecting the internal-zone
    client to a second loopback listener is refused (``redirect_refused``) with zero connections to
    the second listener.
    """  # noqa: E501
    spec = case("F-23")
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("f23", {})) as launcher:
        h.record_images(launcher)
        h.execute(launcher, ["up", "-d", "--wait", "qdrant"])
        try:
            not_ready = h.require_ready(launcher, "qdrant", label="f23-qdrant-ready")
            if not_ready is not None:
                # nothing reaches a Qdrant that is not ready: not passed, by reason (V14-22)
                settle(h.conclude(spec, not_ready_outcome(spec, not_ready), image="test_runner"))
            run = h.run_leg(
                launcher,
                "legs_egress_controls.f23",
                label="f23",
            )
        finally:
            h.execute(launcher, ["down"])
        settle(h.conclude(spec, judge_f23(run.report), image="test_runner"))


@pytest.mark.live
def test_dod2_service_zone(live_case: Authorisation) -> None:
    """C-04 `service` zone. A credential-bearing request to an unlisted host is refused. An off-host redirect is refused. Credential headers are stripped on redirect. C-04's log lines carry no query string and no headers.

    One leg: a credential-bearing request to an unlisted host is refused with zero connects (the
    package policy); on a test-listed echo host an off-host redirect is refused
    (``redirect_off_host``) and the credential header, present on a direct request, is absent after
    a same-host redirect (read by header name only; the value is never reported). The leg's own
    streams are then scanned: a unique query marker planted in the request URL and the credential
    canary are absent, and every ``egress_*`` log line keeps to the closed key set (no query string,
    header, URL or host key).
    """  # noqa: E501
    spec = case("DoD2.service-zone")
    marker = secrets.token_hex(8)
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("svc", {})) as launcher:
        h.record_images(launcher)
        run = h.run_leg(
            launcher,
            "legs_egress_controls.service_zone",
            label="svc-zone",
            args={"marker": marker},
        )
        summary = summarise_run(run.container, h.session.canaries(), (marker,))
        settle(h.conclude(spec, judge_service_zone(run.report, summary), image="test_runner"))
