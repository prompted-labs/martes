"""PT-1 on the deepseek tag (S-18): (a) recorded facts, (b) typed output, (c) the count equality,
(d) native output availability, (e) the forced-tool parameter.

Each case runs its legs in the test-runner container (``proving.cases.runner.legs_pt1``) through
the real C-04 transport and the real C-06 client, on a test layer derived from the base site
layer (``MARTES_SITE_CONFIG``). CP-U1: with no deepseek tag listed by the daemon PT-1 is not
run, never passed. Fixtures are shipped, by manifest id; no model output is recorded.
"""

from __future__ import annotations

import os

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.counts import daemon_log_observer
from proving.cases.harness import LiveHarness
from proving.cases.livesupport import bind_legs, conclude_and_settle
from proving.cases.pt1 import (
    DEEPSEEK_METHOD_ENV,
    run_pt1_a,
    run_pt1_b,
    run_pt1_c,
    run_pt1_d,
    run_pt1_e,
)


@pytest.mark.live
def test_pt1_a_recorded_facts(live_case: Authorisation) -> None:
    """(a) Recorded: endpoint (`/v1` on the daemon); auth "daemon sign-in; martes holds no key"; exact `:cloud` tags; the method that made the deepseek tag present; the Pydantic AI version. PT-1 (a) also records the method that made the deepseek tag present (CP-U1).

    The endpoint, the tags (as the daemon lists them) and the versions are read live in the
    test-runner container. The deepseek method is the operator's one-line note, passed in the host
    environment as ``MARTES_PROVING_DEEPSEEK_METHOD``; an absent note fails the record. With no
    deepseek tag listed the case is not run (CP-U1).
    """  # noqa: E501
    spec = case("PT-1.a")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt1a", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt1_a(bind_legs(h, launcher, layer), os.environ.get(DEEPSEEK_METHOD_ENV))
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt1_b_typed_output(live_case: Authorisation) -> None:
    """(b) For each contract, 20 live tool-output calls. Pass: ≥19/20 valid within the retry limit, mean retries ≤ 1.0. Otherwise the same bar applies in prompted mode, and a pass there records prompted mode for that contract.

    The martes-role contracts (QuerySpec, WriteUp) on the deepseek tag, over the S-08 fixtures
    ``contracts.<contract>.01`` to ``.20``, through ``DaemonClient.chat``. Valid means a typed
    output within the retry limit; retries are output retries (``requests - 1``); a call that
    exhausted the limit counts the limit, so the mean is over all 20 calls. The prompted series
    runs only when the tool series misses the bar.
    """  # noqa: E501
    spec = case("PT-1.b")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt1b", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt1_b(bind_legs(h, launcher, layer))
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt1_c_count_equality(live_case: Authorisation) -> None:
    """PT-1 (c), M0-internal. In the S-18 window, three terms must be equal: the `daemon`-zone counter for `/v1/chat/completions`, the remote-role ledger rows, and the daemon access lines for that path. Per model, the zone counter must equal the ledger rows. If PT-11 (d) shows no model field, the per-model term is recorded as martes-internal consistency, not a daemon observation (PO-R4-01 (ii)). If PT-11 (d) shows no access lines with a path, or CP-U3 (ii) is declined, the access-line term is recorded as "unobservable", logged as a weakening and routed (PO-R4-01 (i)); the remaining terms must still be equal. Window: [first call start − 2 s − r, last call end + 2 s + r]. If no timestamp exists, the access-line term is unobservable. Precondition, recorded: no other client uses `/v1` in the window. Read-only `GET /api/tags` and `GET /api/version` from off-daemon-lane engines are allowed. Any mismatch fails M0. Every ledger row of the window carries the DoD 3 fields (M-1).

    Measured over this case's own window: one leg process makes 5 live calls on each martes-role
    prompt on the deepseek tag and nothing else on ``/v1``; terms 1 and 2 are read in that process
    (the zone counter's delta, the ledger rows), term 3 from the daemon log on the host
    (``MARTES_DAEMON_LOG`` or the default path; CP-U3 (ii)). The log's timestamp has no
    zone: the host's UTC offset is used, and the container and host clocks are assumed to agree
    within the pinned 2 s margin.
    """  # noqa: E501
    spec = case("PT-1.c")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt1c", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt1_c(bind_legs(h, launcher, layer), daemon_log_observer(os.environ))
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt1_d_native_output_availability(live_case: Authorisation) -> None:
    """(d) Native or structured output availability through the daemon recorded, not used.

    One probe: a ``response_format`` JSON-schema request of one shipped fixture to the deepseek
    tag, through the C-04 ``daemon`` zone under a fixture pass. Only the status code and whether
    the reply conforms to the contract are recorded; the product never sends ``response_format``.
    """
    spec = case("PT-1.d")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt1d", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt1_d(bind_legs(h, launcher, layer))
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt1_e_forced_tool_parameter(live_case: Authorisation) -> None:
    """(e) Forced-tool parameter: ignored, accepted or rejected. If rejected, prompted output.

    Two probes with one shipped fixture each, through the C-04 ``daemon`` zone: ``tool_choice``
    naming the output tool, and ``tool_choice: "none"`` with the tool present. Rejected: a client
    error; ignored: no named tool call, or a tool call despite ``none``; accepted: the named tool
    call, and ``none`` honoured.
    """
    spec = case("PT-1.e")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt1e", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt1_e(bind_legs(h, launcher, layer))
        conclude_and_settle(h, spec, outcome)
