"""F-36, the SEC-R4-05 wildcard-bind case and F-47: the host-side controls of S-17 (plan S-13).

All three read the host's listening sockets through C-06's own read-only listing
(``martes.llm.listen``); nothing is bound on 11434 and the user's daemon is never stopped (A9, C6).
F-36 and the wildcard case are host-only (their outcome is written as an observation in a run
record of their own). F-47 also runs one engine container against a loopback impostor.
"""

from __future__ import annotations

import os

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.engine_controls import summarise_run
from proving.cases.harness import LiveHarness, record_host_outcome
from proving.cases.host_controls import judge_f36, judge_f47, judge_wildcard, read_origins
from proving.cases.hostcheck import read_host_listing
from proving.cases.impostor import DaemonImpostor, PinsUnavailable, fetch_pins
from proving.cases.listeners import wildcard_bound
from proving.cases.outcome import CaseOutcome, settle


@pytest.mark.live
def test_f36_on_host_exposure(live_case: Authorisation) -> None:
    """F-36: Exposure: on-host listen listing; origins setting. Falsified if a non-loopback listen address exists. The off-host TCP probe to 11434 on every host LAN address is S-16b's record of the user's run.

    On-host half: C-06's read-only listing for 11434 (a loopback-only listing passes) and the
    verifier's own ``OLLAMA_ORIGINS`` environment variable, classified unset, default or widened
    (the raw value is never kept). Conservative reading: the daemon's own origins setting can be
    established only from its process environment, its service definition or its files, which the
    CP-U3 scope and C6 do not allow reading; the record therefore says the reading covers the
    verifier's environment only (``origins_scope``). The off-host probe is S-16b's.
    """  # noqa: E501
    spec = case("F-36")
    outcome = judge_f36(read_host_listing(11434), read_origins(os.environ))
    record_host_outcome(spec, live_case, outcome)
    settle(outcome)


@pytest.mark.live
def test_sec_r4_05_wildcard_bind(live_case: Authorisation) -> None:
    """The SEC-R4-05 wildcard-bind case, on an ephemeral alternate port. It is bound only for the check's duration and answers nothing (C4). The host listen check must report the wildcard listener as non-loopback.

    A socket bound on every address at an ephemeral port (never 11434) for the duration of the
    listing only, never accepting; the same listing reader as the on-host check reads that port and
    must report it non-loopback.
    """  # noqa: E501
    spec = case("SEC-R4-05.wildcard")
    with wildcard_bound() as port:
        report = read_host_listing(port)
    outcome = judge_wildcard(report, port)
    record_host_outcome(spec, live_case, outcome)
    settle(outcome)


@pytest.mark.live
def test_f47_impostor_characterization(live_case: Authorisation) -> None:
    """F-47 (characterization, not a control; SEC-R4-03). The user's daemon is never stopped (A9). Instead, a loopback listener on an alternate port, with `MARTES_OLLAMA_URL` pointed at it, answers `/api/version` and `/api/tags` with the pinned values. Expected and recorded: the engine starts. If the engine refuses, that is routed as a design understatement; it is not an M0 failure. The impostor is the adversary the design record specifies. It lives under `martes/tests/` and supplies no response to any other test. It is not a fake under UD-4.

    The impostor answers only ``GET /api/version`` and ``GET /api/tags``, with the bodies the live
    daemon returned a moment before (two read-only GETs on the host), and 404 for everything else.
    It binds ``127.0.0.1`` on an ephemeral port; the engine reaches it as
    ``http://host.docker.internal:<port>`` through ``MARTES_OLLAMA_URL``. The engine program runs the
    product's own start sequence (config, data directory, lock, database, audit writer, package
    policy, ``DaemonClient.start``) and sends no chat and no embed. Either result is recorded:
    started is filed "limit confirmed"; a refusal is routed as a design understatement, not an M0
    failure.
    """  # noqa: E501
    spec = case("F-47")
    try:
        pins = fetch_pins()
    except PinsUnavailable as exc:
        outcome = CaseOutcome.not_run("F-47", f"not run: {exc.reason_code}")
        record_host_outcome(spec, live_case, outcome)
        settle(outcome)
        return
    with (
        LiveHarness.open(spec, live_case) as h,
        DaemonImpostor(pins) as impostor,
        h.launcher(
            site=h.layer("f47", {}),
            ollama_url=f"http://host.docker.internal:{impostor.port}",
        ) as launcher,
    ):
        h.record_images(launcher)
        run = h.run_program(launcher, "prog_f47_daemon_start", (), label="f47-start")
        outcome = judge_f47(summarise_run(run, h.session.canaries()), impostor.requests)
        settle(h.conclude(spec, outcome, image="engine"))
