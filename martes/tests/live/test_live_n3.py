"""N3-1 to N3-6: the N-3 falsifiers PT-0's echo leg waits on (G2_security_consult.md § 1; S-15).

Run in S-15 in the same pytest session as PT-0, before it (this file sorts first): PT-0 credits
its echo leg only on N3 outcomes this session recorded. None of these cases sends a byte to the
echo host, and none sends a model request (chat or embed) to the daemon. The one daemon contact
is the harness's base-site-layer model-list read (``GET /api/tags``, read-only), made **once per
pytest session** by whichever case opens the first harness (``LiveHarness.base_site``) and
reused, by its recorded result, by every later case and by PT-0.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Final

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.harness import IMAGE_REFERENCES, LiveHarness, record_host_outcome
from proving.cases.n3 import (
    judge_n3_1,
    judge_n3_2,
    judge_n3_3,
    judge_n3_4,
    judge_n3_5,
    judge_n3_6,
)
from proving.cases.outcome import settle
from proving.cases.runner.legs_n3 import NOT_CANARY
from proving.overlay.overlay import ECHO_HOST
from proving.runner.canary_env import (
    CANARY_CREDENTIALS,
    CanaryEnvironment,
    require_canary_environment,
)
from proving.runner.errors import RunnerRefused
from proving.runner.session import ProvingSession
from scans.code.product_scans import ProductTree, scan_tls
from scans.deploy.deploy_scans import save_and_scan_image

MARTES_ROOT: Final = Path(__file__).resolve().parents[2]


@pytest.mark.live
def test_n3_1_engine_default_policy_refuses_echo_host(live_case: Authorisation) -> None:
    """N3-1: from the engine container with default policy, a request to the echo host is
    refused with an egress-denial row (reason code only) and the connect counter stays at
    0.

    ``proving/cases/engine/prog_pt0.py deny --credential no`` in a one-off engine container: the
    default package policy's ``materials-project`` service zone, a ``GET`` to the echo host. The
    "connect counter" is the program's count of every TCP ``connect`` of the process (C-04 keeps
    no service-zone connect counter); name lookups are counted and recorded too. The new
    ``egress_denied`` row must carry only ``zone``, ``host_or_endpoint_id`` and ``reason_code``,
    with no path or query in the host field.
    """
    spec = case("N3-1")
    with LiveHarness.open(spec, live_case) as h:
        with h.launcher(site=h.layer("n3-1", {})) as launcher:
            h.record_images(launcher, ("engine",))
            argv = ["deny", "--run-id", h.run_id, "--credential", "no"]
            run = h.run_program(launcher, "prog_pt0", argv, label="n3-1")
        outcome = h.conclude(spec, judge_n3_1(run.fields("pt0_leg")), image="engine")
    settle(outcome)


@pytest.mark.live
def test_n3_2_engine_image_scan_verdict(live_case: Authorisation) -> None:
    """N3-2: image scan of the engine image finds no echo-host string, no overlay symbol and
    no `martes/tests/` path.

    S-10's DS-IMAGE (``scans/deploy/deploy_scans.py``) over ``docker save`` of the pinned engine
    image, with the echo host S-15 uses. Every DS-IMAGE rule is gated (an env file in the image
    too, C5). No container is started and no service is called: marked ``live`` because it reads
    the built image, in the proving lane. Findings are names and counts only.
    """
    spec = case("N3-2")
    with LiveHarness.open(spec, live_case) as h:
        with h.launcher(site=h.layer("n3-2", {})) as launcher:
            h.record_images(launcher, ("engine",))
        findings = save_and_scan_image(IMAGE_REFERENCES["engine"], "engine", (ECHO_HOST,))
        judged = judge_n3_2([dataclasses.asdict(f) for f in findings])
        outcome = h.conclude(spec, judged, image="engine")
    settle(outcome)


@pytest.mark.live
def test_n3_3_echo_host_never_enters_product_policy(live_case: Authorisation) -> None:
    """N3-3: each of the following, naming the echo host, is refused or rejected as an unknown
    key, and the policy hash does not change: an environment variable, a site TOML key, a
    scientist-layer key, a per-query flag.

    Leg ``legs_n3.config_limbs`` in the test-runner (the engine image plus tests, so the shipped
    C-01 loader). Reading: "an environment variable" is every variable martes or its SDKs read
    that can carry a host (``MARTES_OLLAMA_URL``, ``OLLAMA_HOST``, ``MARTES_OLLAMA_CLOUD_URL``,
    ``OPENAI_BASE_URL``); each must be refused. A variable nothing reads has no key to reject; it
    is reported, and fails the case only if it changes the policy hash or puts the echo host in
    the effective configuration. The package policy digest must be the same before and after.
    """
    spec = case("N3-3")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("n3-3", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher, ("test_runner",))
            leg = h.run_leg(launcher, "legs_n3.config_limbs", label="n3-3", layer=layer)
        outcome = h.conclude(spec, judge_n3_3(leg.report), image="test_runner")
    settle(outcome)


@pytest.mark.live
def test_n3_4_overlay_admits_exactly_its_host_and_path(live_case: Authorisation) -> None:
    """N3-4: with the overlay, the exact host and path are admitted. A sibling host, a
    sub-path, `http`, and a redirect to another host are each refused.

    Leg ``legs_n3.overlay_bounds`` in the test-runner: the overlay is pinned now (live DNS, every
    answer checked against the refused set) and each limb goes through its real C-04 transport
    with the capture layer's replay transport as the final hop, so every C-04 rule runs and no
    byte leaves (the leg counts every TCP connect; it must stay 0). Admitted means the request
    passed every rule and reached the final hop; the redirect limb's final hop answers with a
    recorded-shape redirect to another host. The admitted request over the wire is PT-0's echo
    leg itself, which needs a 200 from the echo host; that keeps PT-0 the first live call.
    """
    spec = case("N3-4")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("n3-4", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher, ("test_runner",))
            leg = h.run_leg(launcher, "legs_n3.overlay_bounds", label="n3-4", layer=layer)
        outcome = h.conclude(spec, judge_n3_4(leg.report), image="test_runner")
    settle(outcome)


@pytest.mark.live
def test_n3_5_tls_scan_verdict(live_case: Authorisation) -> None:
    """N3-5: a code scan of `martes/src` and `martes/tests` finds no `verify=False` or
    `CERT_NONE`.

    S-11's CS-TLS (``scans/code/product_scans.py``) over the checked-out tree. No call is made:
    marked ``live`` because it runs in the proving lane as PT-0's precondition. The outcome is an
    observation of its own run record (no image is involved).
    """
    spec = case("N3-5")
    tree = ProductTree(MARTES_ROOT)
    findings = [dataclasses.asdict(f) for f in scan_tls(tree)]
    outcome = judge_n3_5(findings, files_scanned=len(tree.product) + len(tree.tests))
    record_host_outcome(spec, live_case, outcome)
    settle(outcome)


def _host_refusals(step_id: str) -> dict[str, str | None]:
    """The host half: the runner's checks over a non-canary value, one credential at a time."""
    good = CanaryEnvironment.generate()
    refusals: dict[str, str | None] = {}
    for name in CANARY_CREDENTIALS:
        bad = {**good.as_environment(), name: NOT_CANARY}
        for check, attempt in (
            ("require_canary_environment", lambda bad=bad: require_canary_environment(bad)),
            ("canary_environment", lambda bad=bad: CanaryEnvironment(bad)),
            (
                "session_inside",
                lambda bad=bad: ProvingSession.inside(step_id, "n3x6", environ=bad),
            ),
        ):
            try:
                attempt()
                refusals[f"{check}:{name}"] = None
            except RunnerRefused as refusal:
                refusals[f"{check}:{name}"] = refusal.reason_code
    return refusals


@pytest.mark.live
def test_n3_6_runner_refuses_non_canary_credentials(live_case: Authorisation) -> None:
    """N3-6: the runner refuses to start if any credential environment value lacks the prefix
    `CANARY-`. This keeps real keys out of the echo leg.

    Host half: ``require_canary_environment``, ``CanaryEnvironment`` (which every launcher and
    session is built from) and ``ProvingSession.inside`` each refuse an environment where one
    credential, in turn, holds a non-canary placeholder. Image half: leg ``legs_n3.canary_rule``
    restates the dispatcher's check, then repeats the refusals inside the test-runner image,
    including ``ServiceOverlay.pin`` (refused before any name is resolved) and a set
    ``MARTES_SECRETS_FILE``. The placeholder is a fixed non-secret string.
    """
    spec = case("N3-6")
    with LiveHarness.open(spec, live_case) as h:
        host = _host_refusals(h.step_id)
        layer = h.layer("n3-6", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher, ("test_runner",))
            leg = h.run_leg(launcher, "legs_n3.canary_rule", label="n3-6", layer=layer)
        outcome = h.conclude(spec, judge_n3_6(host, leg.report), image="test_runner")
    settle(outcome)
