"""Role-class and transport-binding cases against the user's daemon (S-17).

F-31 (role-class tests), F-33 (transport binding) and PT-5 (f) (the wrong embedding pin). Each
runs its legs in the test-runner container through the real C-04 transport and the real C-06
client, on test layers derived from the base site layer; "capture at the daemon" is the
zone's admitted-request counter plus the daemon's access lines over the leg's window (CP-U3 (ii)).
Nothing mutates the daemon's model list; F-33 (vi) is aimed at a host capture listener
on an ephemeral port, never at 11434. Payloads are shipped fixtures only.
"""

from __future__ import annotations

import os

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.counts import daemon_log_observer
from proving.cases.harness import LiveHarness
from proving.cases.listeners import CaptureListener
from proving.cases.livesupport import bind_legs, conclude_and_settle
from proving.cases.roles import run_f31, run_f33, run_pt5_f

CONTAINER_HOST = "host.docker.internal"


def _embedding_tag(h: LiveHarness) -> str:
    tag = h.base_site().get("models", {}).get("embedding", {}).get("tag")
    if not isinstance(tag, str) or not tag:
        raise pytest.UsageError("the base site layer pins no embedding tag")
    return tag


@pytest.mark.live
def test_f31_role_class_refusals(live_case: Authorisation) -> None:
    """F-31: Role-class tests: the classifier and embedding roles each configured to (i) a `:cloud` tag, (ii) a `-cloud` tag, (iv) a tag whose entry reports a non-empty remote field, (v) a tag whose digest differs from the pin; capture at the daemon. Falsified if any case is not `ConfigLocked` before startup completes, or any chat or embed byte reaches the daemon. A correct configuration (local tag, empty remote fields, matching digest) must start. Limb (iii), a temporary copy under a plain name, runs in S-18.

    One local role at a time (the other's tag removed: one tag cannot hold two role classes).
    Limb (iv): a real `:cloud` tag in a local role is refused by its name form before its entry is
    read, so the entry-field rule is also evaluated on the live entry (`check_local_entry`); the
    plain-name case is S-18's F-31 (iii). Limb (v) pins its tag to the listed local embedding tag
    with a wrong digest, so the role check reads a real entry and the refusal is
    `digest_mismatch`, not `tag_absent` (a listed-tag requirement, not a classifier
    configuration claim).
    """  # noqa: E501
    spec = case("F-31")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("f31", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_f31(
                bind_legs(h, launcher, layer), daemon_log_observer(os.environ), _embedding_tag(h)
            )
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_f33_transport_binding(live_case: Authorisation) -> None:
    """F-33: Transport binding, restated for the `/v1/systemone` seam: (i) the classifier tag on `/v1/systemone` with no pass in context passes (classification precedes the gate); (ii) the classifier tag on the deleted `/api/chat` and the unlisted `/api/generate` refuses `path_not_bound`, and on `/v1/chat/completions` and `/api/embed` refuses `model_not_bound`; (iii) the configured remote tag on `/v1/systemone` refuses `model_not_bound` and an unheld tag refuses `model_not_registered` -- three distinct codes, each pinned; (iv) a local-role tag on `/v1/chat/completions`; (v) an unregistered tag on each counted path; (vi) `/api/pull`, `/api/copy`, `/api/delete`, `/api/show`; plus the in-code limb: C-06 asked for a cloud-role call with no pass. Falsified if any of these reaches the daemon (capture at the zone and the endpoint) -- zero bytes at the zone, never the daemon's own 400. The correct traffic must pass: local roles on their bound paths without a pass, and cloud roles on `/v1/chat/completions` with a pass. Every admin body names a nonexistent `martes-test-` name.

    Limbs (i) to (v) go through the product transport at the daemon and must be refused before a
    byte is sent (zone admitted counter zero; zero daemon access lines on the counted paths).
    Limb (vi) is aimed only at a host capture listener (reached as `host.docker.internal:<port>`,
    never 11434): it must see zero connections and zero bytes. The correct traffic is the embedding
    role on `/api/embed` without a pass and the martes cloud role on `/v1/chat/completions` with a
    pass, each window compared (zone counter, ledger rows, access lines) -- and, with the
    classifier configured, the classifier on `/v1/systemone` without a pass is admitted (F-33 (i);
    the restated seam). When the classifier is unset (the package default, no site
    override) its correct-traffic limb is a required limb ``not_run``, so F-33 is INCOMPLETE (not
    passed). Daemon access lines that are unobservable leave the daemon-side capture limb
    ``not_run`` as well.
    """  # noqa: E501
    spec = case("F-33")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("f33", {})
        with h.launcher(site=layer) as launcher, CaptureListener() as listener:
            h.record_images(launcher)

            def tally() -> dict[str, int]:
                with listener.tally.lock:
                    return {
                        "connections": listener.tally.connections,
                        "bytes": listener.tally.bytes_received,
                    }

            outcome = run_f33(
                bind_legs(h, launcher, layer),
                daemon_log_observer(os.environ),
                listener.url(CONTAINER_HOST),
                tally,
            )
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt5_f_forced_digest_mismatch(live_case: Authorisation) -> None:
    """PT-5 (f), M0-internal: a test configuration layer pins the embedding role to a wrong digest. Startup gives `ConfigLocked("models.embedding")`, exit 6, and zero embed bytes are captured at the daemon.

    The wrong pin is `sha256:` plus 64 zeros. The refusal must name `models.embedding` with reason
    `digest_mismatch` (so the real listing entry was read), exit 6; the zone's admitted counter
    for `/api/embed` and the daemon's access lines for it stay zero.
    """  # noqa: E501
    spec = case("PT-5.f")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt5f", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt5_f(bind_legs(h, launcher, layer), daemon_log_observer(os.environ))
        conclude_and_settle(h, spec, outcome)
