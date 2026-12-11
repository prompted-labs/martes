"""The embedding-role cases of S-21 (plan S-13): PT-5 (a) to (e) and PT-1 (c) on `/api/embed`.

Each runs its legs in the test-runner container through the real C-04 transport and C-06 client,
on a test layer derived from the verifier's base site layer. Payloads are shipped fixtures only;
no vector, text or image is recorded.
"""

from __future__ import annotations

import os

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.counts import daemon_log_observer
from proving.cases.harness import LiveHarness
from proving.cases.livesupport import bind_legs, conclude_and_settle
from proving.cases.pt5 import (
    run_pt1_c_embedding,
    run_pt5_a,
    run_pt5_b,
    run_pt5_c,
    run_pt5_d,
    run_pt5_e,
    stored_embedding_pin,
)


@pytest.mark.live
def test_pt5_a_embedding_pin_and_dimension(live_case: Authorisation) -> None:
    """PT-5 (a), M0-internal: the tag and digest are pinned; the entry reports empty remote fields and a name not ending `:cloud`/`-cloud`; the dimension is measured from live output.

    The pinned tag and digest are read from the site layer and compared with the entry the daemon lists and with the digest the client records on a live result; the entry's remote fields must be empty and the name must not end `:cloud`/`-cloud`. The dimension is the one `DaemonClient.embed` measures from a live `/api/embed` response (two shipped fixtures).
    """  # noqa: E501
    spec = case("PT-5.a")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt5a", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt5_a(bind_legs(h, launcher, layer), stored_embedding_pin(os.environ))
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt5_b_nan_and_dimension_rejection(live_case: Authorisation) -> None:
    """(b) M0-internal: NaN behaviour observed; C-06 rejects NaN or wrong-dimension vectors.

    A batch of 20 shipped fixtures is embedded (a NaN or infinite value would be rejected by C-06 as `embedding_not_finite`; finite vectors are recorded as none seen, with the offline S-06 coverage named as the proof of that path and a weakening recorded). The wrong-dimension rejection is shown live: asking for `dimension + 1` must raise `ValidationFailed` (`embedding_dimension_mismatch`, exit 4).
    """  # noqa: E501
    spec = case("PT-5.b")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt5b", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt5_b(bind_legs(h, launcher, layer))
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt5_c_throughput_and_memory(live_case: Authorisation) -> None:
    """(c) Throughput and memory recorded on named hardware and profile. Payloads are shipped fixtures only.

    Four batches of five shipped text fixtures: inputs and tokens per second, the leg process's peak RSS, the deployment profile, and the host's hardware (`platform`, `os.sysconf`; no subprocess). Daemon-side memory is unobserved: no allowed path reads it (`ollama ps` is never run).
    """  # noqa: E501
    spec = case("PT-5.c")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt5c", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt5_c(bind_legs(h, launcher, layer))
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt5_d_image_input_path(live_case: Authorisation) -> None:
    """(d) Whether an image input path exists through `/api/embed`. A negative result goes to the operator as Q-1, not an M0 failure.

    Raw `/api/embed` requests through the product zone: the same shipped text twice (determinism), then with a shipped crop in an `images` field, then with a second crop. The path exists only if it is answered 200, the vector differs from the text-only one and two images differ. Refused by the zone, rejected by the daemon, ignored and inconclusive are all negative and go to the operator as Q-1.
    """  # noqa: E501
    spec = case("PT-5.d")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt5d", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt5_d(bind_legs(h, launcher, layer))
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt5_e_cross_modal_recall(live_case: Authorisation) -> None:
    """(e) If (d) is positive: recall@1 ≥ 0.8 over ≥10 crop pairs.

    Runs only if (d) is positive and at least 10 crop pairs exist. The shipped S-09 set has 9 crops, so with the current fixtures this is not run (never a pass), with the shortfall named; a positive (d) with a larger crop set runs recall@1 of crop to source-page text.
    """  # noqa: E501
    spec = case("PT-5.e")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt5e", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt5_e(bind_legs(h, launcher, layer))
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt1_c_embedding_count_equality(live_case: Authorisation) -> None:
    """The same equality applies, per DoD 3, to the embedding role on `/api/embed` in the S-21 window: the `daemon`-zone counter for `/api/embed` equals the embedding-role ledger rows and, where observable, the daemon access lines for that path. Any mismatch fails M0. Every ledger row of the window carries the DoD 3 fields (M-1).

    Measured over this case's own window: one leg process embeds six batches of shipped text fixtures on the embedding role and nothing else uses `/api/embed`; the zone counter and ledger rows are read in that process, the access lines from the daemon log on the host (the term may be unobservable: recorded as a weakening).
    """  # noqa: E501
    spec = case("PT-1.c.embedding")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt1cemb", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt1_c_embedding(
                bind_legs(h, launcher, layer), daemon_log_observer(os.environ)
            )
        conclude_and_settle(h, spec, outcome)
