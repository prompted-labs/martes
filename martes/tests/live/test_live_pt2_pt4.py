"""The glm-5.3-flash ingestion cases of S-19: PT-2, PT-4 and PT-1 (c) on glm.

Each runs its legs in the test-runner container through the real C-04 transport and C-06 client,
on a test layer derived from the base site layer. Fixtures are shipped (S-08 contract
fixtures, S-09 page images), by manifest id; nothing of a model's output is recorded.
"""

from __future__ import annotations

import os

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.counts import daemon_log_observer
from proving.cases.harness import LiveHarness
from proving.cases.livesupport import bind_legs, conclude_and_settle
from proving.cases.pt2_pt4 import run_pt1_c_glm, run_pt2, run_pt4


@pytest.mark.live
def test_pt2_ingestion_contracts(live_case: Authorisation) -> None:
    """PT-2 (M0; glm-5.3-flash ingestion contracts). The PT-1 (b) bar per contract, with vision on `Transcription`, `CropCheck` and `Narration`. PT-1 (b): for each contract, 20 live tool-output calls. Pass: ≥19/20 valid within the retry limit, mean retries ≤ 1.0. Otherwise the same bar applies in prompted mode, and a pass there records prompted mode for that contract.

    The six ingestion contracts (Transcription, CropCheck, Narration with S-09 images paired by
    manifest id; ExtractionProfile, Extraction, ClaimSet text-only), over the S-08 fixtures
    `contracts.<contract>.01` to `.20`. Valid means a typed output within the retry limit; a
    call that exhausted the limit counts the limit as its retries (mean over all 20 calls). The
    prompted series runs only for a contract that misses the bar in tool mode.
    """  # noqa: E501
    spec = case("PT-2")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt2", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt2(bind_legs(h, launcher, layer))
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt4_numeric_transcription(live_case: Authorisation) -> None:
    """PT-4 (M0). glm-5.3-flash numeric transcription: ≥10 born-digital pages from ≥3 OA papers, ≥200 numeric tokens. Pass: ≥98% exact match after fixed normalisation. Reading: scored as S-09's fixture record pins it: normalisation `pt4.normalisation` version 1.1.0 (the gate; version 1.0.0 is also scored, reported only), then multiset recall over all pages (matched tokens divided by ground-truth tokens) against 0.98; precision and per-page recall are reported, not gated (the review routed this reading to a pin check before S-19).

    The 12 shipped page images (3 papers; 268 ground-truth tokens under 1.1.0, 278 under 1.0.0)
    are each sent with the S-08 text fixture `contracts.transcription.NN`; the model's
    `numeric_tokens`, joined by spaces, are normalised and tokenised by each pinned rule (read
    from the shipped specs, their test vectors run first) and compared as multisets in the leg;
    only counts return. Tool mode.
    """  # noqa: E501
    spec = case("PT-4")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt4", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt4(bind_legs(h, launcher, layer))
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
def test_pt1_c_glm_count_equality(live_case: Authorisation) -> None:
    """The same equality applies, per DoD 3, to glm-5.3-flash in the S-19 window: the `daemon`-zone counter for `/v1/chat/completions` equals the glm-5.3-flash ledger rows and the daemon access lines for that path. Any mismatch fails M0. Every ledger row of the window carries the DoD 3 fields (M-1): prompt id, version and sha256; model id; output mode; token counts; duration.

    Measured over this case's own window: one leg process makes 3 live calls on each of the six
    ingestion prompts (vision prompts paired with S-09 images) and nothing else on `/v1`; the zone
    counter and ledger rows are read in that process, the access lines from the daemon log on the
    host (`MARTES_DAEMON_LOG` or the default path; CP-U3 (ii), a recorded decision).
    """  # noqa: E501
    spec = case("PT-1.c.glm")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt1cglm", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt1_c_glm(bind_legs(h, launcher, layer), daemon_log_observer(os.environ))
        conclude_and_settle(h, spec, outcome)
