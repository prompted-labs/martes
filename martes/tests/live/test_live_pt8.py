"""The PT-8 recording case of S-25 (plan S-13): figures assembled from earlier runs' records.

No call is made here: it reads the credited S-18, S-19 and S-22 run records
(``MARTES_PROVING_RECORDS``, default the staging root) and records the figures with their
run ids, or marks them documented, observed or unknown.
"""

from __future__ import annotations

# D2: enter the capture <-> proving.runner import cycle from the runner side (see proving.cases)
import proving.runner  # noqa: F401

# isort: split

import pytest

from capture.capture import STAGING_ROOT
from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.harness import LiveHarness
from proving.cases.livesupport import conclude_and_settle
from proving.cases.pt8 import run_pt8


@pytest.mark.live
def test_pt8_figures_from_records(live_case: Authorisation) -> None:
    """PT-8 (M0). Recorded: cloud throughput, latency per stage type, Claimify calls per paper, the usage-limit signal as the daemon surfaces it (observed, never provoked), and the usage figures the account exposes. Every figure is recorded with its run ids, or marked documented, observed or unknown.

    Figures are read from credited results only, and only from records whose image ids equal
    this session's pins file (a result on a superseded image digest is not used; it is listed
    with a code). Cloud throughput is requests per second over each PT-1 (c) window; latency per stage
    type is the per-call latency of each contract in the PT-1 (b) and PT-2 series; Claimify calls
    per paper and the account usage figures are `unknown` unless a record supplies them (no
    extraction pipeline and no allowed usage path exist at M0); the usage-limit signal is
    `observed` only if a run stopped on it. With no credited source result the case is not run.
    """  # noqa: E501
    spec = case("PT-8")
    with LiveHarness.open(spec, live_case) as h:
        outcome = run_pt8(default_root=STAGING_ROOT, pins=h.pins.pins)
        conclude_and_settle(h, spec, outcome, image=None)
