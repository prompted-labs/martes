"""PT-3 (S-20): Materials Project, OPTIMADE and Unpaywall (plan S-13).

Off-daemon lane: no chat, embed or tag call, nothing aimed at port 11434. Two engine programs run
the product's own ``service``-zone clients under the unmodified package policy:
``prog_pt3_public`` (OPTIMADE per provider, and one Unpaywall call without the contact address; no
credential) and ``prog_pt3_materials_project`` (one authenticated query with the real key).

The real Materials Project key reaches the engine only through the optional secrets file: the
Materials Project leg asks ``h.launcher(site=..., secrets_file=True)``, which the runner admits for
S-20 and S-26 only and turns into ``MARTES_SECRETS_FILE=<path>`` for compose (no test opens, reads
or hashes the file). The public leg runs without it. After the Materials Project leg, on the same
secrets-file launcher, ``h.count_real_key`` counts the real key's forms over every captured
stream and staging file and the engine data directory (S28-02; counts only come back). Before and
after that leg, ``h.observe_receiver`` looks for a running ``otlp-receiver`` container (names and
states only); ``receiver_ran`` comes from those looks, and a receiver running, or a look that
cannot be made, leaves the case not passed with the reason. The judge is in
``proving.cases.pt3`` and is proven offline.
"""

from __future__ import annotations

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.engine_controls import summarise_run
from proving.cases.harness import LiveHarness
from proving.cases.outcome import settle
from proving.cases.pt3 import judge_pt3
from proving.cases.receiver_watch import receiver_ran
from proving.runner.errors import RunnerRefused
from proving.runner.real_key import RealKeyCount


@pytest.mark.live
def test_pt3_materials_project_and_optimade(live_case: Authorisation) -> None:
    """PT-3 (M0). Recorded: Materials Project field names, database version, key header name and rate limits; OPTIMADE grammar on `elements` and `nelements` per provider; whether Unpaywall requires the contact address. Pass: one authenticated Materials Project query and one two-filter OPTIMADE query per provider each return ≥1 live result.

    Recorded as measures: the Materials Project returned field names, database version, API
    version, key header name (never a value) and rate-limit headers; per OPTIMADE provider the API
    version, the filter text and whether the returned records satisfy the ``elements`` and
    ``nelements`` filter; whether Unpaywall requires the contact address (one call without it; none
    is ever sent). Pass: one authenticated Materials Project query and one two-filter OPTIMADE
    query per provider each return at least one live result. The limb ``real_key_byte_count``
    (S-20: no recording, log or record contains the real key) holds only on a clean count.
    """  # noqa: E501
    spec = case("PT-3")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt3", {})
        canaries = h.session.canaries()
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            public = summarise_run(
                h.run_program(
                    launcher,
                    "prog_pt3_public",
                    (),
                    label="pt3-public",
                    credentials=(),
                ),
                canaries,
            )
        with h.launcher(site=layer, secrets_file=True) as launcher:
            receiver_before = h.observe_receiver(launcher)
            materials_project = summarise_run(
                h.run_program(
                    launcher,
                    "prog_pt3_materials_project",
                    (),
                    label="pt3-materials-project",
                    credentials=(),
                ),
                canaries,
            )
            receiver_after = h.observe_receiver(launcher)
            count: RealKeyCount | None = None
            refused: str | None = None
            try:
                count = h.count_real_key(
                    launcher, receiver_ran=receiver_ran(receiver_before, receiver_after)
                )
            except RunnerRefused as refusal:
                refused = refusal.reason_code
        outcome = judge_pt3(
            public,
            materials_project,
            real_key=count,
            real_key_refused=refused,
            receiver=(receiver_before, receiver_after),
        )
        settle(h.conclude(spec, outcome, image="engine"))
