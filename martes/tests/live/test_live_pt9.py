"""PT-9 (S-24): telemetry, on the off-daemon lane (plan S-13).

Every case is one engine process (``prog_pt9_case``); the keyed case reaches the ``otlp-receiver``
of the ``proving`` profile, and a test-runner leg reads what the receiver accepted
(``legs_pt9.receiver_report``). The lane makes no chat, embed or tag call: each result line records
the process's own ``daemon``-zone counters for ``/v1/chat/completions`` and ``/api/embed`` and the
judge fails if either is non-zero. No real vendor key is ever passed (the launcher cannot).
"""

from __future__ import annotations

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.engine_controls import summarise_run
from proving.cases.harness import LiveHarness
from proving.cases.outcome import CaseOutcome, settle
from proving.cases.pt9 import PT9_CASES, credentials_for, judge_pt9, label_for


@pytest.mark.live
def test_pt9_telemetry(live_case: Authorisation) -> None:
    """PT-9: every case in the design's PT-9 list holds. In addition: the SDK `data_dir` file list is recorded and scanned for canaries, with zero bytes found (PO-R4-02); whether the SDK contacts the base URL for a token or project lookup is recorded; and the readiness line reads "verified against a local receiver; real-key ingest unverified" unless a real key is supplied.

    Cases, each one process: keyless; sentinel; a canary in ``LOGFIRE_API_KEY``; a saved credentials
    file in each default SDK location with the sentinel set; a non-allowlisted attribute canary with
    export off; each of the six refused ``LOGFIRE_*`` switches; the package-coded destinations; and
    a keyed run (the session's ``LOGFIRE_TOKEN`` canary, target ``proving_receiver``, profile
    ``proving``) whose spans carry allowed names, non-allowed names, HTTP-body-shaped attributes and
    an exception event. The receiver leg reports names and counts of what was accepted; the receiver
    container's own log is scanned for canary bytes. The SDK's request list (method, host, path) is
    recorded, so a token or project lookup against the base URL shows. Readiness line, recorded
    always: "verified against a local receiver; real-key ingest unverified".
    """  # noqa: E501
    spec = case("PT-9")
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("pt9", {})) as launcher:
        h.record_images(launcher)
        canaries = h.session.canaries()
        runs = {}
        receiver = None
        log_hits = None
        h.execute(launcher, ["up", "-d", "--wait", "otlp-receiver"])
        try:
            not_ready = h.require_receiver(launcher, label="pt9-ready")
            if not_ready is not None:
                # nothing is sent to a receiver that is not listening: not passed, by reason
                outcome = CaseOutcome.judged(
                    spec.case_id,
                    calls=(),
                    failures=(not_ready,),
                    measures={"receiver_ready": False},
                )
                settle(h.conclude(spec, outcome, image="engine"))
            for name in PT9_CASES:
                runs[name] = summarise_run(
                    h.run_program(
                        launcher,
                        "prog_pt9_case",
                        (name,),
                        label=label_for(name),
                        credentials=credentials_for(name),
                    ),
                    canaries,
                )
            receiver = h.run_leg(
                launcher,
                "legs_pt9.receiver_report",
                label="pt9-receiver",
            ).report
            logs = h.execute(launcher, ["logs", "otlp-receiver"])
            log_hits = canaries.count_bytes(logs.stdout) + canaries.count_bytes(logs.stderr)
        finally:
            h.execute(launcher, ["down"])
        settle(h.conclude(spec, judge_pt9(runs, receiver, log_hits), image="engine"))
