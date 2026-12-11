"""The M1 preparation live cases: S-54, S-55 and S-56.

Every case is marked ``live`` and takes ``live_case``: it runs only through ``python -m
proving.runner live --step S-54|S-55|S-56``, and is reported ``NOT RUN`` in any other session. No
offline lane collects one. None is cited as DoD evidence (NQ-1). Member text, where a case sends any
(S-55), is read only by the runner's request source at run time, to be sent to the local daemon.
"""
# ruff: noqa: E501

from __future__ import annotations

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.prep.devmode import flow_dev_round
from proving.cases.prep.flows import flow_pin_evidence, flow_preread, flow_reach


@pytest.mark.live
def test_s54_preread_records(live_case: Authorisation) -> None:
    """Record the tags (digests against `pulls/pins.md`, remote fields, name form), `/api/show` (`thinking.values`, licence, build, capabilities) and the daemon version. If the version is not 0.40.19, route FU-M0-35. Record the daemon log level or debug state if S-30 item 9 found it observable; otherwise "not observable" (ADV-3). T-min recorded per model; digests match the pins; the version is recorded; the reach result is recorded; zero chat or embed bytes; L1 to L15 hold.

    One test-runner leg (``legs_prep.preread``) makes the observer's read-only requests from the
    container: ``GET /api/tags``, ``GET /api/version`` and ``POST /api/show`` for the two classifier
    tags and the embedding tag. No chat, no embed. The classifier digests are matched to the pins;
    the embedding digest is recorded as observed. The daemon log level is recorded as "not
    observable": no allowlisted route reports it.
    """
    flow_preread(case("S-54.preread"), live_case)


@pytest.mark.live
def test_pt11_a_reach_from_the_container(live_case: Authorisation) -> None:
    """PT-11 (a): these reads succeeding from the container, while L3 shows a loopback-only host listener, is the reach result. A failure stops the lane and routes to the review as a design re-entry (NQ-6b). It is never fixed by widening the bind.

    The container reaches the daemon at its configured endpoint (``MARTES_OLLAMA_URL``), checked by
    the same read-only reads as S-54, while the host's listing for 11434 shows loopback only (the
    L3 host check, ``read_host_listing``). Holds iff both. A failure is this case's failure; the
    bind is never widened.
    """
    flow_reach(case("PT-11.a.reach"), live_case)


@pytest.mark.live
def test_s55_development_round(live_case: Authorisation) -> None:
    """Dev/gate hygiene. The development set is authored first, separately, and is the only material prompt iteration may use. A round runs the S-53a development-mode case on the prompt owner's committed prompt sha. Each round record also reports the early-warning figures (V3-5): dev-split admits per zero-admit stratum, and the dev-split false-refusal rate over dev allow members. The 7 pinned requests are gate members and never run here. Gate members are never run or read. No gate member is scored; zero cloud calls.

    One development round per configured classifier model, on the host, against the loopback
    daemon, over ``manifest_dev.jsonl`` only, in the product configuration ``T-min``. Development
    mode refuses a gate member. The round records structural figures by count and is never scored.
    """
    flow_dev_round(case("S-55.devmode"), live_case)


@pytest.mark.live
def test_s56_pin_evidence_fetch(live_case: Authorisation) -> None:
    """Run the S-53a case inside a keyed engine one-off (`docker compose run engine`; C-3 Route A, the change record). The Materials Project key is supplied to the engine container only by compose `env_file` from `MARTES_SECRETS_FILE`; the review's shell never holds it, and the file is never opened. Fetch the 7 pinned requests' candidate spaces from Materials Project and every listed OPTIMADE provider. Record normalised values, retrieval times, database versions and source URLs. No engine service is started and the ranker does not run. It builds no daemon transport, and its bootstrap makes no `GET /api/tags`; the case asserts the daemon-zone counters are 0. Every value carries source, time and database version; the daemon-zone counter is 0 and no `/api/tags` call is logged; no raw body is stored; the report is key-free by construction (the count-only check replaces any field carrying the key before it is written); the count-only credential scan of the run record finds zero keys; the record states the execution context: the engine one-off container.

    One keyed engine one-off runs `prog_pin_evidence` (the engine image is not rebuilt: the program ships as `python -c <source>`, with the pinned requests' structural specs on stdin), writes the report to `/var/lib/martes/proving-s56/<run-id>/report.json`, and a **keyless** test-runner one-off (the `legs_prep.pin_evidence` relay leg, N3-6) copies that file into the staging tree, where the judge reads it.

    The case refuses to run on any daemon transport or `/api/tags` read: a daemon client, zone or transport is refused; a socket connect to the daemon port is refused and counted in the engine process (the byte-identical guard, precondition P2); the host harness's bootstrap read (`base_site`) is replaced by a refusal for the case's lifetime. The layer is built from the plan defaults without any local role. If the launcher refuses the secrets route the case is reported ``NOT RUN``; it never runs on a canary key.
    """
    flow_pin_evidence(case("S-56.pinevidence"), live_case)
