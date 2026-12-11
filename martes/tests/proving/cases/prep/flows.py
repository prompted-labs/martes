"""The live flows of the S-54 and S-56 cases (plan S-53a; single governing leg, S-53a-r addendum).

S-54 runs one ``legs_prep`` leg in the test-runner container (``proving.cases.runner.legs_prep``,
a thin registration of ``prep.preread.leg_body``) and judges its report on the host; S-55 runs on
the host (``prep.devmode``). S-56 re-hosts the fetch into a keyed ``engine`` one-off (C-3 Route
A, driver amendment 2) and relays its report through a keyless test-runner leg. The preread and
the dev-mode rounds are single-leg since post-freeze delta amendment 2: ``MODEL_PINS`` pins the
adopted governing classifier and the challenger leg is recorded retired (S-65b superseded).

**No harness bootstrap read.** ``LiveHarness.layer`` builds its layer through ``base_site``, which
reads ``GET /api/tags`` (an engine container). S-56 may not make that read, and S-54 has no need
of a second one, so both flows write a layer straight from the plan defaults (``fill_base``),
without the local roles (``bootstrap_of``): the layer needs no daemon pin because neither leg
builds a daemon client. S-56 also replaces ``base_site`` by a refusal for the case's lifetime.
"""

from __future__ import annotations

from pathlib import Path

from proving.cases.authorise import Authorisation
from proving.cases.catalog import CaseSpec
from proving.cases.harness import LiveHarness
from proving.cases.hostcheck import DAEMON_PORT, judge_listen, read_host_listing
from proving.cases.outcome import CaseOutcome, settle
from proving.cases.prep.pin_evidence import (
    judge_pin_evidence,
    load_pinned_specs,
    pin_evidence_budget,
    refuse_base_site,
    spec_payload,
)
from proving.cases.prep.preread import judge_preread, judge_reach
from proving.cases.pt10.pins import MARTES_ROOT, MODEL_PINS
from proving.cases.site import PLAN_ROLE_TAGS, bootstrap_of, fill_base, write_layer
from proving.runner.errors import RunnerRefused

__all__ = ["daemon_free_layer", "flow_pin_evidence", "flow_preread", "flow_reach"]

PREREAD_LEG = "legs_prep.preread"
PIN_EVIDENCE_LEG = "legs_prep.pin_evidence"
REQUESTS = MARTES_ROOT / "evals" / "c26_v1" / "products" / "requests.json"
SECRETS_REFUSED = "secrets_file_not_authorised"


def daemon_free_layer(h: LiveHarness, name: str) -> Path:
    """The plan-default site layer without any local role, written under the staging tree."""
    document, _ = fill_base({})
    return write_layer(bootstrap_of(document), Path(h.staging) / "layers" / f"{name}.toml")


def _preread_tags() -> list[str]:
    """The single governing leg's tag plus the embedding model (post-freeze delta amendment 2).

    The preread is single-leg: ``MODEL_PINS`` pins the adopted classifier (S-53a-r addendum) and
    the challenger leg is recorded retired (S-65b superseded; plan A2), so no challenger tag is
    read and none may be claimed."""
    return [*MODEL_PINS, PLAN_ROLE_TAGS["embedding"]]


def flow_preread(spec: CaseSpec, live_case: Authorisation) -> CaseOutcome:
    """S-54: the container's read-only reads, judged against the pins."""
    with LiveHarness.open(spec, live_case) as h:
        layer = daemon_free_layer(h, "s54")
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            run = h.run_leg(
                launcher,
                PREREAD_LEG,
                label="s54-preread",
                args={"tags": ",".join(_preread_tags())},
                layer=layer,
            )
        outcome = judge_preread(
            spec.case_id,
            run.report,
            pins=MODEL_PINS,
            embedding_tag=PLAN_ROLE_TAGS["embedding"],
        )
        return settle(h.conclude(spec, outcome, image="test_runner"))
    raise AssertionError("unreachable")  # pragma: no cover


def flow_reach(spec: CaseSpec, live_case: Authorisation) -> CaseOutcome:
    """PT-11 (a): the container's reads, with the host's L3 listing for 11434."""
    listing = judge_listen(spec.case_id, read_host_listing(DAEMON_PORT))
    with LiveHarness.open(spec, live_case) as h:
        layer = daemon_free_layer(h, "pt11a-reach")
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            run = h.run_leg(
                launcher,
                PREREAD_LEG,
                label="pt11a-reach",
                args={"tags": ",".join(_preread_tags())},
                layer=layer,
            )
        outcome = judge_reach(spec.case_id, run.report, listing)
        return settle(h.conclude(spec, outcome, image="test_runner"))
    raise AssertionError("unreachable")  # pragma: no cover


def flow_pin_evidence(spec: CaseSpec, live_case: Authorisation) -> CaseOutcome:
    """S-56: the evidence fetch in a keyed ``engine`` one-off, zero daemon contact (C-3 Route A).

    The Materials Project key reaches the engine container's environment only through compose
    ``env_file`` (the launcher's ``secrets_file`` option, authorised for S-56 in the driver's
    amendment 2). The keyed launcher runs ``prog_pin_evidence`` as ``python -c <source>`` with the
    pinned requests' structural specs on stdin: the program fetches the 7 pinned requests under
    the byte-identical zero-daemon guard, keeps the key out of the report by a count-only check,
    and writes the report to the engine data volume under the case's run id
    (``/var/lib/martes/proving-s56/<run-id>/report.json``). A **keyless** test-runner one-off (the
    registered ``legs_prep.pin_evidence`` relay leg, N3-6) then copies exactly that file into the
    host staging tree, where the judge reads it. No engine *service* is started and no ranker
    runs; the report states the execution context truthfully (``engine_one_off_container``). The
    one-off's timeout is sized from the work -- ``pin_evidence_budget(expected)`` -- never the
    launcher's fixed default (amendment 4 § 2: the measured batch needs ~850 s; the 600 s
    default killed the live run with two requests unstarted).

    The fetch and the relay both refuse before any byte moves if the daemon route is touched: a
    daemon client, zone or transport is refused; a socket connect to the daemon port is refused
    and counted in the engine process; the host harness's bootstrap read (``base_site``) is
    replaced by a refusal for the case's lifetime. If the launcher refuses the secrets route the
    case is reported ``NOT RUN``; it never runs on a canary key. The report used is the relayed
    one only when the engine program confirmed writing it (its ``pin_evidence`` result line,
    ``outcome=wrote``) and the relay leg returned it."""
    specs = load_pinned_specs(REQUESTS)
    expected = len(specs)
    with LiveHarness.open(spec, live_case) as h:
        refuse_base_site(h)
        layer = daemon_free_layer(h, "s56")
        try:
            keyed_cm = h.launcher(site=layer, secrets_file=True)
        except RunnerRefused as refusal:
            if refusal.reason_code != SECRETS_REFUSED:
                raise
            return settle(CaseOutcome.not_run(spec.case_id, "secrets_route_not_authorised"))
        with keyed_cm as keyed:
            h.record_images(keyed)
            fetch_run = h.run_program(
                keyed,
                "prog_pin_evidence",
                ["--run-id", h.run_id],
                label="s56-pin-evidence",
                stdin=spec_payload(specs),
                budget=pin_evidence_budget(expected),
            )
            confirmed = fetch_run.fields("pin_evidence", outcome="wrote") is not None
        with h.launcher(site=layer) as relay_launcher:
            relay = h.run_leg(
                relay_launcher,
                PIN_EVIDENCE_LEG,
                label="s56-pin-evidence-relay",
                args={"run_id": h.run_id},
            )
        report = relay.report if confirmed and relay.failure is None else None
        outcome = judge_pin_evidence(spec.case_id, report, expected_requests=expected)
        return settle(h.conclude(spec, outcome, image="engine"))
    raise AssertionError("unreachable")  # pragma: no cover
