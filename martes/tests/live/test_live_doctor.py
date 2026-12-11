"""DOCTOR (S-26): ``martes doctor`` live in the container profile, with negative cases (plan S-13).

Daemon lane, last. Read-only against the daemon (its version, its model list, and one minimal call
per cloud role over a shipped fixture); never stopped, restarted or bound on 11434 (C6). Five
engine runs of ``martes doctor``: the positive run, and four negative runs (a wrong key; a removed
key; an unreachable daemon on an alternate unused host port, A9; an absent tag, the embedding role
pointed at a nonexistent ``martes-test-`` name). The host listen check runs immediately before the
first run and immediately after the last. The judge is in ``proving.cases.doctor_live`` and is
proven offline against the product's own report writer.

The positive run, the unreachable-daemon run and the absent-tag run need the real Materials
Project key, which reaches the engine only through the optional secrets file: those runs ask
``h.launcher(site=..., secrets_file=True)``, which the runner admits for S-20 and S-26 only (no
test opens, reads or hashes the file). The wrong-key and removed-key runs never get it. After the
last run and the second host listen check, ``h.count_real_key`` counts the real key's forms over
every captured stream and staging file and the engine data directory (S28-02). Before the first
and after the last real-key run, ``h.observe_receiver`` looks for a running ``otlp-receiver``
container (names and states only); ``receiver_ran`` comes from those looks, and a receiver
running, or a look that cannot be made, leaves DOCTOR not passed with the reason.

The credit floor (G2 plan amendment 4 item 6) reads the earlier S-26 run records
(``MARTES_PROVING_RECORDS``, default the staging root) for credited ``DOCTOR`` results on this
session's pins, before this run concludes; no call is made for it.
"""

from __future__ import annotations

import secrets

import pytest

from capture.capture import STAGING_ROOT
from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.doctor_live import judge_doctor, read_prior_runs
from proving.cases.engine_controls import RunSummary, summarise_run
from proving.cases.harness import LiveHarness
from proving.cases.hostcheck import read_host_listing
from proving.cases.listeners import CaptureListener
from proving.cases.outcome import settle
from proving.cases.receiver_watch import receiver_ran
from proving.runner.compose import ComposeLauncher
from proving.runner.errors import RunnerRefused
from proving.runner.real_key import RealKeyCount


@pytest.mark.live
def test_doctor_live(live_case: Authorisation) -> None:
    """`martes doctor`, run in the container profile, performs a real authenticated check against every member of the doctor dependency set: the daemon; each cloud model (tag present, plus a minimal call); the embedding tag; Materials Project; every OPTIMADE provider. Negative cases, each of which must give its named error and exit 3: a wrong or removed Materials Project key; an unreachable daemon, simulated with an alternate unused port (A9); an absent tag, using a nonexistent `martes-test-` name. The classifier line reads as pinned, and nothing describes classifier layer 2 as active (SEC-R4-11). Host listen check immediately before and immediately after `doctor` (C4).

    Positive run: every dependency-set member has an ``ok`` check line with its call evidence (the
    daemon's version; each role's tag; the embedding digest equal to its pin; one minimal call per
    cloud model over a shipped fixture; Materials Project's database version; each OPTIMADE
    provider's API version, or a fenced ``degraded`` line), exit 0 with ``checks_failed`` zero,
    the classifier line is the pinned text and nothing describes classifier layer 2 as active.
    Negative runs each give their named error and exit 3 (``DependencyAuthFailed`` for a wrong
    key and for a removed key, ``DependencyUnavailable`` on ``daemon`` for the alternate unused
    port, ``ModelUnavailable`` ``tag_absent`` for the nonexistent test tag) and nothing else fails
    in them. G2 plan amendment 4 item 6: nothing else fails; a ``degraded`` OPTIMADE line is not a
    failure. Every OPTIMADE timeout records its phase as a code, and a connect-phase timeout is a
    hard failure routed to the driver; ``policy_hash`` equals the package-only hash; and each
    listed OPTIMADE provider returns ``ok`` in at least one S-26 run (limb
    ``optimade_ok_floor_<provider>``), or that limb is not run, unmet for provider reasons and
    routed. Both host listen checks must be loopback-only. The limb ``real_key_byte_count`` holds
    only on a clean count.
    """  # noqa: E501
    spec = case("DOCTOR")
    with LiveHarness.open(spec, live_case) as h:
        canaries = h.session.canaries()
        base = h.layer("doctor", {})
        absent = h.layer(
            "doctor-absent-tag",
            {"models.embedding.tag": f"martes-test-{h.run_id}-{secrets.token_hex(4)}"},
        )
        with CaptureListener() as spare:
            unused_port = spare.port  # an alternate port, released before the run (never 11434)
        before = read_host_listing()

        def doctor(
            launcher: ComposeLauncher, label: str, credentials: tuple[str, ...]
        ) -> RunSummary:
            return summarise_run(
                h.run_cli(launcher, ["doctor"], label=label, credentials=credentials), canaries
            )

        no_credentials: tuple[str, ...] = ()  # the audit key is not a credential (S-41, NQ-7)
        with h.launcher(site=base, secrets_file=True) as launcher:
            receiver_before = h.observe_receiver(launcher)
            h.record_images(launcher)
            positive = doctor(launcher, "doctor", no_credentials)
        negatives: dict[str, RunSummary | None] = {}
        with h.launcher(site=base) as launcher:  # the run's canary key: wrong by construction
            negatives["wrong_key"] = summarise_run(
                h.run_cli(launcher, ["doctor"], label="doctor-wrong-key"), canaries
            )
        with h.launcher(site=base) as launcher:
            negatives["removed_key"] = doctor(launcher, "doctor-removed-key", no_credentials)
        unreachable = f"http://host.docker.internal:{unused_port}"
        with h.launcher(site=base, ollama_url=unreachable, secrets_file=True) as launcher:
            negatives["unreachable_daemon"] = doctor(launcher, "doctor-no-daemon", no_credentials)
        with h.launcher(site=absent, secrets_file=True) as launcher:
            negatives["absent_tag"] = doctor(launcher, "doctor-absent-tag", no_credentials)
        after = read_host_listing()
        count: RealKeyCount | None = None
        refused: str | None = None
        with h.launcher(site=base, secrets_file=True) as launcher:
            receiver_after = h.observe_receiver(launcher)
            try:
                count = h.count_real_key(
                    launcher, receiver_ran=receiver_ran(receiver_before, receiver_after)
                )
            except RunnerRefused as refusal:
                refused = refusal.reason_code
        prior = read_prior_runs(default_root=STAGING_ROOT, pins=h.pins.pins)
        outcome = judge_doctor(
            positive,
            negatives,
            before,
            after,
            real_key=count,
            real_key_refused=refused,
            receiver=(receiver_before, receiver_after),
            prior=prior,
        )
        settle(h.conclude(spec, outcome, image="engine"))
