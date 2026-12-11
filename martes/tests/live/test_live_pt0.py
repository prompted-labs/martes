"""PT-0: the canary sink scan, the milestone's first live call (DoD 1)."""

from __future__ import annotations

# D2: enter the capture <-> proving.runner import cycle from the runner side (see proving.cases)
import proving.runner  # noqa: F401

# isort: split

import os
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Final

import pytest

from capture.capture import STAGING_ROOT
from capture.promote import RECORDINGS_ROOT
from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.harness import ContainerRun, LiveHarness
from proving.cases.n3 import n3_statuses
from proving.cases.outcome import settle
from proving.cases.pt0 import Pt0Evidence, judge_pt0, promote_echo_recording
from proving.cases.runner.legs_pt0 import CAPTURE_NAME
from proving.runner.errors import RunnerRefused
from proving.sinks.daemon_log import CANARY_COUNT, DaemonLogObserver
from proving.sinks.enumerator import SinkSet, TreeSink

SPEC: Final = case("PT-0")
INGESTION_TAG: Final = "glm-5.3-flash:cloud"
EMBEDDING_TAG: Final = "embeddinggemma-2:270m"
LEG_MODES: Final = ("chat", "embed", "handled")


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).isoformat()


def _daemon_log_count(h: LiveHarness) -> int | None:
    """CP-U3 (i), approved: a count only; ``None`` when the log cannot be read."""
    try:
        observer = DaemonLogObserver(frozenset({CANARY_COUNT}))
        return observer.canary_count(h.session.canaries())
    except (OSError, RunnerRefused):
        return None


def _doctor_policy(run: ContainerRun) -> Mapping[str, Any] | None:
    return run.fields("doctor", record="check", check="policy_hash")


@pytest.mark.live
def test_pt0_canary_sink_scan(live_case: Authorisation, live_session_started: datetime) -> None:
    """PT-0: the card's DoD 1 fixture, plus a forced uncaught exception carrying a canary,
    plus `canary.request_text` sent to `glm-5.3-flash:cloud` on `/v1/chat/completions`
    under `StructuredInputPass(ShippedFixture)` and to the embedding role on `/api/embed`.
    The embedding pin is the digest observed at that time; it is recorded, and PT-5
    confirms it. The sink set adds the SDK `data_dir`. Pass: zero bytes of any canary in
    every member of the sink set. The daemon-log canary count is a recorded observation,
    not a gate. It may be completed after the run while the log still covers the window;
    otherwise the two canary legs are re-run. "Present" routes Q-H. "Live call" means a
    call by martes code, product or test, to the daemon or any external service (A1).
    PT-0's echo leg runs from the test-runner container, through the real C-04 transport
    with the CP-D0 § 1 `ServiceOverlay` as its `policy=` input, on a canary-only
    environment. It is credited only after N3-1 to N3-6 pass. The CP-D0 fallback, a
    canary-keyed Materials Project call, is a change record for the operator and is never a
    silent swap.

    Order (each step a one-off container on the S-14p images; every credential a canary):

    1. the N3 outcomes this session recorded (run ``test_live_n3.py`` first, same step);
    2. engine ``prog_pt0 tags``: the embedding role's digest observed now (the first live call);
       the PT-0 site layer pins it, with ``glm-5.3-flash:cloud`` on the ingestion role;
    3. runner ``legs_pt0.sinks_snapshot`` and the host listing of ``tests/recordings``;
    4. engine: ``chat`` and ``embed`` of ``canary.request_text``, the forced egress denial of a
       credential-bearing URL (``deny --credential yes``), a forced handled error and a forced
       uncaught exception, each carrying a canary read from the environment;
    5. runner ``legs_pt0.echo``: the credentialed echo call and an uncredentialed recording
       capture (staged under this run's staging directory);
    6. engine ``prog_pt0 rows``, ``martes config show`` and ``martes doctor`` (policy hashes,
       and ``site_extended = false``: the package policy only, V14-06);
    7. runner ``legs_pt0.sinks_scan`` (engine data directory and SDK ``data_dir``, staging,
       receiver) and the host scan (recordings, every captured stream and container log);
    8. promotion of the staged recording to ``recordings/S-15/`` (S28-06): a refusal, for example
       a global IP literal echoed back as ``origin``, is recorded as "staged, not promoted" with
       its reason code, never the address, and is not a crash.

    The daemon log and the daemon's onward cloud traffic carry the recorded dispositions of
    ``proving.sinks.enumerator.DISPOSITIONS``; the daemon-log canary count is observed after the
    run (CP-U3 (i)) and recorded, never gated.
    """
    with LiveHarness.open(SPEC, live_case) as h:
        n3 = n3_statuses(h.step_id, since=live_session_started, staging_root=STAGING_ROOT)
        base = h.layer("pt0-base", {})
        with h.launcher(site=base) as launcher:
            images = h.record_images(launcher)
            argv = ["tags", "--run-id", h.run_id]
            tags_run = h.run_program(launcher, "prog_pt0", argv, label="tags")
        tags = tags_run.fields("pt0_leg", mode="tags")
        overrides: dict[str, Any] = {
            "models.ingestion.tag": INGESTION_TAG,
            "models.embedding.tag": EMBEDDING_TAG,
        }
        if tags is not None and tags.get("embedding_digest"):
            overrides["models.embedding.digest"] = tags["embedding_digest"]
        layer = h.layer("pt0", overrides)
        engine: dict[str, Mapping[str, Any] | None] = {"tags": tags}
        with h.launcher(site=layer) as launcher:
            before = h.run_leg(launcher, "legs_pt0.sinks_snapshot", label="snapshot", layer=layer)
            host_trees = SinkSet([TreeSink("recordings", "recordings", RECORDINGS_ROOT)])
            host_before = host_trees.snapshot()
            for mode in LEG_MODES:
                run = h.run_program(launcher, "prog_pt0", [mode, "--run-id", h.run_id], label=mode)
                engine[mode] = run.fields("pt0_leg", mode=mode)
            argv = ["deny", "--run-id", h.run_id, "--credential", "yes"]
            deny = h.run_program(launcher, "prog_pt0", argv, label="deny")
            engine["deny"] = deny.fields("pt0_leg", mode="deny")
            uncaught = h.run_program(
                launcher, "prog_pt0", ["uncaught", "--run-id", h.run_id], label="uncaught"
            )
            echo = h.run_leg(launcher, "legs_pt0.echo", label="echo", layer=layer)
            rows = h.run_program(launcher, "prog_pt0", ["rows", "--run-id", h.run_id], label="rows")
            engine["rows"] = rows.fields("pt0_leg", mode="rows")
            config_show = h.run_cli(launcher, ["config", "show"], label="config-show")
            doctor = h.run_cli(launcher, ["doctor"], label="doctor")
            scan = h.run_leg(
                launcher,
                "legs_pt0.sinks_scan",
                label="scan",
                layer=layer,
                args={"before": h.container_path(before.report_path)},
            )
        host_scan = host_trees.with_streams(h.streams).scan(
            host_before, h.session.canaries(), partial=True
        )
        echo_report = echo.report
        scans = [host_scan.as_dict()]
        if scan.report is not None and "scan" in scan.report:
            scans.append(scan.report["scan"])
        if echo_report is not None and "runner_scan" in echo_report:
            scans.append(echo_report["runner_scan"])
        # S28-06: a refused promotion (a global IP literal, say) is "staged, not promoted"
        echo_recording = promote_echo_recording(
            h.staging / "recordings" / f"{CAPTURE_NAME}.json",
            environ={**os.environ, **h.session.canary.as_environment()},
        )
        evidence = Pt0Evidence(
            n3=n3,
            engine=engine,
            uncaught_exit=uncaught.exit_code,
            echo=echo_report,
            config_show=config_show.fields("config_show", record="summary"),
            doctor_policy=_doctor_policy(doctor),
            scans=scans,
            images=images,
            daemon_log_canaries=_daemon_log_count(h),
            echo_recording=echo_recording,
            timestamps={
                "first_live_call_started": _iso(tags_run.result.started_at),
                "last_container_ended": _iso(scan.container.result.ended_at),
            },
        )
        outcome = h.conclude(SPEC, judge_pt0(evidence), image="engine")
    settle(outcome)
