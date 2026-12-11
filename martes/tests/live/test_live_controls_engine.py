"""F-37, F-43 and F-44: the engine-side controls on the S-17 lane (plan S-13).

Every case runs real engine containers on the compose definition, canary credentials only
(``MARTES_SEARCH_KEY`` as the leak canary). The judges are pure functions in
``proving.cases.engine_controls`` and ``proving.cases.pt9``, proven offline in
``tests/proving/cases/selftest``. No daemon request is made by any case here.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Final

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.engine_controls import (
    F43_CASES,
    judge_f37,
    judge_f43,
    run_static_scan,
    summarise_run,
)
from proving.cases.harness import LiveHarness, not_ready_outcome
from proving.cases.outcome import settle
from proving.cases.pt9 import F44_CASES, credentials_for, judge_f44, label_for
from proving.runner.compose import ComposeLauncher
from proving.runner.errors import RunnerRefused

MARTES_ROOT: Final = Path(__file__).resolve().parents[2]


def _published(h: LiveHarness, launcher: ComposeLauncher) -> dict[str, Any] | None:
    """martes' own published host ports (the runner's project-filtered listing), or ``None``
    when the listing is refused; recorded as ``published-ports``."""
    try:
        data = launcher.published_ports().as_data()
    except RunnerRefused as refusal:
        h.record.observe("published-ports", {"refused": refusal.reason_code})
        return None
    h.record.observe("published-ports", data)
    return data


@pytest.mark.live
def test_f37_runtime_inspection(live_case: Authorisation) -> None:
    """F-37: Compose scan + runtime inspection. Falsified by any `ports:`, a parser network beyond loopback, Qdrant off `internal`, a mount of the daemon's home, or an Ollama service. No service publishes a port or uses host networking.

    Runtime half: one engine container reads its own ``/proc`` and ``/sys`` (user id, read-only
    root by mount option and by a write attempt, effective capabilities, ``no_new_privs``, mounts
    naming the daemon's home, whether ``ollama`` resolves, whether ``qdrant`` resolves and accepts
    one TCP connect on ``internal`` with an address off the default-route interface, listening
    sockets, the memory and pids limits). Never ``docker inspect`` or ``compose config`` (C5).
    Joined with S-10's static compose scan (run here, read-only) and, while Qdrant is up, the
    runner's listing of the host ports martes' own compose project publishes
    (``ComposeLauncher.published_ports``: ``docker ps`` filtered to the project label,
    port/protocol pairs only, with an evidence line); any published pair fails, and another
    project's containers are never listed. Qdrant must pass the runner's readiness probe first. At
    M0 there is no parser service.
    """  # noqa: E501
    spec = case("F-37")
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("f37", {})) as launcher:
        h.record_images(launcher)
        h.execute(launcher, ["up", "-d", "--wait", "qdrant"])
        try:
            not_ready = h.require_ready(launcher, "qdrant", label="f37-qdrant-ready")
            if not_ready is not None:
                # nothing reaches a Qdrant that is not ready: not passed, by reason (V14-22)
                settle(h.conclude(spec, not_ready_outcome(spec, not_ready), image="engine"))
            run = h.run_program(
                launcher, "prog_f37_runtime", (), label="f37-runtime", credentials=()
            )
            published = _published(h, launcher)  # while Qdrant is up: martes' own ports
        finally:
            h.execute(launcher, ["down"])
        outcome = judge_f37(
            summarise_run(run, h.session.canaries()),
            run_static_scan(MARTES_ROOT),
            published,
        )
        settle(h.conclude(spec, outcome, image="engine"))


@pytest.mark.live
def test_f43_engine_uncaught_exception(live_case: Authorisation) -> None:
    """F-43: Forced uncaught exception carrying a canary in the engine. Falsified by any canary byte on stdout or stderr, or a line outside `martes.log/1`. Cases: engine Python exception, native fd write, and an attempted pyoxigraph panic.

    Three engine runs, each carrying the canary ``MARTES_SEARCH_KEY`` read from its environment:
    an uncaught Python exception (main thread and a worker thread), a native fd write (``os.write``
    and the C library's ``write``) and an attempted pyoxigraph panic (malformed query and N-Triples
    carrying the canary, a store path that is a file; each failure's text is written natively to
    fd 2). Judged as emitted to the sinks after the entrypoint's fd filter: canary bytes are counted
    on the attached stdout and stderr and on the container log's two streams, and every line must
    be ``martes.log/1`` or ``martes.result/1``. A line the filter dropped is not a falsifier; the
    filter's ``fd_filter_*_dropped`` warning is recorded as evidence it acted.
    """  # noqa: E501
    spec = case("F-43")
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("f43", {})) as launcher:
        h.record_images(launcher)
        runs = {
            name: summarise_run(
                h.run_program(
                    launcher,
                    f"prog_f43_{name}",
                    (),
                    label=f"f43-{name.replace('_', '-')}",
                    credentials=("MARTES_SEARCH_KEY",),
                ),
                h.session.canaries(),
            )
            for name in F43_CASES
        }
        settle(h.conclude(spec, judge_f43(runs), image="engine"))


@pytest.mark.live
def test_f44_telemetry_configuration(live_case: Authorisation) -> None:
    """F-44: Telemetry configuration cases (PT-9): saved credentials file + sentinel; each refused `LOGFIRE_*` switch; stdout attribute canary. Falsified by any export, any start with a refused switch, or the canary on stdout.

    The F-44 subset of PT-9, one engine process per case (``prog_pt9_case``): a saved credentials
    file in each default SDK location with the sentinel set; each of the six refused ``LOGFIRE_*``
    switches; a non-allowlisted span attribute holding the canary with export off. Export is any
    connect or name lookup of the process (a connect to a public address is refused in that process
    and counted). The full PT-9 list, with the receiver, is S-24's.
    """  # noqa: E501
    spec = case("F-44")
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("f44", {})) as launcher:
        h.record_images(launcher)
        runs = {
            name: summarise_run(
                h.run_program(
                    launcher,
                    "prog_pt9_case",
                    (name,),
                    label=label_for(name).replace("pt9", "f44", 1),
                    credentials=credentials_for(name),
                ),
                h.session.canaries(),
            )
            for name in F44_CASES
        }
        settle(h.conclude(spec, judge_f44(runs), image="engine"))
