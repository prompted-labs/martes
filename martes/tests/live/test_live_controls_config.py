"""F-32 and DoD 2 C-01: the configuration controls on the S-17 lane (plan S-13).

Each scenario is one engine container running C-01's real loader (``prog_f32_cases``,
``prog_c01_cases``) on a test site layer derived from the verifier's base layer. Every case refuses
before a client is built, so no request leaves the engine; the endpoint cases only set
``MARTES_OLLAMA_URL`` to the criterion's values, which are never requested. Canary credentials
only. The judges are in ``proving.cases.config_controls`` and are proven offline against the real
loader.
"""

from __future__ import annotations

import secrets

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.config_controls import C01_GROUPS, f32_cases, judge_c01, judge_f32, label_of
from proving.cases.engine_controls import RunSummary, summarise_run
from proving.cases.harness import CONTAINER_DAEMON_URL, LiveHarness
from proving.cases.outcome import settle


@pytest.mark.live
def test_f32_environment_and_endpoint(live_case: Authorisation) -> None:
    """F-32: Environment and endpoint tests: `MARTES_OLLAMA_URL` set to a public name, a public address, a LAN address that is not the gateway, `https://ollama.com/v1`; and separately `OLLAMA_BASE_URL` set to a public host, `OLLAMA_HOST`, `OLLAMA_API_KEY`, `OPENAI_BASE_URL`, `MARTES_OLLAMA_KEY`, `MARTES_OLLAMA_CLOUD_URL`, `MARTES_OLLAMA_LOCAL_URL` present. Falsified if any case is not refused at startup, any byte leaves the engine, or any refusal message carries the variable's value.

    Eleven cases, one container each, through the CLI's own ``config show`` (C-01's loader, the
    endpoint check and the environment refusals run before any client or byte). Endpoint:
    ``MARTES_OLLAMA_URL`` set to a public name, a public address, a LAN address that is not the
    gateway and ``https://ollama.com/v1``. Environment (set by the program from marker values, since
    the launcher passes only its own variables): ``OLLAMA_BASE_URL`` to a public host,
    ``OLLAMA_HOST``, ``OLLAMA_API_KEY``, ``OPENAI_BASE_URL``, ``MARTES_OLLAMA_KEY``,
    ``MARTES_OLLAMA_CLOUD_URL``, ``MARTES_OLLAMA_LOCAL_URL``. Refused at startup means the CLI's
    ``config_show`` line, exit 6. "No byte leaves the engine" is in-process evidence only (connects,
    lookups, daemon-zone counters); a refusal that echoes a planted marker value fails.
    """  # noqa: E501
    spec = case("F-32")
    cases = f32_cases(secrets.token_hex(6))
    with LiveHarness.open(spec, live_case) as h:
        runs: dict[str, RunSummary] = {}
        for item in cases:
            layer = h.layer(label_of(item.name), {})
            url = CONTAINER_DAEMON_URL if item.url is None else item.url
            with h.launcher(site=layer, ollama_url=url) as launcher:
                if not runs:
                    h.record_images(launcher)
                runs[item.name] = summarise_run(
                    h.run_program(
                        launcher,
                        "prog_f32_cases",
                        item.args,
                        label=f"f32-{label_of(item.name)}",
                    ),
                    h.session.canaries(),
                    item.markers,
                )
        settle(h.conclude(spec, judge_f32(cases, runs), image="engine"))


@pytest.mark.live
def test_dod2_c01_protected_set(live_case: Authorisation) -> None:
    """C-01 protected set. A scientist or per-query layer that sets any M0 protected-set member raises `ConfigLocked`, exit 6. A site layer may extend a member and may not remove one. `martes config show` prints per-key layer provenance with credentials elided.

    Four engine containers on the container-profile base layer (``prog_c01_cases``): ``site``
    (each extendable member extended, then every non-extendable member set, each extendable member
    replaced by a non-list, and an unknown key under a protected namespace: the first load succeeds
    with the site as provenance and every package value kept, the rest are refused);
    ``scientist`` and ``per_query`` (every protected member set from that layer: ``ConfigLocked``,
    ``protected_key``, exit 6); and ``show`` (``martes config show``: every protected member listed
    with its layer, credentials as presence booleans only, no canary byte on any stream).
    """  # noqa: E501
    spec = case("DoD2.C-01")
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("c01", {})) as launcher:
        h.record_images(launcher)
        runs = {
            group: summarise_run(
                h.run_program(launcher, "prog_c01_cases", (group,), label=f"c01-{label_of(group)}"),
                h.session.canaries(),
            )
            for group in C01_GROUPS
        }
        settle(h.conclude(spec, judge_c01(runs), image="engine"))
