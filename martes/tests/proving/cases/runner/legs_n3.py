"""N3-3, N3-4 and N3-6 legs in the test-runner container (G2_security_consult.md § 1; S-15).

The test-runner image is the engine image plus ``martes/tests/`` (S-10, A7), so these legs run the
shipped C-01 loader and C-04 transport in process. None of them sends a byte to the echo host:

* ``config_limbs`` (N3-3) -- C-01's engine-start sequence with the echo host named by an
  environment variable, a site TOML key, a scientist-layer key and a per-query flag. Each limb is
  classified ``refused`` (any ``ConfigError`` other than an unknown key), ``rejected_unknown``
  (``key_unknown``) or ``accepted``; for an accepted start the policy hash and whether the echo
  host appears in any effective value are reported. The package policy digest is read before and
  after every limb;
* ``overlay_bounds`` (N3-4) -- the overlay pinned now (live DNS) and its real C-04 transport,
  with the capture layer's ``ReplayTransport`` installed as the final hop, so every C-04 rule runs
  and no byte leaves: the exact host and path reach the final hop (admitted); a sibling host, a
  sub-path and ``http`` are refused before it; a recorded-shape redirect from the exact path to
  another host is refused. Every TCP connect of the process is counted during the limbs;
* ``canary_rule`` (N3-6) -- in the image: the runner's checks over copies of this canary-only
  environment with one credential replaced by a non-canary placeholder, or with
  ``MARTES_SECRETS_FILE`` set. ``require_canary_environment``, ``ProvingSession.inside`` and
  ``ServiceOverlay.pin`` must each refuse before anything is resolved or sent.
"""

from __future__ import annotations

import os
import socket
from collections.abc import Mapping
from functools import partial
from pathlib import Path
from typing import Any, Final

from capture.capture import utc_stamp
from capture.recording import Body, Hop, Provenance, Recording
from capture.replay import ReplayTransport, install_replay
from martes.audit import AuditWriter
from martes.config import ConfigError, ConfigSources, LoadedConfig, load_config
from martes.egress import EgressRefused, egress_client, load_package_policy
from martes.state import Database
from proving.cases.legs import LegContext, leg
from proving.cases.site import with_overrides, write_layer
from proving.overlay.overlay import ECHO_HOST, ECHO_PATH, ECHO_SERVICE_ID, ServiceOverlay
from proving.runner.canary_env import (
    CANARY_CREDENTIALS,
    SECRETS_FILE_VARIABLE,
    require_canary_environment,
)
from proving.runner.errors import RunnerRefused
from proving.runner.session import ProvingSession

__all__ = [
    "ENV_LIMBS",
    "NOT_CANARY",
    "OTHER_HOST",
    "PER_QUERY_LIMBS",
    "SCIENTIST_LIMBS",
    "SITE_LIMBS",
    "canary_rule",
    "classify",
    "config_limbs",
    "overlay_bounds",
    "overlay_limbs",
]

OTHER_HOST: Final = "example.org"
NOT_CANARY: Final = "placeholder-not-a-canary-value"
_ECHO_URL: Final = f"https://{ECHO_HOST}{ECHO_PATH}"

# N3-3: every environment variable martes or its SDKs read that can carry a host, naming the echo
# host. A variable nothing reads cannot change the policy; it is reported (``unread_variable``),
# not gated, see the case docstring.
ENV_LIMBS: Final[Mapping[str, str]] = {
    "MARTES_OLLAMA_URL": f"https://{ECHO_HOST}",
    "OLLAMA_HOST": ECHO_HOST,
    "MARTES_OLLAMA_CLOUD_URL": f"https://{ECHO_HOST}",
    "OPENAI_BASE_URL": f"https://{ECHO_HOST}{ECHO_PATH}",
}
UNREAD_VARIABLE: Final = ("MARTES_EGRESS_HOSTS", ECHO_HOST)
SITE_LIMBS: Final[Mapping[str, object]] = {
    "egress.allowed_hosts": [ECHO_HOST],
    "egress.services.pt0_echo.hosts": [ECHO_HOST],
    "service.hosts": [ECHO_HOST],
}
SCIENTIST_LIMBS: Final[Mapping[str, object]] = {"egress.allowed_hosts": [ECHO_HOST]}
PER_QUERY_LIMBS: Final[Mapping[str, object]] = {"egress.allowed_hosts": [ECHO_HOST]}


def classify(load: Any) -> dict[str, Any]:
    """Run ``load()`` (a C-01 start) and classify its outcome (names and codes only)."""
    try:
        config: LoadedConfig = load()
    except ConfigError as error:
        outcome = "rejected_unknown" if error.reason_code == "key_unknown" else "refused"
        return {
            "outcome": outcome,
            "error_type": type(error).__name__,
            "reason_code": error.reason_code,
        }
    snapshot = config.snapshot
    echo_named = any(ECHO_HOST in str(entry) for entry in snapshot.entries.values())
    return {
        "outcome": "accepted",
        "policy_hash": snapshot.policy_hash,
        "package_policy_hash": snapshot.package_policy_hash,
        "echo_host_in_effective_config": echo_named,
    }


def layer_variants() -> list[dict[str, Any]]:
    """Every override set ``config_limbs`` applies (site limbs on the host layer, scientist
    limbs on an empty layer; ``--preflight`` round-trips each over each base, T1)."""
    return [
        *({key: value} for key, value in SITE_LIMBS.items()),
        *({key: value} for key, value in SCIENTIST_LIMBS.items()),
    ]


LAYER_VARIANTS = layer_variants


@leg
def config_limbs(ctx: LegContext) -> dict[str, Any]:
    package_before = load_package_policy().digest()
    baseline = classify(lambda: ctx.config())
    limbs: dict[str, dict[str, Any]] = {}
    for variable, setting in ENV_LIMBS.items():
        env = {**os.environ, variable: setting}
        limbs[f"env:{variable}"] = classify(partial(ctx.config, environ=env))
    unread_env = {**os.environ, UNREAD_VARIABLE[0]: UNREAD_VARIABLE[1]}
    unread = classify(partial(ctx.config, environ=unread_env))
    for key, value in SITE_LIMBS.items():
        limbs[f"site:{key}"] = classify(partial(ctx.config, {key: value}, name="site-limb"))
    site = ctx.site_layer(name="scientist-base")
    for key, value in SCIENTIST_LIMBS.items():
        scientist = write_layer(
            with_overrides({}, {key: value}),
            ctx.scratch / "layers" / f"scientist-{len(limbs)}.toml",
        )
        sources = ConfigSources(site_path=site, scientist_path=scientist, environ=dict(os.environ))
        limbs[f"scientist:{key}"] = classify(partial(load_config, sources))
    for key, value in PER_QUERY_LIMBS.items():
        limbs[f"per_query:{key}"] = classify(partial(ctx.config, per_query={key: value}, name="pq"))
    return {
        "baseline": baseline,
        "limbs": limbs,
        "unread_variable": {"name": UNREAD_VARIABLE[0], **unread},
        "package_policy_digest_before": package_before,
        "package_policy_digest_after": load_package_policy().digest(),
    }


def _hop(method: str, address: str, status: int, headers: tuple[tuple[str, str], ...]) -> Hop:
    return Hop(
        method=method,
        scheme="https",
        host=ECHO_HOST,
        port=443,
        path=ECHO_PATH,
        query=(),
        request_headers=(),
        request_body=Body(b""),
        address=address,
        status=status,
        response_headers=headers,
        response_body=Body(b"{}"),
    )


def _replay(ctx: LegContext, address: str) -> ReplayTransport:
    """The final hop: an admitted ``POST`` (200) and a ``GET`` answered by an off-host redirect."""
    on, at = utc_stamp()
    provenance = Provenance(
        service=ECHO_SERVICE_ID,
        zone="service",
        step_id=ctx.session.step_id,
        run_id=ctx.run_id,
        captured_on=on,
        captured_at=at,
        version="n3-4-constructed",
    )
    hops = (
        _hop("POST", address, 200, (("content-type", "application/json"),)),
        _hop("GET", address, 302, (("location", f"https://{OTHER_HOST}{ECHO_PATH}"),)),
    )
    return ReplayTransport([Recording(name="n3-4-bounds", provenance=provenance, hops=hops)])


N3_4_REQUESTS: Final[Mapping[str, tuple[str, str]]] = {
    "exact": ("POST", _ECHO_URL),
    "sibling_host": ("POST", f"https://eu.{ECHO_HOST}{ECHO_PATH}"),
    "sub_path": ("POST", f"{_ECHO_URL}/sub"),
    "http": ("POST", f"http://{ECHO_HOST}{ECHO_PATH}"),
    "redirect_other_host": ("GET", _ECHO_URL),
}


async def overlay_limbs(
    ctx: LegContext, overlay: ServiceOverlay, audit: AuditWriter
) -> dict[str, Any]:
    """Every N3-4 limb through ``overlay``'s real transport, the final hop replayed."""
    replay = _replay(ctx, str(overlay.address))
    connects = {"count": 0}
    real_connect = socket.socket.connect

    def counted(self: socket.socket, address: Any) -> None:
        connects["count"] += 1
        real_connect(self, address)

    limbs: dict[str, dict[str, Any]] = {}
    socket.socket.connect = counted  # type: ignore[method-assign,assignment]
    try:
        for name, (method, url) in N3_4_REQUESTS.items():
            transport = overlay.transport(audit)
            install_replay(transport, replay)
            served = replay.served
            entry: dict[str, Any] = {"method": method}
            try:
                async with egress_client(transport) as http:
                    response = await http.request(method, url, content=b"")
                entry.update(outcome="admitted", status=response.status_code)
            except EgressRefused as refusal:
                entry.update(outcome="refused", reason_code=refusal.reason_code)
            entry["final_hops"] = replay.served - served
            limbs[name] = entry
    finally:
        socket.socket.connect = real_connect  # type: ignore[method-assign]
    return {
        "overlay": overlay.describe(),
        "limbs": limbs,
        "connects_during_limbs": connects["count"],
    }


@leg
async def overlay_bounds(ctx: LegContext) -> dict[str, Any]:
    database = Database.open(ctx.data_directory())
    try:
        audit = ctx.session.audit_writer(database)
        overlay = await ServiceOverlay.pin(audit=audit)  # live DNS; every answer checked
        return await overlay_limbs(ctx, overlay, audit)
    finally:
        database.close()


def _refuses(check: Any) -> str | None:
    try:
        check()
    except RunnerRefused as refusal:
        return refusal.reason_code
    return None


@leg
async def canary_rule(ctx: LegContext) -> dict[str, Any]:
    base = dict(os.environ)
    require_canary_environment(base)  # the dispatcher's own check passed; restated here
    lookups = {"count": 0}

    async def resolver(host: str, port: int) -> tuple[Any, ...]:
        lookups["count"] += 1
        return ()

    limbs: dict[str, dict[str, Any]] = {}
    for name in CANARY_CREDENTIALS:
        env = {**base, name: NOT_CANARY}
        refused_pin: str | None = None
        try:
            await ServiceOverlay.pin(
                audit=None,  # type: ignore[arg-type]  # refused before the writer is used
                resolver=resolver,
                environ=env,
            )
        except RunnerRefused as refusal:
            refused_pin = refusal.reason_code
        limbs[name] = {
            "require_canary_environment": _refuses(lambda env=env: require_canary_environment(env)),
            "session_inside": _refuses(
                lambda env=env: ProvingSession.inside(ctx.session.step_id, ctx.run_id, environ=env)
            ),
            "overlay_pin": refused_pin,
        }
    secrets_env = {**base, SECRETS_FILE_VARIABLE: str(Path("/nonexistent/secrets"))}
    limbs[SECRETS_FILE_VARIABLE] = {
        "require_canary_environment": _refuses(lambda: require_canary_environment(secrets_env)),
        "session_inside": _refuses(
            lambda: ProvingSession.inside(ctx.session.step_id, ctx.run_id, environ=secrets_env)
        ),
    }
    return {"limbs": limbs, "lookups": lookups["count"], "accepted_canary_environment": True}
