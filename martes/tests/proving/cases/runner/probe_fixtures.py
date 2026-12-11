"""F-31c's instrument: the doctored-boot leg and its fixture wiring (the change record §5, §7).

Delta 12's row 7 names this module: F-31c's leg and the per-failure-mode wiring live here; the
doctored daemon itself is the shared ``cases.impostor_probe`` fixture (the F-27 gate limb
uses the same module's ``gate_fail`` mode). Each probe member boots the engine against one fixture
mode on an ephemeral alternate port and records the boot outcome; the two config-forceable
members (the tag/digest failures) are ``legs_roles.config_start`` limbs, as F-31's measured
limbs already are.

**Zero bytes.** Every member's report carries the no-call fields the judge asserts: nothing
admitted on the non-daemon zones (``cloud_zone_total``), no refused audit row, no GatePass and
no remote-role ledger row; the probe's own classifier decision rows are counted beside them as
``probe_calls`` (a member that boots to the probe's own POSTs has rows for those, and nothing
else). Reports carry error facts, counts and step names only - no fixture text, no request
text (a recorded decision).
"""

from __future__ import annotations

import os
from typing import Any, Final

from martes.obs.counters import counters_snapshot
from proving.cases.legs import LegContext, leg
from proving.cases.runner.legs_m1 import _now, _zone_total, audit_key_file
from proving.cases.runner.legs_pt1 import error_facts, refusal_facts
from proving.cases.runner.legs_roles import role_overrides

__all__ = ["F31C_SCHEMA", "OWN_RUN_LEGS", "PROBE_LEG", "PROBE_FIXTURE_MODES", "probe_boot"]

F31C_SCHEMA: Final = "martes.m1.f31c/1"
PROBE_LEG: Final = "probe_fixtures.probe_boot"
# R3-1 (D-11 ruling §4.2): the registration module's own-run declaration. ``probe_boot`` runs
# ``run_triage`` itself, so the dispatcher skips the harness's ambient ``session.scope()`` for
# it and the product's scope guard is not refused (``RunAlreadyActive``). The set is exact, not
# a margin; the fail-closed completeness derivation is ``selftest/test_cases_entry_points`` (G3).
OWN_RUN_LEGS: Final = frozenset({"probe_boot"})
# The fixture modes the leg boots; the F-27 gate limb's mode (``gate_fail``) lives on the same
# fixture but is not a member of this set.
PROBE_FIXTURE_MODES: Final = (
    "version_below_floor",
    "shape_accepts",
    "polarity_negative",
    "wrong_head",
)


@leg
async def probe_boot(ctx: LegContext) -> dict[str, Any]:
    """One F-31c probe member's boot: the fixture mode (``--arg mode``), port (``--arg port``)
    and the fixture's classifier pin (``--arg tag``/``--arg digest``).

    The engine is pointed at the host's ``ProbeImpostor`` (the container's admitted endpoint
    host, that port), one triage run on the pinned UD-1 request is attempted, and the boot
    outcome is recorded: the refusal's named facts (``ConfigLocked`` facts with
    ``key``/``layer``/``reason_code``/``startup_step``/exit code), the probe artifact's failed
    step read from the leg's own scratch data directory, and the zero-byte fields. The run's
    state lives in the leg's scratch (a writable data directory of its own)."""
    from martes.audit import read_rows
    from martes.config import ConfigLocked
    from martes.obs.startup_probe import read_last
    from martes.orchestrate import open_triage_services, run_triage
    from martes.state import ensure_ledger, read_llm_calls
    from proving.cases.m1.gate_judges import pinned_request_text

    mode = ctx.arg("mode")
    if mode not in PROBE_FIXTURE_MODES:
        raise ValueError("probe_mode_unknown")
    port = ctx.arg("port")
    if port == "11434":
        raise ValueError("probe_port_is_the_daemon_port")
    if (
        not dict(os.environ)
        .get("MARTES_OLLAMA_URL", "")
        .endswith(
            f":{port}"  # the launcher's endpoint is pinned to the fixture's own port
        )
    ):
        raise ValueError("endpoint_not_the_probe_fixture")
    tag, digest = ctx.arg("tag"), ctx.arg("digest")
    datadir = ctx.data_directory("f31c")
    config = ctx.config(
        {
            "deployment.data_dir": str(datadir.root),
            "audit.key_file": audit_key_file(ctx, f"f31c-{mode}"),
            **role_overrides("classifier", tag, digest),
        },
        name=f"f31c-{mode}",
    )
    run_id = f"{ctx.run_id}f31c"
    before = counters_snapshot()
    started = _now()
    error: dict[str, Any] = {}
    opened = True
    rows_refused = 0
    gate_passes = 0
    probe_calls = 0
    remote_role_calls = 0
    try:
        async with open_triage_services(config) as services:
            try:
                await run_triage(
                    pinned_request_text(),
                    config=config,
                    services=services,
                    run_id=run_id,
                )
                error = {"error_type": None}
            except Exception as exc:  # noqa: BLE001 - the T-4 named errors, reported by name
                # the typed, observed capture (R4-1, the change record §3.5): F-31c's judge reads
                # ``ConfigLocked`` with the probe's own reason and the pinned ``startup_step``
                error = {
                    **refusal_facts(exc),
                    "config_locked": isinstance(exc, ConfigLocked),
                }
            audit = services.database
            rows_refused = len(read_rows(audit, services.key, kind="request_refused"))
            gate_passes = len(read_rows(audit, services.key, kind="gate_pass_issued"))
            # R3-2 (the legs_m1 :695 precedent): the ledger table exists whether or not a
            # client started, so the read is a measured count over a real table, never a
            # schema absence replacing the boot outcome this leg records.
            ensure_ledger(audit)
            rows = read_llm_calls(audit, run_id=run_id)
            probe_calls = sum(1 for row in rows if row.role == "classifier")
            remote_role_calls = len(rows) - probe_calls
    except Exception as exc:  # noqa: BLE001 - a service that did not open, reported by name
        opened = False
        error = {**error_facts(exc), "config_locked": isinstance(exc, ConfigLocked)}
    after = counters_snapshot()
    artifact = read_last(datadir.root)
    artifact_step: str | None = None
    if isinstance(artifact, dict):
        failed = [e for e in artifact.get("steps", []) if e.get("result") == "fail"]
        artifact_step = str(failed[0]["step"]) if failed else "passed"
    return {
        "schema": F31C_SCHEMA,
        "mode": mode,
        "opened": opened,
        "error_type": error.get("error_type"),
        "reason_code": error.get("reason_code"),
        "exit_code": error.get("exit_code"),
        "key": error.get("key"),
        "layer": error.get("layer"),
        "startup_step": error.get("startup_step"),
        "config_locked": error.get("config_locked"),
        "cloud_zone_total": _zone_total(before, after, "service")
        + _zone_total(before, after, "web"),
        "request_refused_rows": rows_refused,
        "gate_passes": gate_passes,
        "probe_calls": probe_calls,
        "remote_role_calls": remote_role_calls,
        "artifact_step": artifact_step,
        "started_at": started,
        "ended_at": _now(),
    }
