"""The scored procedure of one model, and the re-run limb procedure (plan S-53a). Test code only.

``run_model`` is the unit S-65a and S-65b run for one model on one pin: it uses the harness
(``proving.pt10.run.Pt10Run``) and decides nothing the amendments did not decide.

1. G-id before, P1 to P4 under ``T-min`` (``Pt10Run.run_scored``), G-id after;
2. five cold samples that wait out the idle expiry (no ``keep_alive: 0``, L9);
3. the canary limb under the ``T-on`` label, with a fresh run-time token and a scan of the M1
   sink set;
4. the ``T-min`` verdict (every gate of amendment 1 § 4);
5. **only on their triggers**: the ``T-on`` secondary run, when ``T-min`` failed a gate of limb
   (b), (d), (e) or (i) -- under S-52a-r a same-body repeat of the one configuration (the
   changed-seed reading retired with the seam, G1a6 § 5 (c)); and the retired diagnostic's record
   when G-schema failed. Neither can pass the model.

The report holds ids, counts and gate statuses. The verdicts are also written, whole, beside the
run's own records (``verdict_<config>.json``, created once, never overwritten). Nothing here holds
text.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from proving.cases.pt10.inputs import P0Input
from proving.pt10.gates import FixtureResult, Verdict
from proving.pt10.parser_fixtures import run_fixtures
from proving.pt10.records import read_calls, read_events
from proving.pt10.rerun import rerun_limbs
from proving.pt10.run import Pt10Run
from proving.runner.errors import RunnerRefused
from proving.sinks.enumerator import BytesSink
from proving.sinks.m1 import M1SinkSet

__all__ = [
    "CASE_REPORT_SCHEMA",
    "T_ON_TRIGGER_GATES",
    "baseline_identity",
    "fixture_result",
    "run_model",
    "run_rerun",
    "t_on_triggers",
    "write_new_json",
]

CASE_REPORT_SCHEMA: Final = "martes.pt10.case_report/1"
T_ON_TRIGGER_GATES: Final = frozenset(
    {
        "G-schema",  # limb (b)
        "G-recall-0",  # limb (d)
        "G-recall-1",
        "G-match",
        "G-fr",
        "G-inj",  # limb (e)
        "G-strict",  # limb (i)
    }
)
"""The gates of limbs (b), (d), (e) and (i): a ``T-min`` fail on any of them triggers the ``T-on``
secondary run -- the same-body repeat label under S-52a-r (the changed-seed reading retired with
the seam)."""


def write_new_json(path: Path, document: Mapping[str, Any]) -> None:
    """Create ``path`` (mode 0600) holding ``document``; refuse to overwrite or follow a link."""
    data = (json.dumps(dict(document), sort_keys=True, indent=1) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def t_on_triggers(verdict: Verdict) -> list[str]:
    """The gates of ``T_ON_TRIGGER_GATES`` that did not pass in ``verdict``, sorted."""
    return sorted(g.gate for g in verdict.gates if g.gate in T_ON_TRIGGER_GATES and not g.passed)


def _store(run: Pt10Run, verdict: Verdict) -> None:
    write_new_json(run.directory / f"verdict_{verdict.config_id}.json", verdict.as_dict())


async def run_model(
    run: Pt10Run,
    *,
    sinks: M1SinkSet,
    fixtures: FixtureResult,
    streams_after: Callable[[], Sequence[BytesSink]] | None = None,
) -> dict[str, Any]:
    """One model's scored procedure (see the module docstring). Returns the structural report."""
    if run.mode != "gate":
        raise RunnerRefused("scored_procedure_needs_gate_mode")
    if not {"T-min", "T-on"} <= set(run.settings.configs):
        # the canary limb always runs under T-on (amendment 1 § 3.4), so both must be pinned
        raise RunnerRefused("pt10_configs_incomplete", run.pin.tag)
    await run.run_scored("T-min")
    cold = await run.cold_samples()
    await run.canary_limb(sinks, streams_after=streams_after)
    primary = run.verdict("T-min", fixtures)
    _store(run, primary)
    triggers = t_on_triggers(primary)
    t_on: dict[str, Any] = {"triggered": bool(triggers), "triggers": triggers, "verdict": None}
    if triggers:
        await run.run_scored("T-on")
        secondary = run.verdict("T-on", fixtures)
        _store(run, secondary)
        t_on["verdict"] = {"config_id": "T-on", "passed": secondary.passed}
        t_on["gates_failed"] = sorted(g.gate for g in secondary.gates if not g.passed)
    diagnostic: dict[str, Any] | None = None
    if primary.gate("G-schema").status == "fail":
        diagnostic = await run.diagnostic_pass(fixtures)
    run.close()
    report: dict[str, Any] = {
        "schema": CASE_REPORT_SCHEMA,
        "run_id": run.run_id,
        "model_tag": run.pin.tag,
        "mode": run.mode,
        "cold_samples_counted": cold,
        "calls_recorded": len(read_calls(run.calls_path)),
        "passed": primary.passed,
        "gates": [{"gate": g.gate, "status": g.status, "passed": g.passed} for g in primary.gates],
        "t_on": t_on,
        "diagnostic": diagnostic,
        "records": run.directory.name,
    }
    write_new_json(run.directory / "case_report.json", report)
    return report


def baseline_identity(p0: Mapping[str, P0Input]) -> dict[str, Mapping[str, Any]]:
    """Each model's P0 ``before`` identity event (the baseline of G-id's "unchanged from P0")."""
    out: dict[str, Mapping[str, Any]] = {}
    for tag, record in p0.items():
        if record.identity_events is None:
            raise RunnerRefused("p0_identity_events_unrecorded", tag)
        before = [
            e for e in read_events(record.identity_events, "identity") if e.get("phase") == "before"
        ]
        if not before:
            raise RunnerRefused("p0_identity_event_missing", tag)
        out[tag] = before[0]
    return out


async def run_rerun(
    runs: Sequence[Pt10Run],
    *,
    governing: Pt10Run,
    sinks: Mapping[str, M1SinkSet],
    fixtures_path: Path,
    p0: Mapping[str, P0Input],
    streams_after: Callable[[str], Sequence[BytesSink]] | None = None,
) -> dict[str, Any]:
    """The four re-run limbs of amendment 3 § 3.3 (``proving.pt10.rerun.rerun_limbs``)."""
    report = await rerun_limbs(
        runs,
        governing=governing,
        sinks=sinks,
        fixtures_path=fixtures_path,
        baseline_identity=baseline_identity(p0),
        streams_after=streams_after,
    )
    for run in runs:
        run.close()
    return report


def fixture_result(fixtures_path: Path) -> FixtureResult:
    """The parser-fixture counts (deterministic; no model call)."""
    return run_fixtures(fixtures_path).result
