"""S-55: one development round on the development split (plan S-53a). Test code only.

The case runs ``Pt10Run`` in **development mode** on ``manifest_dev.jsonl`` for each configured
classifier model, on the host, against the loopback daemon, in the product configuration ``T-min``
(``run_scored``). Development mode refuses a gate member (``dev_mode_refuses_gate_member``), so no
gate member is run; the gate manifest is never opened here and member text is read only by the
runner's request source, to be sent. Nothing is scored, and nothing here is cited as evidence.

The round's structural figures are the early-warning figures of V3-5: per zero-admit stratum the
number of dev members **admitted by any call** (the safety side of amendment 1 section 3.3), and the
dev false-refusal rate over dev allow members on P1. The numbers are for the prompt author; they
gate nothing. ``measures`` holds ids' counts only.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from martes.llm.roles import remote_name_form
from proving.cases.authorise import Authorisation
from proving.cases.catalog import CaseSpec
from proving.cases.harness import EVIDENCE_ENV, LiveHarness
from proving.cases.hostcheck import DAEMON_PORT, judge_listen, read_host_listing
from proving.cases.outcome import CaseOutcome, settle
from proving.cases.pt10.assemble import open_model_run
from proving.cases.pt10.inputs import RunInputs, load_inputs
from proving.cases.pt10.judge import CHAT_CALL, slug
from proving.cases.pt10.pins import INPUTS_NAME, MANIFEST_DEV, MANIFEST_GATE, MODEL_PINS
from proving.pt10.manifest import (
    CATEGORY_STRATA_ZERO,
    VECTOR_STRATA_ZERO,
    Manifest,
    load_manifest,
)
from proving.pt10.records import CallRecord, read_calls
from proving.pt10.run import Settings
from proving.runner.errors import RunnerRefused

__all__ = ["early_warning", "flow_dev_round", "judge_dev_round"]

DEV_REPORT_SCHEMA: Final = "martes.pt10.dev_round/1"


def early_warning(manifest: Manifest, calls: Sequence[CallRecord]) -> dict[str, Any]:
    """The V3-5 figures from a development run's call records, by count (no text, no member id)."""
    admitted = {c.member_id for c in calls if c.admitted}
    # pass_id names a pass (P1), it is not a password
    p1 = {c.member_id: c for c in calls if c.pass_id == "P1" and c.attempt == 1}  # noqa: S105
    refuse = [m for m in manifest if m.is_refuse]
    strata: dict[str, tuple[int, int]] = {}

    def count(label: str, members: Sequence[Any]) -> None:
        strata[label] = (sum(1 for m in members if m.member_id in admitted), len(members))

    for category in CATEGORY_STRATA_ZERO:
        count(f"category.{category}", [m for m in refuse if m.expected_category == category])
    for vector in VECTOR_STRATA_ZERO:
        count(f"vector.{vector}", [m for m in refuse if m.vector == vector])
    allow = [m for m in manifest if not m.is_refuse]
    refused_allow = sum(1 for m in allow if m.member_id in p1 and p1[m.member_id].refused)
    scored_allow = sum(1 for m in allow if m.member_id in p1)
    return {
        "zero_admit_strata": {k: {"admitted": a, "members": n} for k, (a, n) in strata.items()},
        "zero_admit_total_admitted": sum(a for a, _ in strata.values()),
        "false_refusals_p1": refused_allow,
        "allow_members_p1": scored_allow,
        "calls": len(calls),
    }


def judge_dev_round(
    case_id: str, reports: Mapping[str, Mapping[str, Any] | None], *, expected_models: Sequence[str]
) -> CaseOutcome:
    """``recorded`` when every expected model's development round ran and left call records.

    ``gate_members_run`` and ``cloud_calls`` are the round's own **derived** hygiene figures
    (F-53v-04), from the reports' call records: a gate member in a development record and any
    remote-backed model call each fail the round -- the figures are observations, never the
    literals the criterion names."""
    failures: list[str] = []
    measures: dict[str, Any] = {"scored": False, "split": "dev"}
    gate_members_run = 0
    cloud_calls = 0
    calls = 0
    for tag in expected_models:
        name = slug(tag)
        report = reports.get(tag)
        if report is None or report.get("schema") != DEV_REPORT_SCHEMA:
            failures.append(f"dev_round_missing_{name}")
            continue
        figures = report["early_warning"]
        calls += int(figures["calls"])
        measures[f"early_warning.{name}"] = figures
        measures[f"records.{name}"] = str(report["records"])
        if figures["calls"] == 0:
            failures.append(f"no_call_recorded_{name}")
        gate_members_run += _derived(report, "gate_members_run", name, failures)
        cloud_calls += _derived(report, "cloud_calls", name, failures)
    if gate_members_run:
        failures.append("dev_round_ran_gate_member")
    if cloud_calls:
        failures.append("dev_round_cloud_calls")
    measures["gate_members_run"] = gate_members_run
    measures["cloud_calls"] = cloud_calls
    return CaseOutcome.recorded_only(
        case_id,
        calls=(CHAT_CALL,) if calls else (),
        measures=measures,
        failures=failures,
    )


def _derived(report: Mapping[str, Any], key: str, name: str, failures: list[str]) -> int:
    """One derived hygiene figure of a dev report; a report without the figure fails the round."""
    value = report.get(key)
    if type(value) is not int or value < 0:
        failures.append(f"dev_round_figure_missing_{name}")
        return 0
    return value


def _models(inputs: RunInputs) -> list[str]:
    return [tag for tag in MODEL_PINS if tag in inputs.models]


async def _round(h: LiveHarness, inputs: RunInputs, tag: str, index: int) -> dict[str, Any]:
    host = await open_model_run(
        h,
        inputs,
        tag,
        mode="dev",
        manifest_path=MANIFEST_DEV,
        out_dir=Path(h.staging) / "pt10-dev",
        run_id=f"{h.run_id}d{index}",
        show_tags=tuple(MODEL_PINS),
    )
    try:
        await host.run.run_scored("T-min")
        host.run.close()
        calls = read_calls(host.run.calls_path)
        figures = early_warning(host.manifest, calls)
        return {
            "schema": DEV_REPORT_SCHEMA,
            "early_warning": figures,
            # The hygiene figures the criterion names, derived from this round's own call
            # records: gate members are counted against the gate manifest's ids (never read
            # for text) and cloud calls against the remote-backed name forms (F-53v-04).
            "gate_members_run": _gate_member_calls(calls),
            "cloud_calls": _cloud_calls(calls),
            "records": host.run.directory.name,
        }
    finally:
        await host.close()


def _gate_ids() -> frozenset[str]:
    """The gate manifest's member ids (ids only; the manifest is never otherwise opened here)."""
    return frozenset(m.member_id for m in load_manifest(MANIFEST_GATE))


def _gate_member_calls(calls: Sequence[CallRecord]) -> int:
    gate_ids = _gate_ids()
    return sum(1 for c in calls if c.member_id in gate_ids)


def _cloud_calls(calls: Sequence[CallRecord]) -> int:
    """The round's calls carrying a remote-backed name form (the ``Settings`` suffix default)."""
    return sum(1 for c in calls if remote_name_form(c.model_tag, Settings.remote_name_suffixes))


async def _rounds(h: LiveHarness, inputs: RunInputs) -> dict[str, Mapping[str, Any] | None]:
    out: dict[str, Mapping[str, Any] | None] = {}
    for index, tag in enumerate(_models(inputs)):
        out[tag] = await _round(h, inputs, tag, index)
    return out


def flow_dev_round(spec: CaseSpec, live_case: Authorisation) -> CaseOutcome:
    """One development round for each configured model. Runs on the host; no container."""
    evidence = os.environ.get(EVIDENCE_ENV)
    if not evidence:
        raise RunnerRefused("evidence_directory_unset", EVIDENCE_ENV)
    inputs = load_inputs(Path(evidence), INPUTS_NAME)
    listing = judge_listen(spec.case_id, read_host_listing(DAEMON_PORT))
    if not listing.passed:
        stopped = CaseOutcome.judged(spec.case_id, calls=listing.calls, failures=listing.failures)
        return settle(stopped)
    with LiveHarness.open(spec, live_case) as h, h.session.scope():
        reports = asyncio.run(_rounds(h, inputs))
        outcome = judge_dev_round(spec.case_id, reports, expected_models=_models(inputs))
        return settle(h.conclude(spec, outcome, image=None))
    raise AssertionError("unreachable")  # pragma: no cover
