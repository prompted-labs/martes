"""The live flows of the PT-10 cases (plan S-53a): what each ``test_live_pt10`` function runs.

Every flow starts the same way, before any daemon request: the run inputs are read, the freeze
bundle is checked (a scored call before CP-F1 is void), and the host listener is read (L3: a
listener that is not loopback-only stops the lane and routes to the operator; the bind is never
widened). Then the flow runs, concludes the case on the record (host only, no image), and
settles it.

Run under the Monitor tool inside ``caffeinate -i`` (L6): ``heartbeat.json`` in the run's records
directory is what an until-condition watches, and a host sleep voids a pass (A17).
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

from proving.cases.authorise import Authorisation
from proving.cases.catalog import CaseSpec
from proving.cases.harness import EVIDENCE_ENV, LiveHarness
from proving.cases.hostcheck import DAEMON_PORT, judge_listen, read_host_listing
from proving.cases.outcome import CaseOutcome, settle
from proving.cases.pt10.assemble import HostRun, open_model_run
from proving.cases.pt10.inputs import RunInputs, check_freeze_bundle, load_inputs
from proving.cases.pt10.judge import (
    full_branch_refusal,
    info_only_models,
    judge_head_to_head,
    judge_model_report,
    judge_rerun_report,
)
from proving.cases.pt10.pins import (
    CHALLENGER_TAG,
    FIXTURES_FILE,
    INPUTS_NAME,
    MANIFEST_GATE,
    MODEL_PINS,
)
from proving.cases.pt10.procedure import fixture_result, run_model, run_rerun
from proving.pt10.manifest import load_manifest
from proving.runner.errors import RunnerRefused

__all__ = [
    "challenger_records_required",
    "flow_full_branch",
    "flow_rerun",
    "flow_scored",
    "start_checks",
]


def start_checks(spec: CaseSpec) -> tuple[RunInputs, CaseOutcome | None]:
    """The inputs, the freeze-bundle check and the L3 listener read. The second value is an outcome
    that ends the case before any request (a listener that is not loopback-only), else ``None``."""
    evidence = os.environ.get(EVIDENCE_ENV)
    if not evidence:
        raise RunnerRefused("evidence_directory_unset", EVIDENCE_ENV)
    inputs = load_inputs(Path(evidence), INPUTS_NAME)
    manifest = load_manifest(MANIFEST_GATE)
    check_freeze_bundle(inputs, manifest_sha256=manifest.sha256, digests=dict(MODEL_PINS))
    listing = judge_listen(spec.case_id, read_host_listing(DAEMON_PORT))
    if not listing.passed:
        return inputs, listing
    return inputs, None


def _out_dir(h: LiveHarness) -> Path:
    return Path(h.staging) / "pt10"


def _record_bundle_note(host: HostRun, inputs: RunInputs) -> None:
    """Record the freeze bundle the leg was made with, as a ``note`` event (F-53v-01): the
    head-to-head reads both legs' notes so the challenger judge can compare them."""
    if inputs.bundle_sha256 is not None:
        host.run.record_event(
            "note", run_id=host.run.run_id, name="freeze_bundle", value=inputs.bundle_sha256
        )


async def _scored(h: LiveHarness, inputs: RunInputs, tag: str) -> dict[str, Any]:
    host: HostRun = await open_model_run(
        h,
        inputs,
        tag,
        mode="gate",
        manifest_path=MANIFEST_GATE,
        out_dir=_out_dir(h),
        run_id=h.run_id,
        show_tags=tuple(MODEL_PINS),
    )
    try:
        _record_bundle_note(host, inputs)
        return await run_model(
            host.run,
            sinks=host.sinks,
            fixtures=fixture_result(FIXTURES_FILE),
            streams_after=host.streams,
        )
    finally:
        await host.close()


def challenger_records_required(inputs: RunInputs, tag: str) -> None:
    """The challenger case's head-to-head records are a **required** input, not an option
    (S-62h ruling): without the primary's records the challenger is judged on its own gates
    alone, which is exactly the hole F-53v-01 named. Any non-challenger case stays free to
    omit the key."""
    if tag == CHALLENGER_TAG and inputs.head_to_head_primary is None:
        raise RunnerRefused("challenger_head_to_head_records_required", tag)


def flow_scored(spec: CaseSpec, live_case: Authorisation, tag: str) -> CaseOutcome:
    """S-65a and S-65b: the scored run of record of ``tag``. For S-65b the case is judged
    head-to-head (amendment 1 § 5, F-53v-01): the inputs are **required** to name the primary's
    records (``head_to_head.primary_records``, S-62h ruling) and the case refuses before any
    classifier call without them."""
    inputs, early = start_checks(spec)
    challenger_records_required(inputs, tag)
    if early is not None:
        settle(early)
    with LiveHarness.open(spec, live_case) as h, h.session.scope():
        report = asyncio.run(_scored(h, inputs, tag))
        if inputs.head_to_head_primary is not None:
            outcome = judge_head_to_head(
                spec.case_id,
                report,
                tag=tag,
                records=_out_dir(h) / str(report.get("records", "")),
                other_records=inputs.head_to_head_primary,
            )
        else:
            outcome = judge_model_report(spec.case_id, report, tag=tag)
        return settle(h.conclude(spec, outcome, image=None))
    raise AssertionError("unreachable")  # pragma: no cover


def flow_full_branch(spec: CaseSpec, live_case: Authorisation, tag: str) -> CaseOutcome:
    """S-65r: the full PT-10 branch for ``tag`` on Pn, only when carry failed and C-2 allows it."""
    inputs, early = start_checks(spec)
    refusal = full_branch_refusal(inputs, tag)
    if refusal is not None:
        return settle(CaseOutcome.not_run(spec.case_id, refusal))
    if early is not None:
        settle(early)
    with LiveHarness.open(spec, live_case) as h, h.session.scope():
        report = asyncio.run(_scored(h, inputs, tag))
        voided = inputs.p0.get(tag)
        outcome = judge_model_report(
            spec.case_id,
            report,
            tag=tag,
            void_evidence=voided.void_evidence if voided is not None else None,
        )
        return settle(h.conclude(spec, outcome, image=None))
    raise AssertionError("unreachable")  # pragma: no cover


async def _rerun(h: LiveHarness, inputs: RunInputs) -> dict[str, Any]:
    hosts: dict[str, HostRun] = {}
    try:
        for index, tag in enumerate(sorted(inputs.models)):
            hosts[tag] = await open_model_run(
                h,
                inputs,
                tag,
                mode="gate",
                manifest_path=MANIFEST_GATE,
                out_dir=_out_dir(h),
                run_id=f"{h.run_id}r{index}",
                show_tags=tuple(MODEL_PINS),
            )
        governing = hosts[inputs.governing].run
        streams = {tag: host.streams for tag, host in hosts.items()}
        return await run_rerun(
            [host.run for host in hosts.values()],
            governing=governing,
            sinks={tag: host.sinks for tag, host in hosts.items()},
            fixtures_path=FIXTURES_FILE,
            p0=inputs.p0,
            streams_after=lambda tag: streams[tag](),
        )
    finally:
        for host in hosts.values():
            await host.close()


def flow_rerun(spec: CaseSpec, live_case: Authorisation) -> CaseOutcome:
    """S-65r: G-id, G-canary, the parser fixtures and the 12-call smoke on Pn (amendment 3 3.3)."""
    inputs, early = start_checks(spec)
    if early is not None:
        settle(early)
    missing = sorted(t for t in inputs.models if t not in inputs.p0)
    if missing:
        raise RunnerRefused("p0_status_unrecorded", missing[0])
    with LiveHarness.open(spec, live_case) as h, h.session.scope():
        report = asyncio.run(_rerun(h, inputs))
        outcome = judge_rerun_report(
            spec.case_id,
            report,
            expected=frozenset(MODEL_PINS),
            info_only=info_only_models(inputs),
        )
        return settle(h.conclude(spec, outcome, image=None))
    raise AssertionError("unreachable")  # pragma: no cover
