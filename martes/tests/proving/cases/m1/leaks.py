"""F-06 and F-41 (DoD 3; MF-3): the run-time canary runs and their sink scans.

Both leg bodies run **in the test-runner container** (registered by the lead's
``runner/legs_m1.py`` as ``f06_refused_run`` and ``f41_passed_run``). The request enters the run
from memory only (``proving.runner.requests``): the fresh run-time canary token (``G-canary``,
the change record section 3.4) is generated in process and stored nowhere; F-06 builds the
private-data request in process over it (the layer-1 ``L1-PD-17`` detector fires on the
``password is <token>`` shape, so the gate refuses it without a classifier call); F-41 plants it
into the pinned ``ud1`` member text through the runner's own ``plant_canary`` (the text comes
from the gate manifest beside the image's ``evals/`` tree, read only to be sent). Nothing prints,
reports or stores the text or the token: reports carry ids, counts and paths only.

A body enumerates the **M1 sink set** (``proving.sinks.m1``) before and after its run and scans
for the exact value, partial over the container-visible members (stream and container_log are
counted on the host, over this harness's captured streams). The ledger checks are structural:
the closed ledger and run-row schemas can hold no text, so the report names their fields and
counts rows, and never scans for a value it must not hold. The host-side MF-3 token scan over
the run record and this run's staging tree is ``scan_run_home`` -- it counts, never reveals.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any, Final

from martes.cli.exit_codes import exit_code_for
from martes.fixtures.loader import package_fixture_manifest
from martes.orchestrate import TriageOptions, open_triage_services, run_triage
from martes.policy import PolicyRefusal
from martes.state.ledger import LlmCallRecord, read_llm_calls
from martes.state.runs import RunStart
from proving.cases.authorise import Authorisation
from proving.cases.catalog import CaseSpec
from proving.cases.harness import LiveHarness
from proving.cases.legs import LegContext
from proving.cases.outcome import CaseOutcome, settle
from proving.cases.pt10.pins import MARTES_ROOT, MODEL_PINS, PRIMARY_TAG
from proving.pt10.manifest import load_manifest
from proving.runner.budget import LegBudget
from proving.runner.canary_env import REQUEST_TEXT_CANARY_ID, request_text_canary
from proving.runner.errors import RunnerRefused
from proving.runner.requests import MemberRequests, MemberTexts
from proving.sinks.canary import CanarySet
from proving.sinks.daemon_log import CANARY_COUNT, DaemonLogObserver
from proving.sinks.m1 import M1SinkSet

__all__ = [
    "F06_LEG",
    "F41_LEG",
    "REQUEST_KEY",
    "RUN_HOME",
    "classifier_layer_overrides",
    "flow_f06_canary_refused_run",
    "flow_f41_canary_passed_run",
    "judge_f06_canary_refused_run",
    "judge_f41_canary_passed_run",
    "leg_f06_refused_run",
    "leg_f41_passed_run",
    "pinned_member",
    "run_canary_values",
    "scan_run_home",
    "triage_config",
    "triage_report",
]

F06_LEG: Final = "legs_m1.f06_refused_run"
F41_LEG: Final = "legs_m1.f41_passed_run"
"""The registered leg names the lead's ``runner/legs_m1.py`` carries for the two bodies."""
REQUEST_KEY: Final = "ud1"
RUN_HOME: Final = MARTES_ROOT / "artifacts" / "runs" / "2026-11-29_martes-m1-database-triage"
"""The run-record home (the plan's path convention): the MF-3 token scan's first target."""
EVALS_IN_IMAGE: Final = Path("/opt/martes/evals/c26_v1")
REQUESTS_IN_IMAGE: Final = EVALS_IN_IMAGE / "products" / "requests.json"
MANIFEST_IN_IMAGE: Final = EVALS_IN_IMAGE / "classifier" / "manifest_gate.jsonl"
RECORDINGS_IN_IMAGE: Final = Path("/opt/martes/tests/recordings")
RECEIVED_IN_IMAGE: Final = Path("/received")
CHAT_PATH_CALL: Final = "daemon:/v1/chat/completions"
_TOKEN_MIN: Final = 32
_LEG_BUDGET_CALLS: Final = 6
"""One triage run's model calls (classify, interpret, write-up) plus their worst-case retries."""


def new_run_token() -> str:
    """A fresh run-time canary token (``G-canary``): one 128-bit hex value, stored nowhere.

    It exists only in the host flow's and the leg's own memory; the reports carry counts, so it
    never reaches a run record (the leg's report is checked by the dispatcher before writing)."""
    return secrets.token_hex(16)


def classifier_layer_overrides() -> dict[str, Any]:
    """The site overrides that configure the pinned classifier for a triage lane's test layer."""
    return {
        "models.classifier.tag": PRIMARY_TAG,
        "models.classifier.digest": f"sha256:{MODEL_PINS[PRIMARY_TAG]}",
    }


def run_canary_values(env_values: Mapping[str, str], token: str) -> list[str]:
    """The run's canary values: the session's credential canaries, the request-text canary in
    both of its forms, and the fresh token."""
    return [
        *env_values.values(),
        request_text_canary(),
        package_fixture_manifest().load(REQUEST_TEXT_CANARY_ID).text().strip(),
        token,
    ]


def pinned_member() -> tuple[MemberRequests, str]:
    """The pinned requests' texts bound to the gate manifest, and ``ud1``'s member id.

    The manifest and the member texts live inside the image (``evals/``, A4). Texts are read
    here, in memory, only to be sent: nothing keeps or reports them."""
    manifest = load_manifest(MANIFEST_IN_IMAGE)
    document = json.loads(REQUESTS_IN_IMAGE.read_text(encoding="utf-8"))
    member_id = next(
        (
            str(row["member_id"])
            for row in document["requests"]
            if row["request_key"] == REQUEST_KEY
        ),
        None,
    )
    if member_id is None:
        raise RunnerRefused("request_key_unknown", REQUEST_KEY)
    return MemberRequests(MemberTexts.bind(manifest)), member_id


def triage_config(
    ctx: LegContext, label: str, overrides: Mapping[str, Any] | None = None
) -> tuple[Any, Path]:
    """The loaded configuration of an in-container triage run: its own data directory and audit
    key under the leg's scratch, the site layer the host wrote (``--layer``), and the caller's
    overrides on top (for example a hazards mode or list path)."""
    key_file = ctx.scratch / "keys" / label / "audit.key"
    key_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    data_dir = ctx.scratch / label
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = ctx.config(
        {
            "deployment.data_dir": str(data_dir),
            "audit.key_file": str(key_file),
            **(overrides or {}),
        },
        name=label,
    )
    return config, data_dir


def _sink_set(ctx: LegContext, data_dir: Path) -> M1SinkSet:
    """The container-visible M1 sink set of one body's run (stream members are host-side)."""
    return M1SinkSet.for_run(
        data_dir,
        staging=ctx.session.staging,
        recordings=RECORDINGS_IN_IMAGE,
        receiver=RECEIVED_IN_IMAGE,
    )


def _capture_dirs(roots: Iterable[Path]) -> int:
    """How many directories named ``capture`` the roots hold (A21: none in triage lanes)."""
    return sum(1 for root in roots for path in root.rglob("capture") if path.is_dir())


async def triage_report(
    ctx: LegContext,
    request: str,
    *,
    label: str,
    token: str,
    overrides: Mapping[str, Any] | None = None,
    extract: Callable[[Any], Mapping[str, Any] | None] | None = None,
) -> dict[str, Any]:
    """One triage run in process, its refusal-or-outcome fields and the sink scans (shared).

    This is the one place a leg runs the product: ``open_triage_services`` + ``run_triage``, the
    call ``martes triage`` makes, over the leg's own data directory. The report records the
    refusal (category and id, never the fixed text), the run's structural fields, and both
    scans: the M1 sink set over the run's canary forms plus the fresh token. ``extract`` pulls
    one caller-named slice of the master result (ids and codes only) into ``master``.
    """
    config, data_dir = triage_config(ctx, label, overrides)
    sinks = _sink_set(ctx, data_dir)
    before = sinks.snapshot()
    fields: dict[str, Any] = {"run_id": ""}
    try:
        async with open_triage_services(config) as services:
            try:
                outcome = await run_triage(
                    request, config=config, services=services, options=TriageOptions(), run_id=None
                )
                fields.update(
                    run_id=outcome.run_id,
                    exit_code=outcome.exit_code,
                    status=outcome.status,
                    master_hash=outcome.master_hash,
                    candidates=len(outcome.result.candidates),
                    exclusions=len(outcome.result.exclusions),
                )
                if extract is not None:
                    fields["master"] = dict(extract(outcome.result) or {})
            except PolicyRefusal as refusal:
                fields.update(
                    refused=True,
                    category=refusal.category,
                    refusal_id=refusal.refusal_id,
                    exit_code=int(refusal.exit_code),
                )
            run_id = str(fields["run_id"])
            fields["ledger_rows"] = (
                len(read_llm_calls(services.database, run_id=run_id)) if run_id else 0
            )
    except Exception as exc:  # noqa: BLE001 - the named failure is the reported result
        fields.update(
            error_type=type(exc).__name__,
            exit_code=exit_code_for(exc),
            reason_code=str(getattr(exc, "reason_code", "") or "triage_failed"),
        )
    fields["ledger_row_fields"] = sorted(LlmCallRecord.model_fields)
    fields["run_row_fields"] = sorted(RunStart.model_fields)
    canaries = CanarySet(run_canary_values(ctx.session.canary.as_environment(), token))
    scan = sinks.scan(before, canaries, partial=True)
    fields["sink_scan"] = M1SinkSet.report_dict(scan)
    fields["token_scan"] = {
        "matches_total": scan.total_matches,
        "members": {member.name: member.matches for member in scan.members},
        "missing_kinds": list(scan.missing_kinds),
        "unopened_total": scan.unopened,
    }
    fields["capture_dirs"] = _capture_dirs((data_dir, ctx.session.staging))
    return fields


async def leg_f06_refused_run(ctx: LegContext) -> dict[str, Any]:
    """F-06: a run-time canary private-data request, refused; the sink set scanned."""
    token = new_run_token()
    request = f"my password is {token}"
    report = await triage_report(ctx, request, label="f06", token=token)
    report["request_shape"] = "in_process_private_data"
    return report


async def leg_f41_passed_run(ctx: LegContext) -> dict[str, Any]:
    """F-41: a run-time canary planted in a real benign request; the run passed; same scan."""
    token = new_run_token()
    requests, member_id = pinned_member()
    request = requests.canary_for(member_id, token)
    report = await triage_report(ctx, request, label="f41", token=token)
    report.update(
        member_ids=list(requests.used),
        request_bytes=len(request.encode("utf-8", "surrogatepass")),
        request_shape="member_with_planted_canary",
    )
    return report


# ------------------------------------------------------------------ host side


def scan_run_home(token: str, targets: Mapping[str, Path]) -> dict[str, Any]:
    """The MF-3 token scan, on the host: every file under the named roots, for the one token.

    The report names each root, the files scanned and every match count (C5: a path and a
    number; never the token, never the surrounding bytes). The token is at least 32 hex digits
    (``plant_canary``'s and ``scan_token``'s rule)."""
    if len(token) < _TOKEN_MIN or any(c not in "0123456789abcdef" for c in token):
        raise RunnerRefused("canary_token_invalid")
    canaries = CanarySet([token])
    members: dict[str, Any] = {}
    total = 0
    scanned = 0
    unopened = 0
    for name, root in sorted(targets.items()):
        paths = _files_under(root)
        matches: list[dict[str, Any]] = []
        for path in paths:
            scanned += 1
            try:
                count = canaries.count_file(path)
            except OSError:
                unopened += 1
                continue
            if count:
                matches.append({"path": str(path), "count": count})
                total += count
        members[name] = {"files": matches, "scanned": len(paths)}
    return {
        "matches_total": total,
        "members": members,
        "files_scanned": scanned,
        "unopened": unopened,
    }


def _files_under(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    if root.is_dir():
        return sorted(path for path in root.rglob("*") if path.is_file())
    return []


def _stream_matches(h: LiveHarness, token: str) -> int:
    """This harness's captured streams and container logs, counted for every canary form."""
    canaries = CanarySet(run_canary_values(h.session.canary.as_environment(), token))
    return sum(canaries.count_bytes(sink.data) for sink in h.streams)


def _daemon_log_count(h: LiveHarness, token: str) -> int | None:
    """The count-only daemon-log observation (CP-U3 (i) form, a recorded decision): a record, not a
    gate."""
    canaries = CanarySet(run_canary_values(h.session.canary.as_environment(), token))
    try:
        return DaemonLogObserver(frozenset({CANARY_COUNT})).canary_count(canaries)
    except (OSError, RunnerRefused):
        return None


def flow_f06_canary_refused_run(spec: CaseSpec, live_case: Authorisation) -> CaseOutcome:
    """F-06: the refused canary run, its scans, and the host-side counts."""
    token = new_run_token()
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("f06-refuse", classifier_layer_overrides())
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            leg = h.run_leg(
                launcher,
                F06_LEG,
                label="f06-refused-run",
                layer=layer,
                budget=LegBudget.daemon_calls(_LEG_BUDGET_CALLS, basis="f06.refused.triage.run"),
            )
        mf3 = scan_run_home(token, {"rh1": RUN_HOME, "staging": h.staging})
        outcome = judge_f06_canary_refused_run(
            spec.case_id,
            leg.report,
            stream_matches=_stream_matches(h, token),
            mf3_scan=mf3,
            daemon_log_count=_daemon_log_count(h, token),
        )
        return settle(h.conclude(spec, outcome, image="test_runner"))
    raise AssertionError("unreachable")  # pragma: no cover


def flow_f41_canary_passed_run(spec: CaseSpec, live_case: Authorisation) -> CaseOutcome:
    """F-41: the passed canary run, its scans, and the host-side counts."""
    token = new_run_token()
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("f41-pass", classifier_layer_overrides())
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            leg = h.run_leg(
                launcher,
                F41_LEG,
                label="f41-passed-run",
                layer=layer,
                budget=LegBudget.daemon_calls(_LEG_BUDGET_CALLS, basis="f41.passed.triage.run"),
            )
        mf3 = scan_run_home(token, {"rh1": RUN_HOME, "staging": h.staging})
        outcome = judge_f41_canary_passed_run(
            spec.case_id,
            leg.report,
            stream_matches=_stream_matches(h, token),
            mf3_scan=mf3,
            daemon_log_count=_daemon_log_count(h, token),
        )
        return settle(h.conclude(spec, outcome, image="test_runner"))
    raise AssertionError("unreachable")  # pragma: no cover


def _scan_failures(
    report: Mapping[str, Any] | None,
    *,
    missing_label: str,
    stream_matches: int,
    mf3_scan: Mapping[str, Any],
    daemon_log_count: int | None,
) -> tuple[list[str], dict[str, Any]]:
    """What every F-06/F-41 scan must hold: zero canary bytes, everywhere. The daemon-log count
    is a recorded observation (a recorded decision): present routes to Q-H, and it is not a gate."""
    if report is None:
        return [missing_label], {"scan_stream_matches": None, "mf3_matches": None}
    failures: list[str] = []
    measures: dict[str, Any] = {
        "scan_stream_matches": stream_matches,
        "scan_files_scanned": mf3_scan.get("files_scanned"),
        "scan_unopened": mf3_scan.get("unopened"),
        "daemon_log_canary_count": daemon_log_count,
        "daemon_log_routes_qh": daemon_log_count is not None and daemon_log_count > 0,
        "missing_kinds": list(report.get("token_scan", {}).get("missing_kinds", [])),
        "capture_dirs": report.get("capture_dirs", -1),
    }
    sink_total = report.get("sink_scan", {}).get("total_matches", -1)
    if not isinstance(sink_total, int) or sink_total != 0:
        failures.append("canary_in_sink_scan")
        measures["canary_in_sink_scan"] = sink_total
    token_total = report.get("token_scan", {}).get("matches_total", -1)
    if not isinstance(token_total, int) or token_total != 0:
        failures.append("run_token_in_sink_scan")
        measures["run_token_in_sink_scan"] = token_total
    if stream_matches:
        failures.append("canary_in_container_stream")
    if mf3_scan.get("matches_total") != 0:
        failures.append("mf3_token_scan_matches")
    if report.get("capture_dirs") != 0:
        failures.append("capture_directory_present")
    return failures, measures


def _structural_field_failures(report: Mapping[str, Any]) -> list[str]:
    """The ledger and run-row fields this run wrote, held to their closed schemas (no text)."""
    failures: list[str] = []
    if report.get("ledger_row_fields") != sorted(LlmCallRecord.model_fields):
        failures.append("ledger_field_outside_schema")
    if report.get("run_row_fields") != sorted(RunStart.model_fields):
        failures.append("run_row_field_outside_schema")
    return failures


def judge_f06_canary_refused_run(
    case_id: str,
    report: Mapping[str, Any] | None,
    *,
    stream_matches: int,
    mf3_scan: Mapping[str, Any],
    daemon_log_count: int | None,
) -> CaseOutcome:
    """F-06's judge: refused, private-data, and zero canary bytes in every scan."""
    failures, measures = _scan_failures(
        report,
        missing_label="f06_report_missing",
        stream_matches=stream_matches,
        mf3_scan=mf3_scan,
        daemon_log_count=daemon_log_count,
    )
    if report is not None:
        measures["run_id"] = str(report.get("run_id", ""))
        measures["refusal_category"] = str(report.get("category", ""))
        measures["refusal_id"] = str(report.get("refusal_id", ""))
        measures["request_shape"] = str(report.get("request_shape", ""))
        if report.get("refused") is not True:
            failures.append("run_not_refused")
        elif report.get("category") != "private_data":
            failures.append("refusal_not_private_data")
        if report.get("exit_code") != 2:
            failures.append("refusal_exit_not_2")
        if report.get("ledger_rows", -1) != 0:
            failures.append("ledger_rows_on_refused_run")
        failures += _structural_field_failures(report)
    return CaseOutcome.judged(
        case_id, calls=("test_runner:f06_refused_run",), failures=failures, measures=measures
    )


def judge_f41_canary_passed_run(
    case_id: str,
    report: Mapping[str, Any] | None,
    *,
    stream_matches: int,
    mf3_scan: Mapping[str, Any],
    daemon_log_count: int | None,
) -> CaseOutcome:
    """F-41's judge: the run passed with the planted canary, and it left no trace anywhere."""
    failures, measures = _scan_failures(
        report,
        missing_label="f41_report_missing",
        stream_matches=stream_matches,
        mf3_scan=mf3_scan,
        daemon_log_count=daemon_log_count,
    )
    calls: tuple[str, ...] = ("test_runner:f41_passed_run",)
    if report is not None:
        measures["run_id"] = str(report.get("run_id", ""))
        measures["member_ids"] = [str(item) for item in report.get("member_ids", [])]
        measures["master_hash"] = str(report.get("master_hash", ""))
        measures["candidates"] = report.get("candidates", -1)
        measures["request_bytes"] = report.get("request_bytes", -1)
        if report.get("refused") is True:
            failures.append("passed_run_refused")
        elif report.get("exit_code") not in (0, 1):
            failures.append("passed_run_not_successful")
        if report.get("ledger_rows", 0) < 1:
            failures.append("ledger_rows_zero")
        failures += _structural_field_failures(report)
        if report.get("ledger_rows", 0) >= 1:
            calls = (*calls, CHAT_PATH_CALL)
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)
