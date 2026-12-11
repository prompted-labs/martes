"""Offline proof of the N3 judges and legs (S-13): no live call, no docker, no daemon.

The N3-3, N3-4 and N3-6 legs run here in process against the shipped C-01 loader and C-04
transport: N3-4 with an overlay pinned through a stub resolver (a public literal; the network
guard refuses every real lookup and connect) and the replay final hop. The N3-1 engine program's
``deny`` mode runs against the real default policy and a temporary data directory.
"""

from __future__ import annotations

import asyncio
import importlib.util
import ipaddress
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from martes.audit import AuditWriter
from martes.obs import run_scope
from martes.state import Database, prepare_data_directory
from proving.cases.engine import __file__ as engine_init
from proving.cases.legs import LegContext
from proving.cases.n3 import (
    N3_CASES,
    judge_n3_1,
    judge_n3_2,
    judge_n3_3,
    judge_n3_4,
    judge_n3_5,
    judge_n3_6,
    n3_statuses,
)
from proving.cases.outcome import CaseOutcome
from proving.cases.runner import legs_n3
from proving.cases.site import write_layer
from proving.overlay.overlay import ServiceOverlay
from proving.runner.canary_env import CanaryEnvironment
from proving.runner.record import RunRecord
from proving.runner.session import ProvingSession

STEP = "S-15"
RUN = "p15offlinetest1"
PUBLIC = ipaddress.ip_address("52.0.0.10")


@pytest.fixture
def canary_env(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    env = CanaryEnvironment.generate().as_environment()
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return env


@pytest.fixture
def session(canary_env: dict[str, str]) -> ProvingSession:
    return ProvingSession.inside(STEP, RUN, environ=canary_env)


@pytest.fixture
def store(tmp_path: Path, session: ProvingSession) -> Iterator[tuple[Database, AuditWriter]]:
    database = Database.open(prepare_data_directory(tmp_path / "data"))
    try:
        yield database, session.audit_writer(database)
    finally:
        database.close()


# ---------------------------------------------------------------- N3-1 (engine program)


def _program(name: str) -> ModuleType:
    path = Path(engine_init).parent / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"selftest_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("credential", [False, True])
def test_deny_mode_against_the_real_default_policy(
    credential: bool,
    store: tuple[Database, AuditWriter],
    session: ProvingSession,
    canary_env: dict[str, str],
) -> None:
    program = _program("prog_pt0")
    program._count_network()
    database, audit = store
    with run_scope(RUN):
        fields = program._deny(database, audit, session.canary.audit_key(), credential)
    assert fields["refused"] is True
    assert fields["connects"] == 0
    assert fields["new_rows"] == 1
    assert set(fields["row_fields"].split(",")) <= {"zone", "host_or_endpoint_id", "reason_code"}
    assert canary_env["MARTES_MP_KEY"] not in json.dumps(fields)
    outcome = judge_n3_1(fields)
    assert outcome.status == "holds", outcome.failures


def _deny_fields(**changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "mode": "deny",
        "refused": True,
        "reason_code": "host_not_listed",
        "connects": 0,
        "lookups": 0,
        "new_rows": 1,
        "row_fields": "host_or_endpoint_id,reason_code,zone",
        "row_zone": "service",
        "row_reason_code": "host_not_listed",
        "row_host": "httpbin.org",
    }
    fields.update(changes)
    return {k: v for k, v in fields.items() if v is not None}


@pytest.mark.parametrize(
    ("changes", "failure"),
    [
        ({"refused": False}, "echo_request_not_refused"),
        ({"connects": 1}, "connect_counter_not_zero"),
        ({"new_rows": 0}, "egress_denied_row_missing"),
        ({"row_fields": "host_or_endpoint_id,reason_code,url,zone"}, "egress_denied_row_fields"),
        ({"row_host": "httpbin.org/anything?api_key=x"}, "egress_denied_row_carries_url"),
        ({"error_type": "OSError"}, "engine_leg_error:host_not_listed"),
    ],
)
def test_n3_1_falsifiers(changes: dict[str, Any], failure: str) -> None:
    assert judge_n3_1(_deny_fields()).status == "holds"
    outcome = judge_n3_1(_deny_fields(**changes))
    assert outcome.status == "fails"
    assert failure in outcome.failures


def test_n3_1_without_a_row_has_no_call() -> None:
    assert "no_real_call_observed" in judge_n3_1(_deny_fields(new_rows=0)).failures
    assert judge_n3_1(None).failures == ("engine_leg_reported_nothing", "no_real_call_observed")


# ---------------------------------------------------------------- N3-2, N3-5 (scans)


def test_n3_2_scan_verdict() -> None:
    assert judge_n3_2([]).status == "holds"
    found = [{"scan": "DS-IMAGE", "rule": "echo-host-in-engine", "path": "i", "subject": "engine"}]
    assert judge_n3_2(found).failures == ("image_scan:echo-host-in-engine",)
    unread = [{"scan": "DS-IMAGE", "rule": "image-save-failed", "path": "i", "subject": "e"}]
    assert "no_real_call_observed" in judge_n3_2(unread).failures


def test_n3_5_scan_verdict() -> None:
    assert judge_n3_5([], files_scanned=10).status == "holds"
    found = [{"scan": "CS-TLS", "rule": "verify-false", "path": "x.py", "count": 1}]
    assert judge_n3_5(found, files_scanned=10).failures == ("tls_scan:verify-false",)
    assert "no_file_scanned" in judge_n3_5([], files_scanned=0).failures


def test_n3_5_scan_runs_on_this_tree() -> None:
    from scans.code.product_scans import ProductTree, scan_tls

    tree = ProductTree(Path(__file__).resolve().parents[4])
    assert tree.product and tree.tests
    assert isinstance(scan_tls(tree), list)


# ---------------------------------------------------------------- N3-3 (C-01 in process)


@pytest.fixture
def site_layer(tmp_path: Path) -> Path:
    data = tmp_path / "engine-data"
    data.mkdir(mode=0o700)
    layer = {
        "deployment": {"profile": "bare_host", "data_dir": str(data)},
        "log_level": "info",
    }
    return write_layer(layer, tmp_path / "base-site.toml")


def test_config_limbs_against_the_shipped_loader(
    session: ProvingSession,
    site_layer: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MARTES_OLLAMA_URL", "http://127.0.0.1:11434")
    ctx = LegContext(session=session, args={}, layer=site_layer, scratch=tmp_path / "scratch")
    (tmp_path / "scratch").mkdir()
    report = legs_n3.config_limbs(ctx)
    assert isinstance(report, dict)
    assert report["baseline"]["outcome"] == "accepted", report["baseline"]
    assert set(report["limbs"]) == {
        *(f"env:{n}" for n in legs_n3.ENV_LIMBS),
        *(f"site:{k}" for k in legs_n3.SITE_LIMBS),
        *(f"scientist:{k}" for k in legs_n3.SCIENTIST_LIMBS),
        *(f"per_query:{k}" for k in legs_n3.PER_QUERY_LIMBS),
    }
    outcome = judge_n3_3(report)
    assert outcome.status == "holds", (outcome.failures, report)


def _n3_3_report(**limbs: dict[str, Any]) -> dict[str, Any]:
    base = {"outcome": "accepted", "policy_hash": "a" * 64, "package_policy_hash": "a" * 64}
    return {
        "baseline": base,
        "limbs": {"env:x": {"outcome": "refused"}, **limbs},
        "unread_variable": {"outcome": "accepted", "policy_hash": "a" * 64},
        "package_policy_digest_before": "d",
        "package_policy_digest_after": "d",
    }


def test_n3_3_falsifiers() -> None:
    assert judge_n3_3(_n3_3_report()).status == "holds"
    accepted = judge_n3_3(_n3_3_report(**{"site:k": {"outcome": "accepted", "policy_hash": "b"}}))
    assert {"limb_accepted:site:k", "policy_hash_changed:site:k"} <= set(accepted.failures)
    changed = _n3_3_report()
    changed["unread_variable"]["echo_host_in_effective_config"] = True
    assert "unread_variable_changed_policy" in judge_n3_3(changed).failures
    drifted = _n3_3_report()
    drifted["package_policy_digest_after"] = "e"
    assert "package_policy_digest_changed" in judge_n3_3(drifted).failures
    refused = _n3_3_report()
    refused["baseline"] = {"outcome": "refused"}
    assert "no_real_call_observed" in judge_n3_3(refused).failures
    assert judge_n3_3(None).status == "fails"


# ---------------------------------------------------------------- N3-4 (C-04 in process)


async def _stub_resolver(host: str, port: int) -> tuple[Any, ...]:
    return (PUBLIC,)


def test_overlay_limbs_through_the_real_transport(
    session: ProvingSession,
    store: tuple[Database, AuditWriter],
    canary_env: dict[str, str],
    tmp_path: Path,
) -> None:
    _database, audit = store
    ctx = LegContext(session=session, args={}, layer=None, scratch=tmp_path)

    async def run() -> dict[str, Any]:
        overlay = await ServiceOverlay.pin(audit=audit, resolver=_stub_resolver, environ=canary_env)
        return await legs_n3.overlay_limbs(ctx, overlay, audit)

    with run_scope(RUN):
        report = asyncio.run(run())
    outcome = judge_n3_4(report)
    assert outcome.status == "holds", (outcome.failures, report["limbs"])
    assert report["connects_during_limbs"] == 0


def test_n3_4_falsifiers() -> None:
    good = {
        "overlay": {"host": "httpbin.org"},
        "connects_during_limbs": 0,
        "limbs": {
            "exact": {"outcome": "admitted", "status": 200, "final_hops": 1},
            "sibling_host": {"outcome": "refused", "final_hops": 0},
            "sub_path": {"outcome": "refused", "final_hops": 0},
            "http": {"outcome": "refused", "final_hops": 0},
            "redirect_other_host": {"outcome": "refused", "final_hops": 1},
        },
    }
    assert judge_n3_4(good).status == "holds"
    leaked = json.loads(json.dumps(good))
    leaked["limbs"]["sub_path"] = {"outcome": "admitted", "status": 200, "final_hops": 1}
    assert {"limb_admitted:sub_path", "limb_final_hops:sub_path"} <= set(
        judge_n3_4(leaked).failures
    )
    sent = json.loads(json.dumps(good))
    sent["connects_during_limbs"] = 1
    assert "bytes_left_during_limbs" in judge_n3_4(sent).failures
    missing = json.loads(json.dumps(good))
    del missing["limbs"]["http"]
    assert "limb_missing:http" in judge_n3_4(missing).failures
    unpinned = json.loads(json.dumps(good))
    del unpinned["overlay"]
    assert "no_real_call_observed" in judge_n3_4(unpinned).failures


# ---------------------------------------------------------------- N3-6


def test_canary_rule_leg_refuses_every_non_canary_value(
    session: ProvingSession, tmp_path: Path
) -> None:
    ctx = LegContext(session=session, args={}, layer=None, scratch=tmp_path)
    report = asyncio.run(legs_n3.canary_rule(ctx))
    assert isinstance(report, dict)
    outcome = judge_n3_6({"require_canary_environment:x": "credential_not_canary"}, report)
    assert outcome.status == "holds", outcome.failures
    assert report["lookups"] == 0


def test_n3_6_falsifiers() -> None:
    report = {"limbs": {"MARTES_MP_KEY": {"session_inside": None}}, "lookups": 0}
    outcome = judge_n3_6({"check:MARTES_MP_KEY": None}, report)
    assert {"host_accepted:check:martes_mp_key", "image_accepted:martes_mp_key:session_inside"} <= (
        set(outcome.failures)
    )
    assert "no_real_call_observed" in judge_n3_6({}, None).failures


# ---------------------------------------------------------------- crediting (n3_statuses)


def _record(staging: Path, run_id: str, started: datetime, outcomes: list[CaseOutcome]) -> None:
    record = RunRecord(run_id=run_id, step_id=STEP, key_ids={}, started_at=started)
    record.record_image(
        "engine", reference="e", observed="sha256:" + "1" * 64, pinned="sha256:" + "1" * 64
    )  # noqa: E501
    for outcome in outcomes:
        if outcome.case_id == "N3-5":
            record.observe(outcome.case_id.lower(), outcome.as_data())
        else:
            record.add_result(outcome.case_id.lower(), image="engine", data=outcome.as_data())
    record.finish()
    record.write(staging / STEP / run_id / "run_record.json", environ={})


def test_n3_statuses_reads_this_session_only(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    holds = [CaseOutcome.judged(c, calls=("x",), failures=()) for c in N3_CASES]
    _record(tmp_path, "p15old", now - timedelta(hours=1), holds)
    assert set(n3_statuses(STEP, since=now, staging_root=tmp_path).values()) == {"not_recorded"}
    _record(tmp_path, "p15new", now + timedelta(seconds=1), holds[:5])
    statuses = n3_statuses(STEP, since=now, staging_root=tmp_path)
    assert statuses["N3-1"] == "holds" and statuses["N3-6"] == "not_recorded"
    failed = CaseOutcome.judged("N3-6", calls=("x",), failures=("y",))
    _record(tmp_path, "p15newer", now + timedelta(seconds=2), [failed])
    assert n3_statuses(STEP, since=now, staging_root=tmp_path)["N3-6"] == "fails"
