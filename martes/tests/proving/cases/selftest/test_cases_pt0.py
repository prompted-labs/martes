"""Offline proof of PT-0's judge, its sink legs and its engine program (S-13; no live call)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import pytest

from proving.cases.engine import __file__ as engine_init
from proving.cases.legs import LegContext
from proving.cases.n3 import N3_CASES
from proving.cases.pt0 import Pt0Evidence, judge_pt0, promote_echo_recording, sink_failures
from proving.cases.runner import legs_pt0
from proving.runner.canary_env import CanaryEnvironment
from proving.runner.session import ProvingSession
from proving.sinks.enumerator import REQUIRED_KINDS

ENGINE_DIR = Path(engine_init).parent


def _scan(kinds: tuple[str, ...] = REQUIRED_KINDS, **member: Any) -> dict[str, Any]:
    members = [
        {"name": f"m-{k}", "kind": k, "files": [], "matches": 0, "unopened": []} for k in kinds
    ]
    if member:
        members.append({"name": "x", "kind": "data_dir", "files": [], **member})
    return {"members": members, "total_matches": sum(m.get("matches", 0) for m in members)}


_POLICY: dict[str, Any] = {
    "effective_policy_hash": "a" * 64,
    "package_policy_hash": "a" * 64,
    "policy_hash_matches_package": True,
    "site_extended": False,
}


def _evidence(**changes: Any) -> Pt0Evidence:
    policy = dict(_POLICY)
    base: dict[str, Any] = {
        "n3": {c: "holds" for c in N3_CASES},
        "engine": {
            "tags": {"status": 200, "embedding_digest": "sha256:" + "2" * 64},
            "chat": {"admitted": 1, "outcome": "typed_output_failed"},
            "embed": {"admitted": 1, "outcome": "embedded"},
            "deny": {
                "refused": True,
                "credential_bearing": True,
                "connects": 0,
                "new_rows": 1,
                "row_fields": "host_or_endpoint_id,reason_code,zone",
                "row_host": "httpbin.org",
                "row_reason_code": "host_not_listed",
            },
            "handled": {"handled": True},
            "rows": {"test_overlay_active_rows": 0},
        },
        "uncaught_exit": 1,
        "echo": {
            "echo_status": 200,
            "echo_canary_matches": 8,
            "capture_hops": 1,
            "overlay_rows": 1,
        },
        "config_show": dict(policy),
        "doctor_policy": dict(policy),
        "scans": [_scan()],
        "images": {"engine": True, "test_runner": True},
    }
    base.update(changes)
    return Pt0Evidence(**base)


def test_pt0_holds_on_complete_evidence() -> None:
    outcome = judge_pt0(_evidence())
    assert outcome.status == "holds", outcome.failures
    assert set(outcome.calls) == {
        "daemon:/api/tags",
        "daemon:/v1/chat/completions",
        "daemon:/api/embed",
        "echo:https",
    }
    assert outcome.measures["daemon_log_canary"] == "not observed"


def _engine(**modes: Any) -> dict[str, Any]:
    engine = dict(_evidence().engine)
    engine.update(modes)
    return engine


@pytest.mark.parametrize(
    ("changes", "failure"),
    [
        ({"scans": [_scan(matches=1)]}, "canary_in_sink:x"),
        ({"scans": [_scan(unopened=["k.pem"])]}, "sink_file_unopened:x"),
        ({"scans": [_scan(kinds=REQUIRED_KINDS[:-1])]}, "sink_kind_uncovered:receiver"),
        ({"n3": {**{c: "holds" for c in N3_CASES}, "N3-4": "fails"}}, "echo_leg_not_credited:n3-4"),
        ({"echo": None}, "echo_leg_reported_nothing"),
        (
            {"echo": {"echo_status": 200, "capture_hops": 1, "overlay_rows": 1}},
            "echo_not_credentialed",
        ),  # noqa: E501
        ({"engine": _engine(chat={"admitted": 0})}, "canary_leg_not_sent:chat"),
        ({"engine": _engine(embed=None)}, "engine_leg_reported_nothing:embed"),
        ({"engine": _engine(tags={"status": 200})}, "embedding_digest_unobserved"),
        ({"engine": _engine(rows={"test_overlay_active_rows": 1})}, "overlay_row_in_engine"),
        ({"engine": _engine(handled={"handled": False})}, "forced_error_not_handled"),
        ({"uncaught_exit": 0}, "uncaught_exception_not_raised"),
        ({"doctor_policy": None}, "policy_hash_unreported:doctor"),
        (
            {"config_show": {"policy_hash_matches_package": False}},
            "policy_hash_not_package_only:config_show",
        ),
        ({"images": {"engine": True, "test_runner": False}}, "image_not_pinned:test_runner"),
        # V14-06: the package policy only, said by both result lines
        (
            {"doctor_policy": {**_POLICY, "site_extended": True}},
            "site_extended:doctor",
        ),
        (
            {"config_show": {k: v for k, v in _POLICY.items() if k != "site_extended"}},
            "site_extended_unreported:config_show",
        ),
        (
            {"config_show": {**_POLICY, "site_extended": "false"}},
            "site_extended:config_show",
        ),
    ],
)
def test_pt0_falsifiers(changes: dict[str, Any], failure: str) -> None:
    outcome = judge_pt0(_evidence(**changes))
    assert outcome.status == "fails"
    assert failure in outcome.failures


def test_pt0_denial_row_rules_apply() -> None:
    deny = dict(_evidence().engine["deny"] or {})
    deny["row_fields"] = "host_or_endpoint_id,query,reason_code,zone"
    deny["connects"] = 2
    outcome = judge_pt0(_evidence(engine=_engine(deny=deny)))
    assert {"denial:egress_denied_row_fields", "denial_connected"} <= set(outcome.failures)


def test_pt0_cannot_hold_without_any_call() -> None:
    engine = {mode: None for mode in ("tags", "chat", "embed", "deny", "handled", "rows")}
    outcome = judge_pt0(_evidence(engine=engine, echo=None))
    assert "no_real_call_observed" in outcome.failures


def test_daemon_log_count_is_recorded_not_gated() -> None:
    present = judge_pt0(_evidence(daemon_log_canaries=3))
    assert present.status == "holds"
    assert present.measures["daemon_log_canary"] == "present"
    assert present.measures["routes_q_h"] is True
    assert judge_pt0(_evidence(daemon_log_canaries=0)).measures["daemon_log_canary"] == "absent"


def test_sink_failures_on_an_empty_scan_names_every_kind() -> None:
    assert sink_failures([]) == [f"sink_kind_uncovered:{k}" for k in REQUIRED_KINDS]


# ---------------------------------------------------------------- the sink legs, offline


def test_sink_legs_snapshot_and_scan_named_members(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = CanaryEnvironment.generate().as_environment()
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    session = ProvingSession.inside("S-15", "p15sinklegs", environ=env)
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "before.txt").write_text("unchanged")
    members = f"t=data_dir={tree}"
    ctx = LegContext(session=session, args={"members": members}, layer=None, scratch=tmp_path)
    snap = legs_pt0.sinks_snapshot(ctx)
    assert isinstance(snap, dict)
    before = tmp_path / "before.json"
    before.write_text(json.dumps(snap))
    (tree / "written.txt").write_text("clean line\n")
    (tree / "leak.txt").write_text("x " + env["MARTES_MP_KEY"] + "\n")
    scan_ctx = LegContext(
        session=session,
        args={"members": members, "before": str(before)},
        layer=None,
        scratch=tmp_path,
    )
    report = legs_pt0.sinks_scan(scan_ctx)
    assert isinstance(report, dict)
    files = {f["path"]: f["count"] for f in report["scan"]["members"][0]["files"]}
    assert files == {"written.txt": 0, "leak.txt": 1}
    assert "canary_in_sink:t" in sink_failures([report["scan"]])
    assert env["MARTES_MP_KEY"] not in json.dumps(report)


# ---------------------------------------------------------------- the engine programs


TESTS_ROOT = ENGINE_DIR.parents[2]
# The engine image holds martes and its runtime dependencies, never test code (S-10 image scan):
# a program may import neither a package under martes/tests/ nor a test-only library.
TEST_ONLY_ROOTS = (
    {p.name for p in TESTS_ROOT.iterdir() if p.is_dir()}
    | {p.stem for p in TESTS_ROOT.glob("*.py")}
    | {"pytest", "_pytest", "cases_selftest_support"}
)


def test_test_only_roots_cover_the_test_packages() -> None:
    assert {"proving", "capture", "admin", "scans", "live", "unit"} <= TEST_ONLY_ROOTS


@pytest.mark.parametrize("program", sorted(p.name for p in ENGINE_DIR.glob("prog_*.py")))
def test_engine_program_imports_no_test_code(program: str) -> None:
    tree = ast.parse((ENGINE_DIR / program).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{program}: relative import"
            names = [node.module or ""]
        for name in names:
            assert name.split(".", 1)[0] not in TEST_ONLY_ROOTS, f"{program} imports {name}"


@pytest.mark.parametrize("program", sorted(p.name for p in ENGINE_DIR.glob("prog_*.py")))
def test_engine_program_compiles_as_a_command_string(program: str) -> None:
    compile((ENGINE_DIR / program).read_text(encoding="utf-8"), "<string>", "exec")


def test_prog_pt0_takes_no_credential_value_on_its_command_line() -> None:
    tree = ast.parse((ENGINE_DIR / "prog_pt0.py").read_text(encoding="utf-8"))
    flags = [
        n.args[0].value
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "add_argument"
        and n.args
        and isinstance(n.args[0], ast.Constant)
    ]
    assert flags == ["mode", "--run-id", "--credential"]


# ------------------------------------------------------------------ S28-06: echo promotion


def _staged_echo(tmp_path: Path, origin: str) -> Path:
    from capture.recording import Body, Hop, Provenance, Recording
    from proving.runner.ids import new_run_id

    provenance = Provenance(
        service="httpbin",
        zone="service",
        step_id="S-15",
        run_id=new_run_id("S-15"),
        captured_on="2026-11-27",
        captured_at="2026-11-27T10:00:00.000Z",
        version="0.1.0",
    )
    body = json.dumps({"args": {}, "origin": origin, "url": "https://httpbin.org/anything"})
    hop = Hop(
        method="GET",
        scheme="https",
        host="httpbin.org",
        port=443,
        path="/anything",
        query=(),
        request_headers=(),
        request_body=Body(b""),
        address="192.0.2.10",
        status=200,
        response_headers=(),
        response_body=Body(body.encode()),
    )
    recording = Recording(name="pt0-echo-uncredentialed", provenance=provenance, hops=(hop,))
    staged = tmp_path / "staging" / "recordings" / "pt0-echo-uncredentialed.json"
    staged.parent.mkdir(parents=True)
    staged.write_bytes(recording.serialise())
    return staged


def test_a_refused_promotion_is_staged_not_promoted_and_names_no_address(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    address = "8.8.4.4"
    staged = _staged_echo(tmp_path, address)
    out = promote_echo_recording(staged, recordings_root=tmp_path / "rec", environ={})
    assert out == {"status": "staged_not_promoted", "reason": "global_ip_literal_present"}
    assert staged.is_file() and not (tmp_path / "rec").exists()
    printed = capsys.readouterr()
    assert address not in printed.out + printed.err and address not in repr(out)
    held = judge_pt0(_evidence(echo_recording=out))
    assert held.status == "holds" and held.measures["echo_recording"]["status"] == (
        "staged_not_promoted"
    )
    assert address not in json.dumps(held.as_data())


def test_a_documentation_address_promotes_and_a_missing_file_is_not_staged(
    tmp_path: Path,
) -> None:
    staged = _staged_echo(tmp_path, "192.0.2.1")
    out = promote_echo_recording(staged, recordings_root=tmp_path / "rec", environ={})
    assert out["status"] == "promoted" and (tmp_path / "rec" / "S-15" / out["recording"]).is_file()
    missing = promote_echo_recording(tmp_path / "absent.json", recordings_root=tmp_path / "rec")
    assert missing == {"status": "not_staged", "reason": "staged_recording_missing"}
    assert judge_pt0(_evidence()).measures["echo_recording"] == {"status": "not_attempted"}
