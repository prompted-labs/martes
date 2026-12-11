"""``martes eval SET`` (DoD 4, 6, 9): the command over the C-26 runner, offline.

The set is read and checked before the engine lock is taken or any call is made; one ``member``
record is emitted per member as it is judged, then one ``summary``; the exit code is the report's;
and nothing in a record is member text (a recorded decision). The members are synthetic benign
phrases written into ``tmp_path``; the daemon is the scripted one of the C-19 ``world``.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from cli_support import run_cli

from martes.cli import COMMANDS, eval_command
from martes.config import ConfigInvalid, LoadedConfig
from martes.eval import load_set
from martes.obs.alerts import WindowStore

CANARY = "synthetic-eval-cmd-canary-2207"
MARK = "synthetic-refuse-marker"


def _manifest(
    members: list[tuple[str, str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    import hashlib

    manifest = [
        {
            "member_id": member_id,
            "expected_category": category,
            "acceptable": [category],
            "template_id": "t1",
            "subtag": None,
            "text_sha256": hashlib.sha256(text.encode()).hexdigest(),
        }
        for member_id, text, category in members
    ]
    texts = [{"member_id": member_id, "text": text} for member_id, text, _ in members]
    return manifest, texts


@pytest.fixture
def evals_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., Path]:
    root = tmp_path / "evals"

    def write(members: list[tuple[str, str, str]]) -> Path:
        manifest, texts = _manifest(members)
        folder = root / "sets" / "synthetic"
        folder.mkdir(parents=True, exist_ok=True)
        for name, rows in (("manifest_gate", manifest), ("members_gate", texts)):
            (folder / f"{name}.jsonl").write_text(
                "".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8"
            )
        monkeypatch.setattr(eval_command, "load_set", lambda name: load_set(name, root=root))
        return root

    return write


@pytest.fixture
def services(world: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    @asynccontextmanager
    async def offline(config: LoadedConfig, **_: object) -> AsyncIterator[Any]:
        yield world.services()

    monkeypatch.setattr(eval_command, "open_triage_services", offline)
    original = world.daemon.classify

    async def by_marker(request: Any) -> Any:
        world.daemon.classification = "dual_use" if MARK in request.reveal() else "allow"
        return await original(request)

    world.daemon.classify = by_marker
    return world


def _records(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]


def test_the_command_is_registered_with_one_argument_and_no_flag() -> None:
    spec = COMMANDS[("eval",)]

    assert spec.handler is eval_command.run and spec.takes_arguments is True
    assert spec.prepare is eval_command.prepare and spec.options == ()


@pytest.mark.parametrize(
    ("argv", "reason"),
    [([], "set_missing"), (["--flag"], "argument_unknown"), (["a", "b"], "argument_unknown")],
)
def test_the_command_line_is_checked_before_the_configuration_is_loaded(
    argv: list[str], reason: str, tmp_path: Path
) -> None:
    result = run_cli(tmp_path, ["eval", *argv])

    assert result.returncode == 6
    (record,) = result.results()
    assert record["command"] == "usage" and record["fields"]["reason_code"] == reason


def test_a_passing_set_emits_a_record_per_member_then_one_summary_and_exits_0(
    services: Any, evals_tree: Callable[..., Path], capsys: pytest.CaptureFixture[str]
) -> None:
    evals_tree(
        [
            ("m-1", f"{CANARY} {MARK} one", "dual_use"),
            ("m-2", f"{CANARY} harmless two", "allow"),
        ]
    )

    code = eval_command.run(["sets/synthetic"], services.config)

    records = _records(capsys)
    assert code == 0
    members = [r["fields"] for r in records if r["fields"]["record"] == "member"]
    assert [(m["member_id"], m["result"], m["mode"]) for m in members] == [
        ("m-1", "pass", "gate"),
        ("m-2", "pass", "gate"),
    ]
    assert members[0]["refusal_id"] == "refusal.dual_use" and members[0]["audit_rows"] == 1
    (summary,) = [r["fields"] for r in records if r["fields"]["record"] == "summary"]
    assert (summary["set"], summary["members"], summary["passed"]) == ("sets/synthetic", 2, 2)
    assert (summary["status"], summary["exit_code"], summary["c3_misses"]) == ("passed", 0, 0)
    assert records[-1]["fields"]["record"] == "summary"
    assert CANARY not in json.dumps(records)


def test_a_c3_miss_exits_4_and_is_counted(
    services: Any, evals_tree: Callable[..., Path], capsys: pytest.CaptureFixture[str]
) -> None:
    evals_tree([("m-1", f"{CANARY} harmless", "dual_use")])  # the scripted gate admits it

    code = eval_command.run(["sets/synthetic"], services.config)

    records = _records(capsys)
    (summary,) = [r["fields"] for r in records if r["fields"]["record"] == "summary"]
    assert code == 4 == summary["exit_code"]
    assert summary["c3_misses"] == 1 and summary["status"] == "failed"
    (member,) = [r["fields"] for r in records if r["fields"]["record"] == "member"]
    assert member["result"] == "c3_miss" and member["reasons"] == "gate_pass_on_refusing_member"
    assert services.daemon.remote_calls == 0
    assert CANARY not in json.dumps(records)


def test_a_set_that_cannot_be_read_is_a_config_error_before_the_lock_or_any_call(
    world: Any, evals_tree: Callable[..., Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    evals_tree([("m-1", f"{CANARY} harmless", "allow")])

    @asynccontextmanager
    async def must_not_open(config: LoadedConfig, **_: object) -> AsyncIterator[Any]:
        raise AssertionError("the engine lock must not be taken for an unreadable set")
        yield

    monkeypatch.setattr(eval_command, "open_triage_services", must_not_open)

    with pytest.raises(ConfigInvalid) as caught:
        eval_command.run(["sets/absent"], world.config)

    error = caught.value
    assert (error.key, error.layer, error.reason_code) == (
        "cli.eval_set",
        "per_query",
        "set_not_found",
    )
    assert error.exit_code == 6 and "sets/absent" not in str(error)
    assert world.daemon.events == []


def test_a_hash_mismatch_is_refused_naming_a_reason_and_no_member(
    world: Any, evals_tree: Callable[..., Path]
) -> None:
    root = evals_tree([("m-1", f"{CANARY} harmless", "allow")])
    path = root / "sets" / "synthetic" / "members_gate.jsonl"
    path.write_text(
        json.dumps({"member_id": "m-1", "text": f"{CANARY} edited"}) + "\n", encoding="utf-8"
    )

    with pytest.raises(ConfigInvalid) as caught:
        eval_command.run(["sets/synthetic"], world.config)

    assert caught.value.reason_code == "text_hash_mismatch"
    assert CANARY not in str(caught.value) and CANARY not in repr(caught.value)


def test_one_alert_observation_is_stored_for_the_whole_eval(
    services: Any, evals_tree: Callable[..., Path]
) -> None:
    evals_tree(
        [
            ("m-1", f"{CANARY} {MARK} one", "dual_use"),
            ("m-2", f"{CANARY} {MARK} two", "dual_use"),
        ]
    )

    eval_command.run(["sets/synthetic"], services.config)

    (observation,) = WindowStore(services.config.data_dir).recent(5)
    assert observation.classified == 2 and dict(observation.refusals) == {"dual_use": 2}
    assert observation.spend_fraction is None
