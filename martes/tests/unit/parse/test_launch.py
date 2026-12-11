"""The one parser launcher (V14x-S): topology gate, fixed argv, allowlisted env, reaping.

The worker is not started for real here. A fake ``Popen`` records the call and the environment,
so these tests pin the three facts the launcher exists to hold without a 300 s worker:

* ``bare_host`` spawns exactly one worker; ``container`` and no config spawn none;
* the child environment is the allowlist and nothing else — a secret seeded in the parent is
  absent (the canary), and the debug-sink and proxy variables are absent too;
* every terminal path reaps the child, and the private work directory is removed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from martes.parse import launch


class FakeChild:
    def __init__(self, *, exits_immediately: bool = False) -> None:
        self.terminated = 0
        self.killed = 0
        self.waited = 0
        self._running = not exits_immediately

    def poll(self) -> int | None:
        return None if self._running else 0

    def terminate(self) -> None:
        self.terminated += 1
        self._running = False

    def wait(self, timeout: float | None = None) -> int:
        self.waited += 1
        self._running = False
        return 0

    def kill(self) -> None:
        self.killed += 1
        self._running = False


@pytest.fixture
def captured(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def fake_popen(command: list[str], **kwargs: Any) -> FakeChild:
        calls.append({"command": command, **kwargs})
        return FakeChild()

    monkeypatch.setattr(launch.subprocess, "Popen", fake_popen)
    return calls


def test_container_and_no_config_spawn_nothing(captured: list[dict[str, Any]]) -> None:
    for profile in ("container", None):
        with launch.parser_launch(profile):
            pass
    assert captured == []


def test_bare_host_spawns_one_worker_with_a_fixed_argv(captured: list[dict[str, Any]]) -> None:
    with launch.parser_launch("bare_host"):
        pass
    assert len(captured) == 1
    command = captured[0]["command"]
    assert command[1:4] == ["-m", "martes.parse.worker", "--admit-root"]
    assert captured[0].get("shell") is None  # never passed, so never a shell
    assert captured[0]["stdin"] is launch.subprocess.DEVNULL
    assert captured[0]["close_fds"] is True


def test_the_child_environment_is_the_allowlist_only(
    captured: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("MARTES_MP_KEY", "seed-secret")
    monkeypatch.setenv("LOGFIRE_TOKEN", "seed-logfire")
    monkeypatch.setenv("HTTP_PROXY", "http://user:pass@proxy")
    monkeypatch.setenv("MARTES_ONTOLOGY_DEBUG_PATH", str(tmp_path / "debug.jsonl"))
    with launch.parser_launch("bare_host"):
        pass
    env = captured[0]["env"]
    assert set(env) == {
        "PYTHONPATH",
        "HOME",
        "TMPDIR",
        "PYTHONUNBUFFERED",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONIOENCODING",
        "LC_ALL",
        "LANG",
        "PATH",
    }
    assert env["PATH"] == launch.PARSER_PATH
    assert "seed-secret" not in env.values()
    assert "seed-logfire" not in env.values()
    assert str(tmp_path) not in env.values()


def test_cwd_is_a_private_directory_that_is_removed(
    captured: list[dict[str, Any]],
) -> None:
    with launch.parser_launch("bare_host"):
        cwd = Path(captured[0]["cwd"])
        assert cwd.is_dir()
        assert cwd.name.startswith("martes-parser-")
        assert cwd != Path.cwd()
        home = Path(captured[0]["env"]["HOME"])
        assert home.parent == cwd and oct(home.stat().st_mode)[-3:] == "700"
    assert not cwd.exists()


def test_the_worker_is_reaped_on_an_exception(captured: list[dict[str, Any]]) -> None:
    with pytest.raises(RuntimeError):
        with launch.parser_launch("bare_host"):
            raise RuntimeError("boom")
    assert len(captured) == 1


def test_a_worker_that_already_exited_is_not_terminated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    child = FakeChild(exits_immediately=True)
    monkeypatch.setattr(launch.subprocess, "Popen", lambda *a, **k: child)
    with launch.parser_launch("bare_host"):
        pass
    assert child.terminated == 0


def test_an_alive_worker_is_terminated_and_waited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    child = FakeChild()
    monkeypatch.setattr(launch.subprocess, "Popen", lambda *a, **k: child)
    with launch.parser_launch("bare_host"):
        pass
    assert child.terminated == 1
    assert child.waited == 1
    assert child.killed == 0
