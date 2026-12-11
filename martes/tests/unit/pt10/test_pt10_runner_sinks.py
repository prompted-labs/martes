"""Offline tests: GATE-DR live snapshots, the fail-closed window record, the records-path
symlink refusal and the M1 sink set (S-52a). Synthetic files in temporary directories only."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from proving.pt10.synthetic import FakeObserver
from proving.runner import RunnerRefused
from proving.runner.live_env import RECORDS_VARIABLE, check_records
from proving.runner.snapshot import (
    SENSITIVE_MARKER,
    SYMLINK_MARKER,
    diff_snapshots,
    head_sha,
    live_snapshot,
    tracked_file_shas,
    write_snapshot,
)
from proving.runner.window_record import (
    ImageObservation,
    LogObservation,
    WindowRecord,
    count_commands,
    images_from,
)
from proving.sinks import ABSENT_AT_M1, M1SinkSet, scan_token
from proving.sinks.canary import CanarySet
from proving.sinks.enumerator import BytesSink

ENGINE = "sha256:" + "1" * 64
RUNNER = "sha256:" + "2" * 64


def _git(root: Path, *args: str) -> None:
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "HOME": str(root),
        "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
    }
    subprocess.run(  # noqa: S603
        ["git", "-c", "commit.gpgsign=false", "-C", str(root), *args],  # noqa: S607
        capture_output=True,
        check=True,
        env=env,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "martes" / "deploy").mkdir(parents=True)
    (root / "src").mkdir()
    _git(root, "init", "-q")
    (root / "src" / "a.py").write_text("A = 1\n", encoding="utf-8")
    (root / "src" / "b.py").write_text("B = 1\n", encoding="utf-8")
    (root / "martes" / "deploy" / ".env").write_text(
        "SYNTHETIC_KEY=not-a-secret\n", encoding="utf-8"
    )
    os.symlink("a.py", root / "src" / "link.py")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base")
    return root


# ---------------------------------------------------------------------------- snapshots


def test_tracked_files_are_hashed_and_sensitive_names_are_never_opened(repo: Path) -> None:
    env_file = repo / "martes" / "deploy" / ".env"
    env_file.chmod(0o000)  # opening it would fail: it is listed by name only
    try:
        shas = tracked_file_shas(repo)
    finally:
        env_file.chmod(0o600)
    assert shas["martes/deploy/.env"] == SENSITIVE_MARKER
    assert shas["src/link.py"] == SYMLINK_MARKER
    assert shas["src/a.py"] == hashlib.sha256(b"A = 1\n").hexdigest()
    assert list(shas) == sorted(shas)


def test_a_pathspec_narrows_the_listing(repo: Path) -> None:
    assert set(tracked_file_shas(repo, ["src/a.py"])) == {"src/a.py"}


def test_a_live_snapshot_holds_head_images_tags_and_the_daemon_version(repo: Path) -> None:
    snapshot = live_snapshot(
        root=repo,
        step_id="S-52",
        run_id="psnap0000001",
        label="before",
        image_id=lambda reference: {"e:1": ENGINE, "t:1": RUNNER}[reference],
        image_references={"engine": "e:1", "test_runner": "t:1"},
        observer=FakeObserver(),  # type: ignore[arg-type]
    )
    assert snapshot["head"] == head_sha(repo) and len(snapshot["head"]) == 40
    assert snapshot["images"] == {"engine": ENGINE, "test_runner": RUNNER}
    assert [t["name"] for t in snapshot["tags"]] == sorted(t["name"] for t in snapshot["tags"])
    assert snapshot["daemon_version"] == "0.99.0"
    assert "SYNTHETIC_KEY" not in json.dumps(snapshot)


def test_a_snapshot_without_a_reader_says_images_and_tags_were_not_taken(repo: Path) -> None:
    snapshot = live_snapshot(root=repo, step_id="S-52", run_id="psnap0000001", label="after")
    assert snapshot["images"] is None and snapshot["tags"] is None


def test_an_image_id_that_is_not_an_id_is_refused(repo: Path) -> None:
    with pytest.raises(RunnerRefused) as caught:
        live_snapshot(
            root=repo,
            step_id="S-52",
            run_id="psnap0000001",
            label="before",
            image_id=lambda reference: "latest",
            image_references={"engine": "e:1"},
        )
    assert caught.value.reason_code == "snapshot_image_id_invalid"


def test_the_diff_names_what_moved(repo: Path, tmp_path: Path) -> None:
    observer = FakeObserver()
    before = live_snapshot(
        root=repo,
        step_id="S-52",
        run_id="psnap0000001",
        label="before",
        observer=observer,  # type: ignore[arg-type]
    )
    (repo / "src" / "a.py").write_text("A = 2\n", encoding="utf-8")
    observer.digest_now = "cd" * 32
    observer.version_value = "1.0.0"
    after = live_snapshot(
        root=repo,
        step_id="S-52",
        run_id="psnap0000001",
        label="after",
        observer=observer,  # type: ignore[arg-type]
    )
    moved = diff_snapshots(before, after)
    assert moved["tracked_changed"] == ["src/a.py"] and moved["tracked_added"] == []
    assert moved["tags_moved"] == [observer.tag] and moved["daemon_version_moved"] is True
    assert moved["head_moved"] is False and moved["images_moved"] == []
    assert "A = 2" not in json.dumps(moved)


def test_snapshots_are_written_once(repo: Path, tmp_path: Path) -> None:
    snapshot = live_snapshot(root=repo, step_id="S-52", run_id="psnap0000001", label="before")
    path = write_snapshot(snapshot, tmp_path / "gatedr")
    assert path.name == "before.json" and path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        write_snapshot(snapshot, tmp_path / "gatedr")


def test_a_snapshot_label_is_before_or_after(repo: Path) -> None:
    with pytest.raises(RunnerRefused):
        live_snapshot(root=repo, step_id="S-52", run_id="psnap0000001", label="during")


# ---------------------------------------------------------------------------- window record


def _window(**changes: Any) -> WindowRecord:
    started = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
    fields: dict[str, Any] = {
        "step_id": "S-52",
        "run_id": "pwindow00001",
        "label": "p1",
        "started": started,
        "ended": started + timedelta(minutes=5),
        "images": (
            ImageObservation("engine", ENGINE, ENGINE),
            ImageObservation("test_runner", RUNNER, RUNNER),
        ),
        "command_lines": 4,
        "logs": (LogObservation("daemon", 120, "a" * 64, 0),),
        "daemon_version": "0.99.0",
    }
    fields.update(changes)
    return WindowRecord(**fields)


def test_a_whole_window_record_is_written(tmp_path: Path) -> None:
    path = _window().write(tmp_path / "w" / "window.json")
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["duration_s"] == 300.0 and document["images"]["engine"]["matches_pin"] is True


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"ended": datetime(2026, 11, 29, 12, 0, tzinfo=UTC)}, "zero_duration"),
        ({"images": ()}, "no_image_engine"),
        ({"images": (ImageObservation("engine", ENGINE, ENGINE),)}, "no_image_test_runner"),
        (
            {
                "images": (
                    ImageObservation("engine", "latest", ENGINE),
                    ImageObservation("test_runner", RUNNER, RUNNER),
                )
            },
            "no_image_engine",
        ),
        ({"command_lines": 0}, "no_docker_commands"),
        ({"logs": ()}, "no_logs"),
        ({"logs": (LogObservation("daemon", 0, "a" * 64, 0),)}, "no_logs"),
    ],
)
def test_a_record_with_a_missing_part_is_refused_naming_the_part(
    tmp_path: Path, changes: dict[str, Any], code: str
) -> None:
    target = tmp_path / "window.json"
    with pytest.raises(RunnerRefused) as caught:
        _window(**changes).write(target)
    assert caught.value.reason_code == "window_record_incomplete"
    assert code in (caught.value.name or "")
    assert not target.exists()


def test_the_m0_failure_shape_cannot_be_written(tmp_path: Path) -> None:
    # S-29 F4: no logs, no images, no docker commands, zero duration.
    moment = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
    empty = _window(started=moment, ended=moment, images=(), command_lines=0, logs=())
    with pytest.raises(RunnerRefused) as caught:
        empty.write(tmp_path / "window.json")
    named = (caught.value.name or "").split(",")
    assert {
        "zero_duration",
        "no_image_engine",
        "no_image_test_runner",
        "no_docker_commands",
        "no_logs",
    } <= set(named)


def test_a_record_is_never_overwritten(tmp_path: Path) -> None:
    target = tmp_path / "window.json"
    _window().write(target)
    with pytest.raises(FileExistsError):
        _window().write(target)


def test_commands_are_counted_from_the_command_log(tmp_path: Path) -> None:
    log = tmp_path / "commands.jsonl"
    assert count_commands(log) == 0
    log.write_text('{"a":1}\n\n{"a":2}\n', encoding="utf-8")
    assert count_commands(log) == 2


def test_run_record_images_become_observations() -> None:
    observed = images_from({"engine": {"observed": ENGINE, "pinned": ENGINE}})
    assert observed == (ImageObservation("engine", ENGINE, ENGINE),)


# ---------------------------------------------------------------------------- the records path


def test_a_symlinked_records_directory_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    os.symlink(real, link)
    assert check_records(str(real), {}) == str(real)
    with pytest.raises(RunnerRefused) as caught:
        check_records(str(link), {})
    assert caught.value.reason_code == "live_passthrough_invalid"
    assert RECORDS_VARIABLE in (caught.value.name or "") and "symlink" in (caught.value.name or "")


# ---------------------------------------------------------------------------- the M1 sink set


def _sinks(tmp_path: Path, *, records: bool = False) -> M1SinkSet:
    paths = {n: tmp_path / n for n in ("data", "staging", "recordings", "receiver", "pt10")}
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    return M1SinkSet.for_run(
        paths["data"],
        staging=paths["staging"],
        recordings=paths["recordings"],
        receiver=paths["receiver"],
        harness_records=paths["pt10"] if records else None,
    )


STREAMS = [BytesSink("stdout", "stream", b""), BytesSink("container_log", "container_log", b"")]


def test_the_sink_set_lists_absent_sinks_as_absent(tmp_path: Path) -> None:
    assert set(ABSENT_AT_M1) == {"spool", "qdrant", "graph"}
    sinks = _sinks(tmp_path, records=True)
    assert "pt10_records" in sinks.members and "data_dir" in sinks.members
    full = sinks.with_streams(STREAMS)
    report = M1SinkSet.report_dict(full.scan(full.snapshot(), CanarySet(["0123456789abcdef"])))
    assert report["schema"].startswith("martes.sink-report")
    assert set(report["absent_at_m1"]) == {"spool", "qdrant", "graph"}
    assert "absent_at_m0" not in report and "cas" in report


def test_a_full_scan_refuses_without_the_stream_members(tmp_path: Path) -> None:
    sinks = _sinks(tmp_path)
    assert set(sinks.missing_kinds()) == {"stream", "container_log"}
    with pytest.raises(ValueError, match="coverage_incomplete"):
        scan_token(sinks, sinks.snapshot(), "ab" * 16)
    # A partial scan records the gap instead of refusing.
    assert scan_token(sinks, sinks.snapshot(), "ab" * 16, partial=True)["missing_kinds"]


def test_a_token_written_to_a_sink_is_counted_by_member_and_never_shown(tmp_path: Path) -> None:
    sinks = _sinks(tmp_path).with_streams(STREAMS)
    before = sinks.snapshot()
    token = "feedface" * 4
    (tmp_path / "staging" / "x.txt").write_text(f"noise {token} noise", encoding="utf-8")
    result = scan_token(sinks, before, token)
    assert result["matches_total"] == 1 and result["sinks"]["staging"] == 1
    assert token not in json.dumps(result)
    assert {"data_dir", "sdk_data_dir", "staging", "recordings", "receiver"} <= set(
        result["sinks_scanned"]
    )


def test_a_short_token_is_refused(tmp_path: Path) -> None:
    sinks = _sinks(tmp_path).with_streams(STREAMS)
    with pytest.raises(RunnerRefused) as caught:
        scan_token(sinks, sinks.snapshot(), "short")
    assert caught.value.reason_code == "canary_token_invalid"
