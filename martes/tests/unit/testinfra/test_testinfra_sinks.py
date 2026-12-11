"""S-12b offline tests: the sink-set enumerator and the exact-value canary scanner.

Coverage is checked against the G1 sink-set predicate and CP-D1 item 6: the data directory
(SQLite and WAL included), the SDK ``data_dir``, staging, recordings, captured stdout and
stderr, container logs and receiver payloads; CAS and spool listed as absent; the daemon log and
the onward cloud traffic disposed. Reports carry paths and counts only.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from martes.obs.telemetry import prepare_sdk_directories, sdk_data_dir
from martes.state import DataDirectory
from proving.runner import CanaryEnvironment, request_text_canary
from proving.sinks import (
    ABSENT_AT_M0,
    DISPOSITIONS,
    REQUIRED_KINDS,
    BytesSink,
    CanarySet,
    SinkSet,
    coverage_gaps,
)
from proving.sinks.__main__ import main as sinks_main


def test_required_kinds_match_the_g1_and_cp_d1_members() -> None:
    assert set(REQUIRED_KINDS) == {
        "data_dir",
        "sdk_data_dir",
        "staging",
        "recordings",
        "stream",
        "container_log",
        "receiver",
    }
    assert set(ABSENT_AT_M0) == {"cas", "spool"}
    assert set(DISPOSITIONS) == {"daemon_log", "daemon_onward_cloud_traffic"}
    for text in DISPOSITIONS.values():
        assert "not a martes sink" in text
        assert (
            "governed by classified-first on the remote-role path; on the classifier call itself "
            "it is detection-only"
        ) in text


def _sinks(tmp_path: Path, directory: DataDirectory) -> SinkSet:
    for name in ("staging", "recordings", "received"):
        (tmp_path / name).mkdir()
    return SinkSet.for_data_dir(
        directory.root,
        staging=tmp_path / "staging",
        recordings=tmp_path / "recordings",
        receiver=tmp_path / "received",
    )


def test_enumerator_finds_canaries_in_every_member_and_reports_counts_only(
    tmp_path: Path, directory: DataDirectory, canary: CanaryEnvironment
) -> None:
    prepare_sdk_directories(directory.root)
    sinks = _sinks(tmp_path, directory)
    assert sinks.trees[1].root == sdk_data_dir(directory.root)
    (tmp_path / "staging" / "old.txt").write_text("written before the run: not scanned")
    before = sinks.snapshot()
    mp, token = canary.value("MARTES_MP_KEY"), request_text_canary()

    # data directory: SQLite in WAL mode, with one value long enough to need overflow pages
    db = sqlite3.connect(directory.root / "martes.sqlite3")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE t (v TEXT)")
    db.execute("INSERT INTO t VALUES (?)", ("x" * 9000 + mp + "y" * 9000,))
    db.commit()
    (sdk_data_dir(directory.root) / "state.json").write_text(json.dumps({"t": mp}))
    (tmp_path / "staging" / "junit.xml").write_text(f"<x>{token}</x><y>{token}</y>")
    (tmp_path / "recordings" / "clean.json").write_text("{}")
    (tmp_path / "received" / "spans.jsonl").write_text("{}\n")
    streams = [
        BytesSink("engine/stdout", "stream", b'{"schema":"martes.result/1"}\n'),
        BytesSink(
            "engine/stderr", "stream", f"Traceback ... {canary.value('LOGFIRE_TOKEN')}".encode()
        ),
        BytesSink("container/qdrant", "container_log", b"ok\n"),
    ]
    report = sinks.with_streams(streams).scan(before, CanarySet.for_run(canary))
    db.close()
    doc = report.as_dict()
    by_member = {m["name"]: m for m in doc["members"]}
    assert by_member["staging"]["matches"] == 2
    assert [f["path"] for f in by_member["staging"]["files"]] == ["junit.xml"]  # old.txt unchanged
    assert by_member["sdk_data_dir"]["matches"] == 1
    data_paths = {f["path"]: f["count"] for f in by_member["data_dir"]["files"]}
    assert "martes.sqlite3-wal" in data_paths  # the WAL is a listed, scanned member file
    assert data_paths["martes.sqlite3#logical"] == 1
    assert by_member["engine/stderr"]["matches"] == 1
    assert by_member["recordings"]["matches"] == 0 and by_member["receiver"]["matches"] == 0
    assert doc["total_matches"] == report.total_matches > 0
    assert doc["partial"] is False and doc["absent_at_m0"] and doc["dispositions"]
    text = json.dumps(doc)
    for _name, value in canary.items():
        assert value not in text
    assert token not in text


def test_full_scan_refuses_incomplete_coverage(
    tmp_path: Path, directory: DataDirectory, canary: CanaryEnvironment
) -> None:
    sinks = _sinks(tmp_path, directory)
    before = sinks.snapshot()
    with pytest.raises(ValueError, match="coverage_incomplete: stream, container_log"):
        sinks.scan(before, CanarySet.for_run(canary))
    partial = sinks.scan(before, CanarySet.for_run(canary), partial=True)
    assert partial.as_dict()["missing_kinds"] == ["stream", "container_log"]
    host = SinkSet([], [BytesSink("s", "stream", b""), BytesSink("c", "container_log", b"")])
    host_report = host.scan(sinks.snapshot(), CanarySet.for_run(canary), partial=True)
    assert coverage_gaps([partial.as_dict(), host_report.as_dict()]) == ()


def test_env_style_files_are_listed_never_opened(
    tmp_path: Path, directory: DataDirectory, canary: CanaryEnvironment
) -> None:
    sinks = _sinks(tmp_path, directory)
    before = sinks.snapshot()
    (tmp_path / "staging" / "service.env").write_text("never read")
    (tmp_path / "staging" / "link").symlink_to(tmp_path / "staging" / "service.env")
    listing = sinks.snapshot().listings["staging"]
    assert listing["service.env"].kind == "sensitive" and listing["service.env"].sha256 is None
    assert listing["link"].kind == "symlink"
    report = sinks.with_streams(
        [BytesSink("s", "stream", b""), BytesSink("c", "container_log", b"")]
    ).scan(before, CanarySet.for_run(canary))
    staging = next(m for m in report.members if m.name == "staging")
    assert staging.unopened == ("link", "service.env") and staging.files == ()


def test_counting_across_chunk_boundaries(canary: CanaryEnvironment) -> None:
    canaries = CanarySet([canary.value("MARTES_MP_KEY")])
    value = canary.value("MARTES_MP_KEY").encode()
    data = b"a" * 10 + value + b"b" + value
    for cut in range(len(data)):
        assert canaries.count_chunks([data[:cut], data[cut:]]) == 2
    assert canaries.count_bytes(b"nothing here") == 0
    assert "CANARY" not in repr(canaries)


def test_container_entry_point_snapshot_and_scan(
    tmp_path: Path, canary_env: CanaryEnvironment
) -> None:
    received = tmp_path / "received"
    received.mkdir()
    member = f"receiver=receiver={received}"
    assert (
        sinks_main(["snapshot", "--member", member, "--out", str(tmp_path / "out/before.json")])
        == 0
    )
    (received / "spans.jsonl").write_text(canary_env.value("LOGFIRE_API_KEY"))
    assert (
        sinks_main(
            [
                "scan",
                "--member",
                member,
                "--before",
                str(tmp_path / "out/before.json"),
                "--out",
                str(tmp_path / "out/report.json"),
            ]
        )
        == 0
    )
    doc = json.loads((tmp_path / "out" / "report.json").read_text())
    assert doc["members"][0]["files"] == [{"path": "spans.jsonl", "count": 1}]
    assert doc["partial"] is True
    assert canary_env.value("LOGFIRE_API_KEY") not in json.dumps(doc)
