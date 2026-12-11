"""The harness's generated base site layer and its handling of a pin breach (fixL1; H-3).

Offline: a ``RecordingRunner`` answers every docker command; nothing is executed. The base layer's
one model-list read is the real ``prog_site_tags`` command line; its reply is a ``site_tags``
result line written by the product's own emitter.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
from typing import Any

import pytest
from cases_selftest_support import RecordingRunner

from martes.obs import emit_result
from proving.cases.authorise import LIVE_STEP_ENV, authorise
from proving.cases.catalog import case
from proving.cases.harness import (
    BREACH_REASON,
    EVIDENCE_ENV,
    NOT_SENT,
    PINS_ENV,
    STOPPED_REASON,
    LiveHarness,
)
from proving.cases.outcome import CaseOutcome
from proving.cases.site import (
    CONTAINER_DATA_DIR,
    PLAN_ROLE_TAGS,
    SITE_ENV,
    bootstrap_of,
    fill_base,
    loads,
    write_layer,
)

ENGINE_ID = "sha256:" + "a" * 64
RUNNER_ID = "sha256:" + "b" * 64
QDRANT_ID = "sha256:" + "c" * 64
OTHER_ID = "sha256:" + "e" * 64
DIGEST = "2" * 64
EMBED_TAG = PLAN_ROLE_TAGS["embedding"]


@pytest.fixture
def recording_runner() -> RecordingRunner:
    return RecordingRunner(
        image_ids={
            "martes-engine:m0": ENGINE_ID,
            "martes-test-runner:m0": RUNNER_ID,
            "martes-qdrant:m0": QDRANT_ID,
        }
    )


@pytest.fixture
def host_env(tmp_path: Path) -> dict[str, str]:
    pins = tmp_path / "pins.json"
    pins.write_text(
        json.dumps({"engine": ENGINE_ID, "test_runner": RUNNER_ID, "qdrant": QDRANT_ID})
    )
    return {
        LIVE_STEP_ENV: "S-15",
        PINS_ENV: str(pins),
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
    }


def _line(command: str, **fields: Any) -> bytes:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        emit_result(command, fields)
    return buffer.getvalue().encode()


def _answer_tags(runner: RecordingRunner, **fields: Any) -> None:
    line = _line("site_tags", **fields)
    runner.answer(lambda a: "logs" in a and any("site-tags" in x for x in a), 0, line)


def _open(spec_id: str, env: dict[str, str], runner: RecordingRunner, tmp_path: Path) -> Any:
    spec = case(spec_id)
    return LiveHarness.open(
        spec, authorise(spec, env), runner=runner, environ=env, staging_root=tmp_path
    )


def test_fill_base_sets_only_what_is_missing() -> None:
    doc, filled = fill_base({"deployment": {"data_dir": "/elsewhere"}, "models": {}})
    assert doc["deployment"] == {"data_dir": "/elsewhere", "profile": "container"}
    assert "deployment.data_dir" not in filled and "deployment.profile" in filled
    assert {role: doc["models"][role]["tag"] for role in PLAN_ROLE_TAGS} == dict(PLAN_ROLE_TAGS)
    assert "classifier" not in doc["models"]
    assert "embedding" not in bootstrap_of(doc)["models"]


def test_the_base_site_is_generated_with_the_digest_the_daemon_lists(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    _answer_tags(
        recording_runner,
        status=200,
        listed=3,
        embedding_tag=EMBED_TAG,
        embedding_present=True,
        embedding_digest=DIGEST,
        embedding_remote=False,
    )
    with _open("PT-0", host_env, recording_runner, tmp_path) as h:
        base = h.base_site()
        layer = loads(h.layer("t", {"log_level": "debug"}).read_text())
        record_path = h.session.record_path()
        staging = h.staging
    assert base["deployment"] == {"profile": "container", "data_dir": CONTAINER_DATA_DIR}
    assert base["models"]["embedding"] == {"tag": EMBED_TAG, "digest": f"sha256:{DIGEST}"}
    assert base["models"]["martes"]["tag"] == "deepseek-v4.1-flash:cloud"
    assert layer["models"] == base["models"] and layer["log_level"] == "debug"
    bootstrap = loads((staging / "layers" / "site-bootstrap.toml").read_text())
    assert "embedding" not in bootstrap["models"]
    assert loads((staging / "layers" / "site-base.toml").read_text()) == base
    runs = [a for a, _e in recording_runner.commands() if "run" in a and "--name" in a]
    assert len(runs) == 1  # one model-list read per run, however many layers
    argv = runs[0]
    assert argv[-3:] == ("--run-id", argv[-2], f"embedding={EMBED_TAG}")
    assert argv[0] == "docker" and all(a[0] == "docker" for a, _e in recording_runner.calls)
    site = json.loads(record_path.read_text())["observations"]["site-base"]
    assert site["source"] == "generated"
    assert "models.embedding.digest" in site["filled"]
    assert site["observed_digests"] == {"embedding": DIGEST}
    assert site["model_list_read"]["made"] is True and site["model_list_read"]["status"] == 200


def _reads(runner: RecordingRunner) -> int:
    return sum(1 for a, _e in runner.commands() if "run" in a and any("site-tags" in x for x in a))


def test_the_model_list_is_read_once_per_session_and_reused_by_later_cases(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    """fixL2 (i): N3's six cases and PT-0 in one session made six reads before PT-0's first leg.
    Now the first harness reads; every later one reuses the layer and records whose read it was."""
    _answer_tags(
        recording_runner,
        status=200,
        listed=3,
        embedding_tag=EMBED_TAG,
        embedding_present=True,
        embedding_digest=DIGEST,
        embedding_remote=False,
    )
    bases, records, runs = [], [], []
    for case_id in ("N3-1", "N3-2", "PT-0"):
        with _open(case_id, host_env, recording_runner, tmp_path) as h:
            bases.append(h.base_site())
            h.layer("t", {})
            records.append(h.session.record_path())
            runs.append(h.run_id)
    assert _reads(recording_runner) == 1
    assert bases[0] == bases[1] == bases[2]
    sites = [json.loads(p.read_text())["observations"]["site-base"] for p in records]
    assert [s["reused"] for s in sites] == [False, True, True]
    assert {s["read_by_run"] for s in sites} == {runs[0]}
    assert sites[2]["model_list_read"]["status"] == 200


def test_a_failed_model_list_read_is_not_reused(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    _answer_tags(recording_runner, status=503, listed=0)
    for case_id in ("N3-1", "PT-0"):
        with _open(case_id, host_env, recording_runner, tmp_path) as h:
            h.base_site()
    assert _reads(recording_runner) == 2


@pytest.mark.parametrize(
    "fields",
    [
        {"embedding_present": False},
        {"embedding_present": True, "embedding_digest": DIGEST, "embedding_remote": True},
        {"error_type": "DependencyUnavailable", "reason_code": "daemon_read_failed"},
        {},
    ],
)
def test_no_digest_is_filled_unless_listed_local_and_hex(
    host_env: dict[str, str],
    tmp_path: Path,
    recording_runner: RecordingRunner,
    fields: dict[str, Any],
) -> None:
    if fields:
        _answer_tags(recording_runner, embedding_tag=EMBED_TAG, **fields)
    with _open("PT-0", host_env, recording_runner, tmp_path) as h:
        base = h.base_site()
        record_path = h.session.record_path()
    assert "digest" not in base["models"]["embedding"]
    site = json.loads(record_path.read_text())["observations"]["site-base"]
    assert site["observed_digests"] == {"embedding": None}
    assert "models.embedding.digest" not in site["filled"]


def test_a_supplied_base_keeps_its_own_values(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    supplied = {
        "deployment": {"profile": "container", "data_dir": "/var/lib/martes"},
        "models": {"embedding": {"tag": EMBED_TAG, "digest": "sha256:" + "9" * 64}},
    }
    env = {**host_env, SITE_ENV: str(write_layer(supplied, tmp_path / "supplied.toml"))}
    _answer_tags(
        recording_runner,
        embedding_present=True,
        embedding_digest=DIGEST,
        embedding_remote=False,
    )
    with _open("PT-0", env, recording_runner, tmp_path) as h:
        base = h.base_site()
        record_path = h.session.record_path()
    assert base["models"]["embedding"]["digest"] == "sha256:" + "9" * 64
    site = json.loads(record_path.read_text())["observations"]["site-base"]
    assert site["source"] == "supplied" and site["observed_digests"] == {"embedding": DIGEST}


def test_a_pin_breach_stops_the_session_and_fails_the_case_without_crashing(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    spec = case("N3-1")
    line = _line("pt0_leg", mode="deny", refused=True)

    def breaching_run(argv: tuple[str, ...]) -> bool:
        if "run" in argv and any("-deny-" in a for a in argv):
            recording_runner.image_ids["martes-engine:m0"] = OTHER_ID  # Compose re-tagged it
            return True
        return False

    recording_runner.answer(breaching_run, 0, line)
    recording_runner.answer(lambda a: "logs" in a and any("-deny-" in x for x in a), 0, line)
    with _open("N3-1", host_env, recording_runner, tmp_path) as h:
        site = h.layer("t", {})
        with h.launcher(site=site) as launcher:
            assert h.record_images(launcher, ("engine",)) == {"engine": True}
            first = h.run_program(
                launcher, "prog_pt0", ["deny", "--run-id", h.run_id], label="deny"
            )
            later = h.run_program(
                launcher, "prog_pt0", ["rows", "--run-id", h.run_id], label="rows"
            )
            up = h.execute(launcher, ["up", "-d", "--wait", "qdrant"])
        assert h.stopped
        held = CaseOutcome.judged(spec.case_id, calls=("engine:deny",), failures=())
        outcome = h.conclude(spec, held, image="engine")
        record_path = h.session.record_path()
    assert first.stopped == BREACH_REASON
    assert first.fields("pt0_leg", mode="deny") == {"mode": "deny", "refused": True}
    assert later.stopped == STOPPED_REASON and later.exit_code == NOT_SENT
    assert up.returncode == NOT_SENT
    assert not any("-rows-" in " ".join(a) for a, _e in recording_runner.commands() if "run" in a)
    assert outcome.status == "fails" and BREACH_REASON in outcome.failures
    assert outcome.measures["pin_breach"] == ["engine"]
    record = json.loads(record_path.read_text())
    assert record["results"][0]["credited"] is False
    assert record["stopped"]["reason"] == BREACH_REASON


def test_streams_are_saved_to_the_evidence_directory(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    evidence = tmp_path / "evidence"
    env = {**host_env, EVIDENCE_ENV: str(evidence)}
    with _open("PT-0", env, recording_runner, tmp_path) as h:
        h.layer("t", {})
        run_id = h.run_id
        record_path = h.session.record_path()
    index = json.loads((evidence / "logs" / run_id / "index.json").read_text())
    assert index and all(set(e) == {"name", "bytes", "sha256", "canary_count"} for e in index)
    observed = json.loads(record_path.read_text())["observations"]["evidence-logs"]
    assert observed == {"saved": True, "members": len(index)}
