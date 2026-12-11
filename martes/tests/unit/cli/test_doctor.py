"""``martes doctor`` offline: every check runs through the product's components.

No live call. The only listener is a loopback daemon bound inside the test process to an
ephemeral 127.0.0.1 port; it speaks the daemon's documented wire shapes (``llm_support``,
for tests only). Every ``doctor`` run here takes a test-built ``EgressPolicy``
through ``policy=`` that lists none of the external services, so no request can leave for
Materials Project, an OPTIMADE provider or any other host; ``doctor`` is run live separately
(S-26). Everything the daemon returns is synthetic.

What the tests establish:

* each check's record is the product component's own outcome (store, daemon, roles, calls);
* a check that cannot run says so and why (``not_run``), and is never reported as passed;
* the named errors and exit codes: unreachable daemon, absent tag, absent credential, signed-out
  cloud call (3); locked role, unsafe data directory (6); engine busy (5);
* the classifier line, the leftover-tag report (never a removal), the policy-hash check, the
  export status and the profile banner; credentials never appear; nothing but
  ``martes.result/1`` lines reach stdout.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.server
import importlib.util
import io
import ipaddress
import json
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, replace
from importlib import metadata
from pathlib import Path
from types import ModuleType, TracebackType
from typing import Any

import httpx2
import pytest

from martes.audit import AuditKey, AuditWriter
from martes.cli import CommandSpec, doctor
from martes.cli.compose import effective_egress_policy
from martes.config import ConfigInvalid, ConfigSources, LoadedConfig, load_config
from martes.contracts.publish import Publication
from martes.egress import (
    DependencyRateLimited,
    DependencyUnavailable,
    EgressPolicy,
    EgressPolicyInvalid,
    EgressRefused,
    InfoProbe,
    MaterialsProjectClient,
    OptimadeClient,
    extend_policy,
    load_package_documents,
    load_package_policy,
    policy_from_documents,
)
from martes.egress import transport as egress_transport
from martes.egress.services import MP_SERVICE_ID
from martes.llm import CLASSIFIER_PENDING, ModelUnavailable
from martes.llm import model as llm_model
from martes.obs import new_event_loop, run_scope
from martes.obs.alerts import RunObservation, WindowStore, absent_alerts, alert_rules
from martes.obs.records import format_ts
from martes.obs.schema import validate_result_record
from martes.obs.startup_probe import (
    ARTIFACT_SCHEMA,
    BAND_AT_OR_ABOVE_FLOOR,
    STEP_FAIL,
    STEP_NOT_RUN,
    STEP_PASS,
    StartupProbeSettings,
    write_last,
)
from martes.state import (
    PUBLICATION_COLUMNS,
    VOCABULARY_STATS_COLUMNS,
    Database,
    EngineBusy,
    VocabularyStats,
    acquire_engine_lock,
    ensure_publication_schema,
    prepare_data_directory,
    read_llm_calls,
    write_publication,
    write_vocabulary_stats,
)
from martes.state.publication_schema import DOCUMENT_ORIGIN_COLUMNS

_SUPPORT_PATH = Path(__file__).resolve().parents[1] / "llm" / "llm_support.py"


def _load_support() -> ModuleType:
    spec = importlib.util.spec_from_file_location("doctor_llm_support", _SUPPORT_PATH)
    if spec is None or spec.loader is None:
        raise ImportError("llm_support")
    module = importlib.util.module_from_spec(spec)
    sys.modules["doctor_llm_support"] = module
    spec.loader.exec_module(module)
    return module


support = _load_support()

QUERY_SPEC_ARGS = {
    "material_class": "battery_cathode",
    "hard_filters": [{"kind": "element", "symbol": "Li", "presence": "required"}],
    "preferences": [],
    "fuzzy_defaults": [],
    "mode": "triage",
}
PROFILE_ARGS = {
    "profile_id": "prof.doctor.test",
    "material_class": "battery_cathode",
    "property_ids": ["specific_capacity"],
    "sections": ["abstract"],
}
REMOTE_HOST = "https://ollama.invalid:443"
LEFTOVER = "martes-test-doctorrun1-0123456789abcdef:latest"

Record = dict[str, Any]


# ------------------------------------------------------------------------------ test helpers


@pytest.fixture(autouse=True)
def _clean_registry() -> Iterator[None]:
    with support.clean_registry():
        yield


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(llm_model, "BACKOFF_SECONDS", (0.0, 0.0))


class ThreadedDaemon:
    """A loopback daemon served from its own thread and loop, because ``doctor`` runs its own."""

    def __init__(self, daemon: Any) -> None:
        self.daemon = daemon
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._ready = threading.Event()

    def _serve(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_until_complete(self.daemon.__aenter__())
        self._ready.set()
        self._loop.run_forever()

    def __enter__(self) -> Any:
        self._thread.start()
        if not self._ready.wait(10):
            raise RuntimeError("the loopback daemon did not start")
        return self.daemon

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        time.sleep(0.05)  # let the client's closed connections finish their handlers
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(10)
        self._loop.run_until_complete(self.daemon.__aexit__(None, None, None))
        self._loop.close()


def cloud_entry(name: str, model: str, **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = support.tags_entry(
        name, support.synthetic_digest(name), remote_model=model, remote_host=REMOTE_HOST, **extra
    )
    return entry


def daemon_tags(*, embedding: bool = True, ingestion: bool = True, **extra: Any) -> list[Any]:
    tags = []
    if embedding:
        tags.append(support.tags_entry(support.EMBED_TAG))
    tags.append(cloud_entry(support.MARTES_TAG, "deepseek-v4.1-flash"))
    if ingestion:
        tags.append(cloud_entry(support.REMOTE_TAG, "glm-5.3-flash", **extra))
    return tags


def chat_replies() -> list[Any]:
    return [
        support.tool_reply(support.MARTES_TAG, QUERY_SPEC_ARGS),
        support.tool_reply(support.REMOTE_TAG, PROFILE_ARGS),
    ]


def loopback(**overrides: Any) -> Any:
    options: dict[str, Any] = {"tags": daemon_tags(), "chat_replies": chat_replies()}
    options.update(overrides)
    return support.LoopbackDaemon(**options)


def offline_policy() -> EgressPolicy:
    """The package policy with every service but one removed: no external host is listed."""
    documents = load_package_documents()
    service = documents["zones"]["zones"]["service"]
    service["hosts"] = {"unpaywall": service["hosts"]["unpaywall"]}
    return policy_from_documents(**documents)


def key_file_of(tmp: Path) -> Path:
    """Where a test's audit key file is generated: under ``tmp``, never the user's home."""
    return tmp / "keys" / "audit.key"


def load(tmp: Path, url: str, *, site: str | None = None, **env: str) -> LoadedConfig:
    text = site if site is not None else support.site_text(data_dir=tmp / "data")
    if "[audit]" not in text:  # the audit key file: generated on first use, outside the data dir
        text += f'\n[audit]\nkey_file = "{key_file_of(tmp)}"\n'
    site_path = tmp / "site" / "site.toml"
    site_path.parent.mkdir(parents=True, exist_ok=True)
    site_path.write_text(text, encoding="utf-8")
    environ = {"MARTES_OLLAMA_URL": url, **env}
    return load_config(
        ConfigSources(
            site_path=site_path, scientist_path=tmp / "home" / "scientist.toml", environ=environ
        )
    )


@dataclass
class Outcome:
    code: int
    stdout: str
    records: list[Record]

    def checks(self, name: str) -> list[dict[str, Any]]:
        return [
            r["fields"]
            for r in self.records
            if r["fields"].get("record") == "check" and r["fields"].get("check") == name
        ]

    def check(self, name: str, **match: Any) -> dict[str, Any]:
        found = [c for c in self.checks(name) if all(c.get(k) == v for k, v in match.items())]
        assert len(found) == 1, (name, match, self.checks(name))
        return found[0]

    def lines(self, record: str, **match: Any) -> list[dict[str, Any]]:
        return [
            r["fields"]
            for r in self.records
            if r["fields"].get("record") == record
            and all(r["fields"].get(k) == v for k, v in match.items())
        ]

    def line(self, record: str, **match: Any) -> dict[str, Any]:
        found = self.lines(record, **match)
        assert len(found) == 1, (record, match, found)
        return found[0]


def capture(function: Any, *args: Any) -> Outcome:
    """Run ``function`` and parse every stdout line as a validated ``martes.result/1`` record."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = function(*args)
    text = buffer.getvalue()
    records = [json.loads(line) for line in text.splitlines() if line]
    for record in records:
        assert validate_result_record(record) == [], record
        assert record["command"] == "doctor"
    return Outcome(code if isinstance(code, int) else 0, text, records)


def run_doctor(config: LoadedConfig, policy: EgressPolicy | None = None) -> Outcome:
    return capture(doctor._run, config, offline_policy() if policy is None else policy)


def unused_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def calls(tmp: Path) -> list[Any]:
    database = Database.open(prepare_data_directory(tmp / "data"))
    try:
        return list(read_llm_calls(database))
    finally:
        database.close()


# ------------------------------------------------------------------------- the working daemon


@pytest.fixture(scope="module")
def working(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Outcome, Any, Path]]:
    tmp = tmp_path_factory.mktemp("doctor_working")
    with support.clean_registry(), ThreadedDaemon(loopback()) as daemon:
        config = load(tmp, daemon.url)
        outcome = run_doctor(config)
    yield outcome, daemon, tmp


def test_doctor_checks_the_daemon_through_the_client(working: tuple[Outcome, Any, Path]) -> None:
    outcome, daemon, _ = working
    daemon_check = outcome.check("daemon", status="ok")
    assert daemon_check["resolved_address"] == "127.0.0.1"
    assert daemon_check["endpoint_host"] == "127.0.0.1"
    assert daemon_check["endpoint_port"] == daemon.port
    assert daemon_check["daemon_version"] == "0.0.0"
    assert daemon_check["expected_version"] == "0.0.0"
    assert daemon_check["version_changed"] is False
    listen = outcome.check("daemon_listen", status="ok")
    assert listen["loopback_only"] is True
    assert listen["listener_count"] >= 1


def test_doctor_reports_each_role_tag_remote_fields_and_digest(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, _, _ = working
    martes = outcome.check("role", role="martes")
    assert martes["status"] == "ok" and martes["listed"] is True
    assert martes["tag"] == support.MARTES_TAG
    assert martes["remote_model"] == "deepseek-v4.1-flash"
    assert martes["remote_host"] == REMOTE_HOST
    assert martes["digest"] == support.synthetic_digest(support.MARTES_TAG)
    embedding = outcome.check("role", role="embedding")
    assert embedding["status"] == "ok" and embedding["locality"] == "local"
    assert embedding["remote_model"] is None and embedding["remote_host"] is None
    assert embedding["digest"] == embedding["digest_pin"] == support.EMBED_DIGEST
    assert {c["role"] for c in outcome.checks("role")} == {
        "martes",
        "helpers",
        "ingestion",
        "embedding",
    }


def test_doctor_classifier_line_is_the_pinned_text_and_no_layer_2_is_claimed(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, _, _ = working
    classifier = outcome.line("role", role="classifier")
    assert classifier["role_state"] == CLASSIFIER_PENDING
    assert classifier["role_state"] == "not configured — pending user decision"
    assert classifier["tag"] is None and "status" not in classifier
    assert not any(c["role"] == "classifier" for c in outcome.checks("role"))
    lowered = outcome.stdout.lower()
    assert "layer 2" not in lowered and "layer_2" not in lowered and "active" not in lowered


def test_doctor_makes_one_minimal_call_per_cloud_model_and_no_other_model_call(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, daemon, tmp = working
    martes = outcome.check("role_call", role="martes")
    assert martes["status"] == "ok"
    assert martes["prompt_id"] == "martes.prompt.query_spec"
    assert martes["fixture_id"] == "contracts.query_spec.01"
    assert martes["payload_class"] == "fixture" and martes["requests"] == 1
    ingestion = outcome.check("role_call", role="ingestion")
    assert ingestion["status"] == "ok" and ingestion["fixture_id"].startswith("contracts.")
    helpers = outcome.check("role_call", role="helpers")
    assert helpers["status"] == "not_run" and helpers["reason_code"] == "no_probe_for_role"
    assert helpers["shares_tag_with"] == "martes"
    paths = [(r.method, r.path) for r in daemon.requests]
    assert paths.count(("POST", "/v1/chat/completions")) == 2
    assert not [p for m, p in paths if p == "/api/embed" or m not in {"GET", "POST"}]
    rows = calls(tmp)
    assert [(r.role, r.model_tag, r.status) for r in rows] == [
        ("martes", support.MARTES_TAG, "ok"),
        ("ingestion", support.REMOTE_TAG, "ok"),
    ]


def test_doctor_a_removed_materials_project_key_is_a_named_error_with_no_call(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, _, _ = working
    mp = outcome.check("materials_project")
    assert mp["status"] == "failed" and mp["credential_present"] is False
    assert mp["error_type"] == "DependencyAuthFailed"
    assert mp["service"] == "materials-project" and mp["reason_code"] == "credential_absent"
    assert mp["exit_code"] == 3 and mp["monitoring_class"] == "operational_alert"
    optimade = outcome.check("optimade")
    assert optimade["status"] == "not_run" and optimade["reason_code"] == "no_provider_listed"


def test_doctor_exit_code_is_the_first_failed_check_and_the_summary_counts(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, _, _ = working
    assert outcome.code == 3
    summary = outcome.line("summary")
    assert summary["exit_code"] == 3 and summary["outcome"] == "failed"
    statuses = [r["fields"].get("status") for r in outcome.records if "status" in r["fields"]]
    assert summary["checks_ok"] == statuses.count("ok")
    assert summary["checks_failed"] == statuses.count("failed") == 1
    assert summary["checks_not_run"] == statuses.count("not_run")
    assert outcome.records[-1]["fields"]["record"] == "summary"


def test_doctor_generates_the_audit_key_file_owner_only_outside_the_data_dir(
    working: tuple[Outcome, Any, Path],
) -> None:
    _, _, tmp = working
    key_file = key_file_of(tmp)
    assert key_file.is_file() and (key_file.stat().st_mode & 0o777) == 0o600
    assert not (tmp / "data" / "keys").exists() and key_file.parent != tmp / "data"
    assert key_file.read_text(encoding="ascii").strip() not in working[0].stdout


@pytest.mark.parametrize(
    ("content", "reason"),
    [("not a key\n", "key_file_malformed"), ("ab" * 32 + "\n", "key_file_mode_unsafe")],
)
def test_doctor_store_fails_closed_on_an_unusable_key_file(
    tmp_path: Path, content: str, reason: str
) -> None:
    key_file = key_file_of(tmp_path)
    key_file.parent.mkdir()
    key_file.write_text(content, encoding="ascii")
    key_file.chmod(0o644 if reason == "key_file_mode_unsafe" else 0o600)
    with support.clean_registry():
        outcome = run_doctor(load(tmp_path, f"http://127.0.0.1:{unused_port()}"))
    store = outcome.check("store", status="failed")
    assert store["reason_code"] == reason and store["exit_code"] == 6
    assert key_file.read_text(encoding="ascii") == content  # never replaced
    assert content.strip() not in outcome.stdout


def test_doctor_store_check_and_engine_lock_release(working: tuple[Outcome, Any, Path]) -> None:
    outcome, _, tmp = working
    store = outcome.check("store", status="ok")
    assert store["store_kind"] == "sqlite_wal" and store["audit_chain_verified"] is True
    assert store["audit_rows"] == 0 and store["engine_lock"] == "held"
    held = acquire_engine_lock(prepare_data_directory(tmp / "data"))
    held.release()


def test_doctor_prints_versions_banner_policy_log_locations_and_export(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, _, tmp = working
    versions = outcome.line("versions")
    assert versions["version_martes"] == metadata.version("martes")
    assert versions["version_pydantic_ai"] == metadata.version("pydantic-ai-slim")
    assert versions["version_pydantic_ai_harness"] == metadata.version("pydantic-ai-harness")
    assert versions["distributions_missing"] == 0
    assert outcome.line("banner")["profile"] == "bare_host"
    assert "development only" in outcome.line("banner")["banner"]
    policy = outcome.check("policy_hash", status="ok")
    assert policy["effective_policy_hash"] == policy["package_policy_hash"]
    assert policy["policy_hash_matches_package"] is True
    sink = outcome.line("log_sink")
    assert sink["engine_log_sink"] == "file" and sink["read"] is False
    assert sink["engine_log_file"].startswith(str(tmp / "data"))
    containers = {r["container"] for r in outcome.lines("log_location")}
    assert {"engine", "qdrant", "ollama_daemon"} <= containers
    assert all(r["read"] is False for r in outcome.lines("log_location"))
    assert outcome.line("export")["export_status"] == "off"


def test_doctor_leftover_tags_none_when_the_daemon_lists_none(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, _, _ = working
    leftover = outcome.line("leftover_tags")
    assert leftover["leftover_count"] == 0 and leftover["removed"] == 0


# ---------------------------------------------------------------------------- failure paths


def test_doctor_an_unreachable_daemon_is_dependency_unavailable_exit_3(tmp_path: Path) -> None:
    config = load(tmp_path, f"http://127.0.0.1:{unused_port()}")
    outcome = run_doctor(config)
    daemon = outcome.check("daemon")
    assert daemon["status"] == "failed" and daemon["error_type"] == "DependencyUnavailable"
    assert daemon["exit_code"] == 3
    for dependent in ("daemon_listen", "role", "role_call"):
        skipped = outcome.check(dependent)
        assert skipped["status"] == "not_run" and skipped["reason_code"] == "daemon_unavailable"
    assert outcome.lines("check", check="role", status="ok") == []
    assert outcome.check("store", status="ok")["audit_chain_verified"] is True
    assert outcome.check("materials_project")["status"] == "failed"  # independent of the daemon
    assert outcome.code == 3 and outcome.line("summary")["exit_code"] == 3


def test_doctor_an_absent_embedding_tag_is_model_unavailable_exit_3(tmp_path: Path) -> None:
    with ThreadedDaemon(loopback(tags=daemon_tags(embedding=False))) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url))
    failed = outcome.check("role")  # FU-M0-63: the failure is on the role row, not on ``daemon``
    assert failed["status"] == "failed" and failed["error_type"] == "ModelUnavailable"
    assert failed["reason_code"] == "tag_absent" and failed["error_role"] == "embedding"
    assert failed["exit_code"] == 3
    assert outcome.check("daemon")["status"] == "not_run"
    assert [r.path for r in daemon.requests if r.method == "POST"] == []
    assert outcome.code == 3


def test_doctor_an_absent_cloud_tag_is_model_unavailable_and_its_call_does_not_run(
    tmp_path: Path,
) -> None:
    replies = [support.tool_reply(support.MARTES_TAG, QUERY_SPEC_ARGS)]
    with ThreadedDaemon(loopback(tags=daemon_tags(ingestion=False), chat_replies=replies)) as d:
        outcome = run_doctor(load(tmp_path, d.url))
    role = outcome.check("role", role="ingestion")
    assert role["status"] == "failed" and role["error_type"] == "ModelUnavailable"
    assert role["reason_code"] == "tag_absent" and role["exit_code"] == 3
    assert role["listed"] is False
    skipped = outcome.check("role_call", role="ingestion")
    assert skipped["status"] == "not_run" and skipped["reason_code"] == "role_tag_unusable"
    assert outcome.check("role_call", role="martes")["status"] == "ok"
    assert outcome.code == 3


def test_doctor_a_wrong_embedding_digest_is_a_locked_role_exit_6(tmp_path: Path) -> None:
    wrong = support.synthetic_digest("not the pinned digest")
    tags = daemon_tags()
    tags[0] = support.tags_entry(support.EMBED_TAG, wrong)
    with ThreadedDaemon(loopback(tags=tags)) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url))
    failed = outcome.check("daemon")
    assert failed["error_type"] == "ConfigLocked" and failed["reason_code"] == "digest_mismatch"
    assert failed["setting"] == "models.embedding" and failed["exit_code"] == 6
    assert outcome.code == 6


def test_doctor_a_signed_out_cloud_call_is_dependency_auth_failed_exit_3(tmp_path: Path) -> None:
    replies = [support.error_reply(401), support.tool_reply(support.REMOTE_TAG, PROFILE_ARGS)]
    with ThreadedDaemon(loopback(chat_replies=replies)) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url))
    martes = outcome.check("role_call", role="martes")
    assert martes["status"] == "failed" and martes["error_type"] == "DependencyAuthFailed"
    assert martes["service"] == "ollama-cloud" and martes["exit_code"] == 3
    assert outcome.check("role_call", role="ingestion")["status"] == "ok"
    assert outcome.code == 3
    assert [r.status for r in calls(tmp_path)] == ["failed", "ok"]


def test_doctor_reports_leftover_test_tags_and_removes_nothing(tmp_path: Path) -> None:
    tags = daemon_tags()
    tags.append(support.tags_entry(LEFTOVER))
    tags.append(support.tags_entry("martes-test-not-a-hex-tag:latest"))
    with ThreadedDaemon(loopback(tags=tags)) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url))
    leftover = outcome.line("leftover_tags")
    assert leftover["leftover_count"] == 1 and leftover["leftover_names"] == LEFTOVER
    assert leftover["action"] == "report_only" and leftover["removed"] == 0
    assert leftover["source"] == "daemon_model_list"
    methods = {(r.method, r.path) for r in daemon.requests}
    assert methods <= {
        ("GET", "/api/version"),
        ("GET", "/api/tags"),
        ("POST", "/v1/chat/completions"),
    }


def test_doctor_text_from_the_daemon_cannot_break_the_result_channel(tmp_path: Path) -> None:
    tags = daemon_tags()
    tags[1] = cloud_entry(support.MARTES_TAG, "deepseek-v4.1-flash")
    tags[1]["remote_host"] = "https://ollama.invalid\nsecond-line\x00" + "x" * 5000
    with ThreadedDaemon(loopback(tags=tags)) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url))
    martes = outcome.check("role", role="martes")
    assert martes["status"] == "ok" and "\n" not in martes["remote_host"]
    assert martes["remote_host"].startswith("https://ollama.invalid?second-line?")
    assert len(martes["remote_host"]) <= 240


def test_doctor_a_busy_engine_is_exit_5_and_nothing_is_contacted(tmp_path: Path) -> None:
    with ThreadedDaemon(loopback()) as daemon:
        config = load(tmp_path, daemon.url)
        held = acquire_engine_lock(prepare_data_directory(tmp_path / "data"))
        try:
            outcome = run_doctor(config)
        finally:
            held.release()
        assert daemon.requests == []
    store = outcome.check("store")
    assert store["status"] == "failed" and store["error_type"] == EngineBusy.__name__
    assert store["exit_code"] == 5 and store["monitoring_class"] == "contention"
    for dependent in ("daemon", "role_call", "materials_project", "optimade"):
        assert outcome.check(dependent)["reason_code"] == "store_unavailable"
    assert outcome.code == 5


def test_doctor_an_unsafe_data_directory_is_refused_exit_6(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir(mode=0o755)
    data.chmod(0o755)
    outcome = run_doctor(load(tmp_path, "http://127.0.0.1:9"))
    store = outcome.check("store")
    assert store["status"] == "failed" and store["error_type"] == "DataDirectoryUnsafe"
    assert store["reason_code"] == "data_dir_mode" and store["exit_code"] == 6
    assert outcome.code == 6
    assert (data.stat().st_mode & 0o777) == 0o755  # a wrong directory is refused, not repaired


def test_doctor_a_key_that_cannot_reach_its_service_fails_and_is_never_printed(
    tmp_path: Path,
) -> None:
    key = "doctor-mp-" + support.synthetic_key()
    token = "doctor-export-" + support.synthetic_key()
    config = load(
        tmp_path,
        f"http://127.0.0.1:{unused_port()}",
        MARTES_MP_KEY=key,
        LOGFIRE_TOKEN=token,
    )
    outcome = run_doctor(config)
    mp = outcome.check("materials_project")
    # The test policy lists no Materials Project host: the egress layer refuses before a byte
    # could leave, so nothing is contacted. The credential was present and is not echoed.
    assert mp["status"] == "failed" and mp["credential_present"] is True
    assert (
        mp["error_type"] == "EgressPolicyInvalid" and mp["reason_code"] == "service_not_in_policy"
    )
    audit_key = key_file_of(tmp_path).read_text(encoding="ascii").strip()  # generated by doctor
    for secret in (key, token, audit_key):
        assert secret not in outcome.stdout
    assert outcome.line("export")["export_status"] == "unverified"


# ---------------------------------------------------------------- report lines on their own


def _only(function: Any, config: LoadedConfig, *args: Any) -> Outcome:
    def call() -> int:
        report = doctor._Report()
        with run_scope("doctoronly1"):
            function(report, config, *args)
        return 0

    return capture(call)


def test_doctor_export_status_is_off_for_absent_empty_and_sentinel_tokens(tmp_path: Path) -> None:
    for index, token in enumerate((None, "   ", "placeholder-not-a-real-key")):
        env = {} if token is None else {"LOGFIRE_TOKEN": token}
        config = load(tmp_path / f"t{index}", "http://127.0.0.1:11434", **env)
        export = _only(doctor._export_status, config).line("export")
        assert export["export_status"] == "off"
        assert export["export_state"] in {"absent", "empty", "sentinel"}
        assert "export_probe" not in export


def test_doctor_export_with_a_token_is_unverified_never_sent(tmp_path: Path) -> None:
    config = load(tmp_path, "http://127.0.0.1:11434", LOGFIRE_TOKEN="doctor-" + "x" * 40)
    export = _only(doctor._export_status, config).line("export")
    assert export["export_status"] == "unverified" and export["export_state"] == "present"
    assert export["export_probe"] == "not_run"
    assert export["reason_code"] == "exporter_not_configured_by_cli"
    assert export["export_status"] not in {"sent", "failing"}


def _site_extended(tmp_path: Path) -> LoadedConfig:
    site = support.site_text(
        data_dir=tmp_path / "data", extra='[egress]\nrefused_addresses = ["8.8.8.0/24"]\n'
    )
    return load(tmp_path, "http://127.0.0.1:11434", site=site)


def test_doctor_a_site_extended_policy_hash_passes_with_both_hashes(tmp_path: Path) -> None:
    # The package part must match; a site addition may extend it.
    config = _site_extended(tmp_path)
    assert config.snapshot.policy_hash != config.snapshot.package_policy_hash
    check = _only(doctor._policy_hash, config).check("policy_hash", status="ok")
    assert check["effective_policy_hash"] == config.snapshot.policy_hash
    assert check["package_policy_hash"] == config.snapshot.package_policy_hash
    assert check["policy_hash_matches_package"] is False
    assert check["site_extended"] is True
    assert check["site_extended_members"] == "egress.refused_addresses"
    assert check["site_added_count"] == 1


def test_doctor_without_a_site_addition_the_hashes_are_equal(tmp_path: Path) -> None:
    config = load(tmp_path, "http://127.0.0.1:11434")
    check = _only(doctor._policy_hash, config).check("policy_hash", status="ok")
    assert check["policy_hash_matches_package"] is True and check["site_extended"] is False


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"policy_digests": {"zones": "0" * 64}}, "policy_files_not_package"),
        ({"package_policy_hash": "0" * 64}, "package_policy_hash_mismatch"),
        ({"policy_hash": "0" * 64}, "policy_hash_not_package_plus_site"),
        ({"site_additions": {}}, "policy_hash_not_package_plus_site"),
    ],
)
def test_doctor_a_hash_that_is_not_package_plus_site_fails_exit_6(
    tmp_path: Path, change: dict[str, Any], reason: str
) -> None:
    config = _site_extended(tmp_path)
    if "policy_digests" in change:
        change = {"policy_digests": {**config.snapshot.policy_digests, **change["policy_digests"]}}
    tampered = replace(config, snapshot=replace(config.snapshot, **change))
    check = _only(doctor._policy_hash, tampered).check("policy_hash")
    assert check["status"] == "failed" and check["error_type"] == "ConfigLocked"
    assert check["reason_code"] == reason and check["exit_code"] == 6


@pytest.mark.parametrize(
    "change",
    [{"policy_hash": "0" * 64}, {"site_additions": {}}, {"package_policy_hash": "0" * 64}],
)
def test_doctor_full_run_exits_6_on_a_hash_difference_not_explained_by_site_additions(
    tmp_path: Path, change: dict[str, Any]
) -> None:
    # V14-06: a difference that validated site additions do not explain fails doctor with 6,
    # ahead of every later check (here the daemon is unreachable, which alone would be 3).
    site = support.site_text(
        data_dir=tmp_path / "data", extra='[egress]\nrefused_addresses = ["8.8.8.0/24"]\n'
    )
    config = load(tmp_path, f"http://127.0.0.1:{unused_port()}", site=site)
    outcome = run_doctor(replace(config, snapshot=replace(config.snapshot, **change)))
    check = outcome.check("policy_hash")
    assert check["status"] == "failed" and check["exit_code"] == 6
    assert check["policy_hash_matches_package"] is False
    assert check["site_extended"] is ("site_additions" not in change)
    assert outcome.code == 6 and outcome.line("summary")["exit_code"] == 6


def test_doctor_full_run_a_legitimate_site_extension_does_not_exit_6(tmp_path: Path) -> None:
    site = support.site_text(
        data_dir=tmp_path / "data", extra='[egress]\nrefused_addresses = ["8.8.8.0/24"]\n'
    )
    config = load(tmp_path, f"http://127.0.0.1:{unused_port()}", site=site)
    # The offline policy (no external service) extended the way cli.compose extends it.
    outcome = run_doctor(config, extend_policy(offline_policy(), refused_networks=("8.8.8.0/24",)))
    check = outcome.check("policy_hash", status="ok")
    assert outcome.check("egress_policy", status="ok")["refused_ranges_missing"] == 0
    assert check["policy_hash_matches_package"] is False and check["site_extended"] is True
    assert outcome.code == 3  # only the unreachable daemon fails, never the policy hash


def test_doctor_default_policy_hash_fields_for_the_first_live_test(tmp_path: Path) -> None:
    check = _only(doctor._policy_hash, load(tmp_path, "http://127.0.0.1:11434")).check(
        "policy_hash", status="ok"
    )
    assert check["policy_hash_matches_package"] is True
    assert check["site_extended"] is False
    assert check["site_added_count"] == 0 and check["site_unapplied_additions"] == 0


def test_doctor_counts_site_blocklist_hosts_as_applied(tmp_path: Path) -> None:
    # The M0 gap is closed (S-91: the `web`/`acquire` zones enforce the
    # blocklist), so doctor names the member as extended, shows the applied count under
    # site_added_count, and the unapplied fields stay in shape and read zero.
    site = support.site_text(
        data_dir=tmp_path / "data", extra='[egress]\nblocklist = ["blocked.example.org"]\n'
    )
    config = load(tmp_path, "http://127.0.0.1:11434", site=site)
    check = _only(doctor._policy_hash, config).check("policy_hash", status="ok")
    assert check["site_extended"] is True and check["site_extended_members"] == "egress.blocklist"
    assert check["site_added_count"] == 1
    assert check["site_unapplied_additions"] == 0
    assert check["site_unapplied_members"] == ""
    egress = _only(doctor._egress_policy, config, effective_egress_policy(config)).check(
        "egress_policy", status="ok"
    )
    assert egress["site_unapplied_additions"] == 0
    assert "blocked.example.org" not in json.dumps(check) + json.dumps(egress)


def test_doctor_egress_policy_holds_the_site_added_range(tmp_path: Path) -> None:
    config = _site_extended(tmp_path)
    check = _only(doctor._egress_policy, config, effective_egress_policy(config)).check(
        "egress_policy", status="ok"
    )
    assert check["site_added_refused_ranges"] == 1 and check["refused_ranges_missing"] == 0


def test_doctor_a_policy_without_the_site_added_range_fails_exit_6(tmp_path: Path) -> None:
    config = _site_extended(tmp_path)
    check = _only(doctor._egress_policy, config, load_package_policy()).check("egress_policy")
    assert check["status"] == "failed" and check["reason_code"] == "site_extension_not_enforced"
    assert check["refused_ranges_missing"] == 1 and check["exit_code"] == 6


def test_doctor_container_profile_banner_and_stdout_sink(tmp_path: Path) -> None:
    site = support.site_text(data_dir=tmp_path / "data", profile="container")
    config = load(tmp_path, "http://host.docker.internal:11434", site=site)
    banner = _only(doctor._banner, config).line("banner")
    assert banner["profile"] == "container" and "supported path" in banner["banner"]
    sink = _only(doctor._log_locations, config).line("log_sink")
    assert sink["engine_log_sink"] == "stdout" and "engine_log_file" not in sink


# ------------------------------------------------------------------ units: services, command


def test_doctor_lists_every_policy_optimade_provider_with_a_base_url(tmp_path: Path) -> None:
    policy = load_package_policy()
    providers = doctor._optimade_providers(policy)
    assert providers == ("alexandria", "cod", "oqmd")
    assert set(providers) <= set(doctor._OPTIMADE_BASES)
    database = Database.open(prepare_data_directory(tmp_path / "data"))
    try:
        audit = AuditWriter(database, AuditKey(support.synthetic_key()))

        async def build() -> list[str]:  # construction only: no request is sent
            built = []
            for provider in providers:
                client = OptimadeClient(
                    provider_id=provider,
                    base_url=doctor._OPTIMADE_BASES[provider],
                    policy=policy,
                    audit=audit,
                )
                built.append(client.service_id)
                await client.aclose()
            return built

        assert asyncio.run(build()) == [f"optimade-{p}" for p in providers]
    finally:
        database.close()


def test_doctor_report_exit_code_is_zero_without_a_failure_and_first_failure_otherwise() -> None:
    clean = capture(_report_run, [])
    assert clean.code == 0
    assert clean.line("summary")["outcome"] == "ok"
    mixed = capture(_report_run, [ModelUnavailable("embedding", "tag_absent"), EngineBusy()])
    assert mixed.code == 3
    assert [c["exit_code"] for c in mixed.checks("probe")] == [3, 5]
    assert mixed.line("summary")["checks_failed"] == 2


def _report_run(errors: list[Exception]) -> int:
    report = doctor._Report()
    with run_scope("doctorunit1"):
        report.passed("probe_ok")
        report.skipped("probe_skipped", "structural_reason")
        for error in errors:
            report.failed_with("probe", error)
        return report.summary()


def _vocabulary_publication(publication_id: str) -> Publication:
    return Publication(
        publication_id=publication_id,
        doi="10.1234/example",
        inbox_job_id="inbox:run1:1",
        pdf_sha256=None,
        parse_sha256=None,
        markdown_sha256=None,
        jsonld_sha256=None,
        ontology_version=None,
        graph_iri=None,
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state="staged",
        failed_stage=None,
        reason_code=None,
        staged_at="2026-12-10T00:00:00Z",
        committed_at=None,
    )


def test_doctor_reports_the_vocabulary_stats_the_log_head_and_the_digest(tmp_path: Path) -> None:
    """T31: the four persisted numbers are read, with the log head and the re-read digest."""
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    key = AuditKey("doctor-vocabulary-unit-tests-0123456789")
    audit = AuditWriter(database, key)
    publication_id = "pub_" + "a" * 32
    try:
        ensure_publication_schema(database)
        write_publication(database, _vocabulary_publication(publication_id))
        write_vocabulary_stats(database, publication_id, VocabularyStats(7, 2, 1, 3))
        store = doctor._Store(database, audit, key)
        with run_scope(secrets.token_hex(8)):
            digest = audit.append(
                "paper_vocabulary", publication_id=publication_id, term_count=7
            ).row_hash
            mapping_head = audit.append(
                "term_mapping",
                term_id="trm_" + "1" * 32,
                target_kind="class",
                target_ref="class:Cathode",
                relation="exact",
                status="exact_label",
                entry_seq=1,
            ).row_hash
            outcome = capture(doctor._vocabulary_checks, doctor._Report(), store)
        line = outcome.line("vocabulary", vocabulary="recorded")
        assert line["publication_id"] == publication_id
        assert line["vocabulary_term_count"] == 7
        assert line["vocabulary_unmapped_count"] == 2
        assert line["vocabulary_conflicted_count"] == 1
        assert line["vocabulary_append_refused_count"] == 3
        assert line["mapping_log_head"] == mapping_head
        # The digest is the paper_vocabulary row's HMAC row_hash, re-read by key (S1).
        assert line["vocabulary_digest"] == digest
    finally:
        database.close()


def test_doctor_vocabulary_line_is_not_recorded_before_any_publication(tmp_path: Path) -> None:
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    key = AuditKey("doctor-vocabulary-empty-0123456789")
    audit = AuditWriter(database, key)
    try:
        store = doctor._Store(database, audit, key)
        with run_scope(secrets.token_hex(8)):
            outcome = capture(doctor._vocabulary_checks, doctor._Report(), store)
        assert outcome.line("vocabulary")["vocabulary"] == "not_recorded"
    finally:
        database.close()


def _predecessor_publication_ddl(version: int) -> str:
    """The ``publications`` ``CREATE TABLE`` at the v1 (18 columns) or v2 (22) predecessor shape.

    Both predate the four vocabulary-stats columns V2's rebuild added; v1 also predates the four
    document-origin columns. Doctor never migrates, so a data directory from before the rebuild
    keeps this shape and the select that names a later column must be guarded.
    """
    dropped = set(VOCABULARY_STATS_COLUMNS)
    if version == 1:
        dropped |= set(DOCUMENT_ORIGIN_COLUMNS)
    integers = {"value_count", "crop_count", "claim_count", "point_count"}
    definitions = []
    for name in PUBLICATION_COLUMNS:
        if name in dropped:
            continue
        if name == "publication_id":
            definitions.append("publication_id TEXT PRIMARY KEY")
        else:
            definitions.append(f"{name} {'INTEGER' if name in integers else 'TEXT'}")
    return f"CREATE TABLE publications ({', '.join(definitions)})"


def _create_predecessor_publications(database: Database, version: int) -> None:
    with database.transaction() as conn:
        conn.execute(_predecessor_publication_ddl(version))


@pytest.mark.parametrize("version", [1, 2])
def test_doctor_vocabulary_line_is_not_recorded_on_a_predecessor_publications_table(
    tmp_path: Path, version: int
) -> None:
    """V11c red-on-remove: a v1/v2-shaped ``publications`` table must not crash the doctor.

    The existence guard cannot help -- the table is there, only its column set is wrong -- and
    doctor never migrates, so a v1 select on ``publication_origin`` (and a v2 select on
    ``vocabulary_term_count``) used to raise ``sqlite3.OperationalError`` out of
    ``_vocabulary_checks``: exit 70, every later check lost. Remove the shape guard and this
    test raises. A v2 row is written so the read reaches the vocabulary-stats select, not just
    the empty-table shortcut.
    """
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    key = AuditKey("doctor-vocabulary-predecessor-0123456789")
    audit = AuditWriter(database, key)
    publication_id = "pub_" + "b" * 32
    try:
        _create_predecessor_publications(database, version)
        if version == 2:  # v2 carries the 22 selectable columns; a row reaches the stats read
            write_publication(database, _vocabulary_publication(publication_id))
        store = doctor._Store(database, audit, key)
        with run_scope(secrets.token_hex(8)):
            outcome = capture(doctor._vocabulary_checks, doctor._Report(), store)
        assert outcome.line("vocabulary")["vocabulary"] == "not_recorded"
        # Doctor reports; it never migrates. The predecessor shape is left exactly as it was.
        columns = {str(row[1]) for row in database.query("PRAGMA table_info(publications)")}
        assert columns.isdisjoint(VOCABULARY_STATS_COLUMNS)
        if version == 1:
            assert columns.isdisjoint(DOCUMENT_ORIGIN_COLUMNS)
    finally:
        database.close()


def test_doctor_vocabulary_line_is_not_recorded_when_a_row_fails_revalidation(
    tmp_path: Path,
) -> None:
    """FU-M3-87 red-on-remove: a current-shape row the publish contract rejects must not crash.

    ``read_publications`` re-validates every stored row and raises ``ValueError`` when one no
    longer satisfies ``martes.publish/2`` -- a hand-edited or externally-written row (the
    product's writer validates, so it cannot produce one). The V11c guard caught only
    ``sqlite3.OperationalError``; this ``ValueError`` escaped ``_vocabulary_checks`` as exit 70
    and lost every later check. Narrow the guard back and this call raises.
    """
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    key = AuditKey("doctor-vocabulary-revalidation-0123456789")
    audit = AuditWriter(database, key)
    publication_id = "pub_" + "b" * 32
    try:
        ensure_publication_schema(database)
        write_publication(database, _vocabulary_publication(publication_id))
        # A valid MartesIri on a staged row: the table CHECK admits it, the contract does not (a
        # staged row carries no graph). ``write_publication`` would refuse, so plant it directly.
        with database.transaction() as conn:
            conn.execute(
                "UPDATE publications SET graph_iri = ? WHERE publication_id = ?",
                ("https://martes.invalid/graph/" + publication_id, publication_id),
            )
        store = doctor._Store(database, audit, key)
        with run_scope(secrets.token_hex(8)):
            outcome = capture(doctor._vocabulary_checks, doctor._Report(), store)
        assert outcome.line("vocabulary")["vocabulary"] == "not_recorded"
    finally:
        database.close()


def test_doctor_completes_and_keeps_later_checks_on_a_v1_shaped_publications_table(
    tmp_path: Path,
) -> None:
    """V11c: doctor reports ``not_recorded`` and finishes -- no exit 70, later checks intact."""
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    try:
        _create_predecessor_publications(database, 1)
    finally:
        database.close()
    with ThreadedDaemon(loopback()) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url))
    assert outcome.line("vocabulary")["vocabulary"] == "not_recorded"
    # The run reached every line after the vocabulary read: the mismatch did not abort it.
    assert outcome.check("store", status="ok")
    assert outcome.check("daemon", status="ok")
    assert outcome.line("summary")["exit_code"] == outcome.code
    assert outcome.code != 70


def test_doctor_is_registered_by_one_command_spec_line() -> None:
    spec = CommandSpec(("doctor",), doctor.run)
    assert spec.result_name == doctor.COMMAND == "doctor"
    assert spec.takes_arguments is False


def test_doctor_is_registered_in_the_cli_command_table() -> None:
    from martes.cli import COMMANDS

    assert COMMANDS[("doctor",)].handler is doctor.run
    assert list(COMMANDS) == [
        ("ask",),
        ("triage",),
        ("eval",),
        ("ingest",),
        ("audit", "verify"),
        ("config", "show"),
        ("doctor",),
    ]


# ---------------------------------------------------- fixL8: daemon reachability x tag state
#
# A daemon that answered must never be reported ``daemon_unavailable``. The checks that follow a
# refused start say why they did not run: the precise code of the refusal (``tag_absent``,
# ``digest_mismatch``, ...), and whether the daemon was reached.

_DEPENDENTS = ("daemon_listen", "role", "role_call")


def _assert_dependents(outcome: Outcome, reason: str, *, reached: bool) -> None:
    for name in _DEPENDENTS:
        skipped = outcome.check(name)
        assert skipped["status"] == "not_run" and skipped["reason_code"] == reason, skipped
        assert skipped["blocked_by"] == "daemon" and skipped["daemon_reached"] is reached


def test_doctor_reachable_daemon_working_run_marks_daemon_reached(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, _, _ = working
    assert outcome.check("daemon", status="ok")["daemon_reached"] is True
    assert "daemon_unavailable" not in outcome.stdout


def test_doctor_reachable_daemon_absent_embedding_tag_reports_tag_absent_not_unavailable(
    tmp_path: Path,
) -> None:
    with ThreadedDaemon(loopback(tags=daemon_tags(embedding=False))) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url))
        reached = [(r.method, r.path) for r in daemon.requests]
    # FU-M0-63: the role-stage failure is on the ``role`` row, naming the role; the daemon answered.
    failed = outcome.check("role", status="failed")
    assert failed["error_type"] == "ModelUnavailable"
    assert failed["reason_code"] == "tag_absent" and failed["error_role"] == "embedding"
    assert failed["role"] == "embedding"
    assert failed["exit_code"] == 3 and failed["daemon_reached"] is True
    assert failed["startup_stage"] == "role_check"
    assert [c["status"] for c in outcome.checks("daemon")] == ["not_run"]
    for name in ("daemon", "daemon_listen", "role_call"):
        skipped = outcome.check(name)
        assert skipped["status"] == "not_run" and skipped["reason_code"] == "tag_absent"
        assert skipped["blocked_by"] == "role" and skipped["daemon_reached"] is True
    assert "daemon_unavailable" not in outcome.stdout
    assert ("GET", "/api/version") in reached and ("GET", "/api/tags") in reached
    assert outcome.code == 3


def test_doctor_reachable_daemon_unlisted_cloud_tag_reports_the_role_not_the_daemon(
    tmp_path: Path,
) -> None:
    replies = [support.tool_reply(support.MARTES_TAG, QUERY_SPEC_ARGS)]
    with ThreadedDaemon(loopback(tags=daemon_tags(ingestion=False), chat_replies=replies)) as d:
        outcome = run_doctor(load(tmp_path, d.url))
    assert outcome.check("daemon", status="ok")["daemon_reached"] is True
    role = outcome.check("role", role="ingestion")
    assert role["status"] == "failed" and role["reason_code"] == "tag_absent"
    assert outcome.check("role_call", role="ingestion")["reason_code"] == "role_tag_unusable"
    assert "daemon_unavailable" not in outcome.stdout
    assert outcome.code == 3


def test_doctor_reachable_daemon_wrong_embedding_digest_reports_digest_mismatch(
    tmp_path: Path,
) -> None:
    tags = daemon_tags()
    tags[0] = support.tags_entry(support.EMBED_TAG, support.synthetic_digest("another digest"))
    with ThreadedDaemon(loopback(tags=tags)) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url))
    failed = outcome.check("daemon")
    assert failed["error_type"] == "ConfigLocked" and failed["daemon_reached"] is True
    _assert_dependents(outcome, "digest_mismatch", reached=True)
    assert "daemon_unavailable" not in outcome.stdout
    assert outcome.code == 6


def test_doctor_a_refusal_before_any_daemon_contact_is_not_reported_as_reached(
    tmp_path: Path,
) -> None:
    site = support.site_text(data_dir=tmp_path / "data", embedding=(support.EMBED_TAG, None))
    with ThreadedDaemon(loopback()) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url, site=site))
        contacted = list(daemon.requests)
    failed = outcome.check("daemon")
    assert failed["reason_code"] == "digest_pin_missing" and failed["daemon_reached"] is False
    assert failed["startup_stage"] == "registry"
    _assert_dependents(outcome, "digest_pin_missing", reached=False)
    assert contacted == []  # the registry refused before a byte left
    assert outcome.code == 6


@pytest.mark.parametrize(
    "site_options",
    [
        {},
        {"embedding": ("nonexistent-embed:1", support.EMBED_DIGEST)},
        {"remote": {"ingestion": "martes-test-doctorrun1-0123456789abcdef:latest"}},
    ],
    ids=["tags_as_configured", "embedding_tag_not_on_any_daemon", "cloud_tag_unlisted"],
)
def test_doctor_unreachable_daemon_is_unavailable_whatever_the_tag_configuration(
    tmp_path: Path, site_options: dict[str, Any]
) -> None:
    site = support.site_text(data_dir=tmp_path / "data", **site_options)
    outcome = run_doctor(load(tmp_path, f"http://127.0.0.1:{unused_port()}", site=site))
    failed = outcome.check("daemon")
    assert failed["status"] == "failed" and failed["error_type"] == "DependencyUnavailable"
    assert failed["exit_code"] == 3 and failed["daemon_reached"] is False
    assert failed["startup_stage"] == "connect"
    _assert_dependents(outcome, "daemon_unavailable", reached=False)
    assert outcome.code == 3


# ------------------------------------------------ fixL8 (b): the OPTIMADE ``degraded`` outcome
#
# These tests drive the real C-04 service-zone transport and the real ``OptimadeClient``. Nothing
# leaves the machine: a loopback server stands in for the provider, ``_service_pin`` is pointed at
# 127.0.0.1 (the refused-range check is the thing it skips), and the TLS context trusts a
# throwaway certificate for ``oqmd.org`` made by ``openssl`` for the test. Certificate and
# hostname verification are left on, as in the product.

_INFO_BODY = json.dumps({"meta": {"api_version": "1.1.0"}}).encode()
_STALL_SECONDS = 1.0


class _InfoHandler(http.server.BaseHTTPRequestHandler):
    server_version = "stand-in"

    def do_GET(self) -> None:  # noqa: N802 (the stdlib's name)
        mode: str = self.server.mode  # type: ignore[attr-defined]
        if mode == "stall":
            time.sleep(_STALL_SECONDS * 6)
            return
        if mode == "stall_body":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "4096")  # promised, then never sent
            self.end_headers()
            self.wfile.write(b"{")
            self.wfile.flush()
            time.sleep(_STALL_SECONDS * 6)
            return
        if mode == "redirect_then_5xx":
            if self.path.endswith("/other"):
                self._send(503, b"{}")
            else:
                self._redirect("/optimade/other")
            return
        if mode == "redirect_same_host":
            if self.path.endswith("/other"):
                self._send(200, _INFO_BODY)
            else:
                self._redirect("/optimade/other")
            return
        if mode == "redirect_off_host":
            self._redirect("https://elsewhere.example/optimade/v1/info")
            return
        if mode == "redirect_loop":
            self._redirect(self.path)
            return
        if mode == "bad_json":
            self._send(200, b"<html>not json</html>")
        elif mode == "json_list":
            self._send(200, b"[]")
        elif mode == "no_version":
            self._send(200, b'{"meta": {}}')
        elif mode.startswith("status:"):
            self._send(int(mode.split(":")[1]), b'{"errors": []}')
        else:
            self._send(200, _INFO_BODY)

    def _send(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, target: str) -> None:
        self.send_response(302)
        self.send_header("Location", target)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class _TlsServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, context: ssl.SSLContext) -> None:
        super().__init__(("127.0.0.1", 0), _InfoHandler)
        self.context = context
        self.mode = "ok"

    def get_request(self) -> tuple[Any, Any]:
        sock, address = super().get_request()
        return self.context.wrap_socket(sock, server_side=True), address

    def handle_error(self, request: Any, client_address: Any) -> None:
        return  # a client that gave up mid-exchange is the point of several tests


@dataclass
class Provider:
    """The stand-in provider: a TLS server (``mode``) plus the ports the raw listeners use."""

    server: _TlsServer
    cert: Path

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])


def _make_certificate(tmp: Path, host: str) -> tuple[Path, Path]:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl is needed to make the test certificate")
    key, cert = tmp / "key.pem", tmp / "cert.pem"
    subprocess.run(  # noqa: S603 (a fixed argument list; the one path is the one found on PATH)
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes"]
        + ["-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", f"/CN={host}"]
        + ["-addext", f"subjectAltName=DNS:{host}"],
        check=True,
        capture_output=True,
    )
    return key, cert


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    return _make_certificate(tmp_path_factory.mktemp("doctor_tls"), "oqmd.org")


@pytest.fixture(scope="module")
def other_host_certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    return _make_certificate(tmp_path_factory.mktemp("doctor_tls_other"), "elsewhere.example")


def _serve(key: Path, cert: Path) -> Iterator[Provider]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server = _TlsServer(context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield Provider(server, cert)
    server.shutdown()
    server.server_close()
    thread.join(5)


@pytest.fixture
def provider(certificate: tuple[Path, Path]) -> Iterator[Provider]:
    yield from _serve(*certificate)


@pytest.fixture
def provider_with_another_hosts_certificate(
    other_host_certificate: tuple[Path, Path],
) -> Iterator[Provider]:
    yield from _serve(*other_host_certificate)


def _oqmd_policy(timeout: float = 5.0) -> EgressPolicy:
    documents = load_package_documents()
    service = documents["zones"]["zones"]["service"]
    service["hosts"] = {"optimade-oqmd": service["hosts"]["optimade-oqmd"]}
    service["timeout_seconds"] = timeout
    return policy_from_documents(**documents)


def _point_at(
    monkeypatch: pytest.MonkeyPatch, port: int, *, trust: Path | None, dns: bool = True
) -> None:
    """Send the provider's traffic to 127.0.0.1:``port`` and (optionally) trust ``trust``."""
    original = egress_transport.EgressTransport.__init__

    def init(self: Any, *args: Any, **kwargs: Any) -> None:
        original(self, *args, **kwargs)
        self._rules = {(host, port): rule for (host, _), rule in self._rules.items()}

    async def pin(self: Any, rule: Any) -> Any:
        return ipaddress.ip_address("127.0.0.1")

    monkeypatch.setattr(egress_transport.EgressTransport, "__init__", init)
    if dns:
        monkeypatch.setattr(egress_transport.EgressTransport, "_service_pin", pin)
    monkeypatch.setattr(
        doctor,
        "_OPTIMADE_BASES",
        {"oqmd": f"https://oqmd.org:{port}/optimade"},
    )
    if trust is not None:
        context = ssl.create_default_context(cafile=str(trust))
        monkeypatch.setattr(httpx2, "create_ssl_context", lambda **_: context)


def run_optimade(tmp: Path, policy: EgressPolicy, *, strict: bool = False) -> Outcome:
    """``doctor._optimade`` and the summary, against a real store and audit writer."""

    def go() -> int:
        report = doctor._Report(strict=strict)
        database = Database.open(prepare_data_directory(tmp / "data"))
        try:
            audit = AuditWriter(database, AuditKey(support.synthetic_key()))
            with run_scope("doctorunit2"):
                asyncio.run(doctor._optimade(report, policy, audit), loop_factory=new_event_loop)
                return report.summary()
        finally:
            database.close()

    return capture(go)


def _hard_failure(outcome: Outcome, reason: str, error: str) -> dict[str, Any]:
    check = outcome.check("optimade")
    assert check["status"] == "failed", check
    assert check["reason_code"] == reason and check["error_type"] == error, check
    assert check["exit_code"] == 3 and check["provider"] == "oqmd", check
    summary = outcome.line("summary")
    assert summary["checks_failed"] == 1 and summary["checks_degraded"] == 0
    assert summary["outcome"] == "failed" and summary["exit_code"] == 3
    assert outcome.code == 3
    return check


def test_optimade_info_answering_ok_is_ok(
    tmp_path: Path, provider: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    _point_at(monkeypatch, provider.port, trust=provider.cert)
    outcome = run_optimade(tmp_path, _oqmd_policy())
    check = outcome.check("optimade")
    assert check["status"] == "ok" and check["optimade_api_version"] == "1.1.0"
    summary = outcome.line("summary")
    assert summary["checks_degraded"] == 0 and summary["outcome"] == "ok"
    assert outcome.code == 0


@pytest.mark.parametrize(
    ("mode", "reason", "error"),
    [
        ("status:401", "dependency_auth_failed", "DependencyAuthFailed"),
        ("status:403", "dependency_auth_failed", "DependencyAuthFailed"),
        ("bad_json", "dependency_response_invalid", "DependencyUnavailable"),
        ("json_list", "dependency_response_invalid", "DependencyUnavailable"),
        ("no_version", "dependency_response_invalid", "DependencyUnavailable"),
        ("status:404", "dependency_unexpected_status", "DependencyUnavailable"),
        ("status:429", "dependency_rate_limited", "DependencyRateLimited"),
        ("redirect_then_5xx", "dependency_server_error", "DependencyUnavailable"),
        ("redirect_off_host", "redirect_off_host", "EgressRefused"),
        ("redirect_loop", "redirect_limit", "EgressRefused"),
    ],
)
def test_optimade_these_faults_stay_failed_exit_3_and_never_degrade(
    tmp_path: Path,
    provider: Provider,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    reason: str,
    error: str,
) -> None:
    provider.server.mode = mode
    _point_at(monkeypatch, provider.port, trust=provider.cert)
    outcome = run_optimade(tmp_path, _oqmd_policy())
    check = _hard_failure(outcome, reason, error)
    assert "timeout_phase" not in check
    assert outcome.lines("check", status="degraded") == []


@pytest.mark.parametrize("mode", ["status:500", "status:503"])
def test_optimade_a_5xx_with_no_redirect_is_degraded_not_failed(
    tmp_path: Path, provider: Provider, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    provider.server.mode = mode
    _point_at(monkeypatch, provider.port, trust=provider.cert)
    outcome = run_optimade(tmp_path, _oqmd_policy())
    check = outcome.check("optimade")
    assert check["status"] == "degraded" and check["provider"] == "oqmd"
    assert check["reason_code"] == "dependency_server_error" and "timeout_phase" not in check
    assert check["exit_code"] == 3  # the code strict would exit with
    summary = outcome.line("summary")
    assert summary["checks_degraded"] == 1 and summary["checks_failed"] == 0
    assert summary["outcome"] == "degraded" and summary["exit_code"] == 0
    assert outcome.code == 0


@pytest.mark.parametrize(
    ("mode", "phase"),
    [("stall", "awaiting_response"), ("stall_body", "reading_body")],
)
def test_optimade_a_timeout_after_a_verified_session_is_degraded_with_its_phase(
    tmp_path: Path,
    provider: Provider,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    phase: str,
) -> None:
    """Real TLS (verified), then silence: the transport names the phase, doctor degrades it."""
    provider.server.mode = mode
    _point_at(monkeypatch, provider.port, trust=provider.cert)
    outcome = run_optimade(tmp_path, _oqmd_policy(_STALL_SECONDS))
    check = outcome.check("optimade")
    assert check["status"] == "degraded", check
    assert check["reason_code"] == "egress_timeout" and check["timeout_phase"] == phase
    assert outcome.line("summary")["checks_degraded"] == 1 and outcome.code == 0


def test_optimade_a_stalled_handshake_is_failed_in_the_tls_phase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with socket.socket() as listener:  # accepts the connection, never answers the handshake
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        _point_at(monkeypatch, int(listener.getsockname()[1]), trust=None)
        outcome = run_optimade(tmp_path, _oqmd_policy(_STALL_SECONDS))
    check = _hard_failure(outcome, "egress_timeout", "DependencyUnavailable")
    assert check["timeout_phase"] == "tls"


def test_optimade_connection_refused_is_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _point_at(monkeypatch, unused_port(), trust=None)
    outcome = run_optimade(tmp_path, _oqmd_policy())
    check = _hard_failure(outcome, "egress_transport_error", "DependencyUnavailable")
    assert "timeout_phase" not in check


def test_optimade_tls_that_does_not_verify_is_failed(
    tmp_path: Path, provider: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    _point_at(monkeypatch, provider.port, trust=None)  # the product's own trust store
    outcome = run_optimade(tmp_path, _oqmd_policy())
    check = _hard_failure(outcome, "egress_transport_error", "DependencyUnavailable")
    assert "timeout_phase" not in check
    assert provider.server.mode == "ok"  # it would have answered, had the session verified


def test_optimade_a_certificate_for_another_host_is_failed(
    tmp_path: Path,
    provider_with_another_hosts_certificate: Provider,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The certificate is trusted, the hostname is not the one asked for: verification fails."""
    other = provider_with_another_hosts_certificate
    _point_at(monkeypatch, other.port, trust=other.cert)
    outcome = run_optimade(tmp_path, _oqmd_policy())
    check = _hard_failure(outcome, "egress_transport_error", "DependencyUnavailable")
    assert "timeout_phase" not in check


def test_optimade_a_dns_failure_is_failed(
    tmp_path: Path, provider: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_resolver(*args: Any, **kwargs: Any) -> Any:
        raise socket.gaierror(socket.EAI_NONAME, "synthetic")

    _point_at(monkeypatch, provider.port, trust=provider.cert, dns=False)
    monkeypatch.setattr(socket, "getaddrinfo", no_resolver)
    outcome = run_optimade(tmp_path, _oqmd_policy())
    check = _hard_failure(outcome, "dns_lookup_failed", "DependencyUnavailable")
    assert "timeout_phase" not in check


def test_optimade_an_egress_denial_is_failed_exit_3(
    tmp_path: Path, provider: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The product's refused-range check on what DNS answers, before any byte is sent."""

    def loopback_answer(host: str, port: int, *args: Any, **kwargs: Any) -> Any:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    _point_at(monkeypatch, provider.port, trust=provider.cert, dns=False)
    monkeypatch.setattr(socket, "getaddrinfo", loopback_answer)
    outcome = run_optimade(tmp_path, _oqmd_policy())
    check = _hard_failure(outcome, "address_in_refused_range", "EgressRefused")
    assert "timeout_phase" not in check
    assert provider.server.mode == "ok"


# The egress layer's closed-code evidence, built the way the transport builds it, for the cases a
# loopback server cannot make (a resolver stall, a rate-limit wait, a reused connection).

_SERVICE_ID = "optimade-oqmd"


def _timed_out(
    phase: str, *, tls: bool = True, hops: int = 0, service: str = _SERVICE_ID
) -> DependencyUnavailable:
    return DependencyUnavailable.timed_out(
        service, timeout_phase=phase, tls_verified=tls, hops=hops
    )


def _server_error(*, redirect_followed: bool, service: str = _SERVICE_ID) -> DependencyUnavailable:
    return DependencyUnavailable(
        service, "dependency_server_error", redirect_followed=redirect_followed
    )


def _check_raises(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    async def check(self: Any) -> str:
        raise error

    monkeypatch.setattr(OptimadeClient, "check", check)


@pytest.mark.parametrize("phase", ["awaiting_response", "reading_body"])
def test_optimade_the_two_post_session_phases_are_degraded_not_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    _point_at(monkeypatch, 1, trust=None)
    _check_raises(monkeypatch, _timed_out(phase))
    outcome = run_optimade(tmp_path, _oqmd_policy())
    check = outcome.check("optimade")
    assert check["status"] == "degraded"
    assert check["provider"] == "oqmd"
    assert check["reason_code"] == "egress_timeout"
    assert check["timeout_phase"] == phase
    assert check["error_type"] == "DependencyUnavailable" and check["exit_code"] == 3
    assert set(check) == {
        "record",
        "check",
        "status",
        "error_type",
        "reason_code",
        "exit_code",
        "monitoring_class",
        "service",
        "provider",
        "timeout_phase",
    }  # the provider id, the reason code and the phase; no body, header or address
    summary = outcome.line("summary")
    assert summary["checks_degraded"] == 1 and summary["checks_failed"] == 0
    assert summary["checks_ok"] == 0 and summary["strict"] is False
    assert summary["outcome"] == "degraded" and summary["exit_code"] == 0
    assert outcome.code == 0  # without --strict a degraded line alone does not set exit 3


@pytest.mark.parametrize(
    "error",
    [
        _timed_out("resolve"),
        _timed_out("rate_limit_wait"),
        _timed_out("connect"),
        _timed_out("tls"),
        _timed_out("tls", tls=False),
        _timed_out("request_send"),
        _timed_out("unknown"),
        _timed_out("awaiting_response", tls=False),
        _timed_out("awaiting_response", hops=1),
        _timed_out("reading_body", tls=False),
        _timed_out("reading_body", hops=1),
        _timed_out("not_a_phase"),
        _timed_out("awaiting_response", hops=-1),
        _server_error(redirect_followed=True),
        _timed_out("awaiting_response", service="optimade-cod"),
        _timed_out("awaiting_response", service="materials-project"),
        _server_error(redirect_followed=False, service="optimade-cod"),
        _server_error(redirect_followed=False, service="materials-project"),
    ],
    ids=[
        "resolve",
        "rate_limit_wait",
        "connect",
        "tls",
        "tls_unverified",
        "request_send",
        "unknown",
        "awaiting_unverified",
        "awaiting_after_redirect",
        "body_unverified",
        "body_after_redirect",
        "phase_outside_the_set",
        "hops_unknown",
        "5xx_redirect_followed",
        "timeout_of_another_provider",
        "timeout_of_another_service",
        "5xx_of_another_provider",
        "5xx_of_another_service",
    ],
)
def test_optimade_everything_else_stays_failed_exit_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: DependencyUnavailable
) -> None:
    _point_at(monkeypatch, 1, trust=None)
    _check_raises(monkeypatch, error)
    outcome = run_optimade(tmp_path, _oqmd_policy())
    check = _hard_failure(outcome, error.reason_code, "DependencyUnavailable")
    if error.reason_code == "egress_timeout":
        assert check["timeout_phase"] == (error.timeout_phase or "unknown")


def test_optimade_the_line_takes_the_phase_from_the_errors_code_and_nothing_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _point_at(monkeypatch, 1, trust=None)
    bad = _timed_out("connect")
    bad.timeout_phase = "Not A Code!"
    _check_raises(monkeypatch, bad)
    assert (
        _hard_failure(
            run_optimade(tmp_path, _oqmd_policy()), "egress_timeout", "DependencyUnavailable"
        )["timeout_phase"]
        == "unknown"
    )
    worded = _timed_out("connect")
    worded.args = ("read timed out while reading the body",)  # text that names another phase
    _check_raises(monkeypatch, worded)
    assert (
        _hard_failure(
            run_optimade(tmp_path, _oqmd_policy()), "egress_timeout", "DependencyUnavailable"
        )["timeout_phase"]
        == "connect"
    )
    missing = _timed_out("connect")
    missing.timeout_phase = None
    _check_raises(monkeypatch, missing)
    assert (
        _hard_failure(
            run_optimade(tmp_path, _oqmd_policy()), "egress_timeout", "DependencyUnavailable"
        )["timeout_phase"]
        == "unknown"
    )


def test_optimade_doctor_decides_from_the_error_not_from_the_probes_own_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A probe that claims ``degraded`` for another service's error is still a failure."""
    _point_at(monkeypatch, 1, trust=None)

    async def probe(self: Any) -> InfoProbe:
        return InfoProbe(
            api_version=None,
            error=_timed_out("awaiting_response", service="materials-project"),
            degraded=True,
        )

    monkeypatch.setattr(OptimadeClient, "probe", probe)
    outcome = run_optimade(tmp_path, _oqmd_policy())
    _hard_failure(outcome, "egress_timeout", "DependencyUnavailable")


def test_optimade_no_other_call_of_the_client_is_made(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def structures(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("doctor never searches structures")

    _point_at(monkeypatch, 1, trust=None)
    _check_raises(monkeypatch, _timed_out("awaiting_response"))
    monkeypatch.setattr(OptimadeClient, "structures", structures)
    outcome = run_optimade(tmp_path, _oqmd_policy())
    assert outcome.check("optimade")["status"] == "degraded"


def run_materials_project(tmp: Path, policy: EgressPolicy) -> Outcome:
    """``doctor._materials_project`` and the summary, with a synthetic key and a real store."""
    config = load(tmp, "http://127.0.0.1:1", MARTES_MP_KEY=support.synthetic_key())

    def go() -> int:
        report = doctor._Report()
        database = Database.open(prepare_data_directory(tmp / "data"))
        try:
            audit = AuditWriter(database, AuditKey(support.synthetic_key()))
            with run_scope("doctorunit3"):
                asyncio.run(
                    doctor._materials_project(report, config, policy, audit),
                    loop_factory=new_event_loop,
                )
                return report.summary()
        finally:
            database.close()

    return capture(go)


@pytest.mark.parametrize(
    "error",
    [
        _timed_out("awaiting_response", service=MP_SERVICE_ID),
        _timed_out("reading_body", service=MP_SERVICE_ID),
        _server_error(redirect_followed=False, service=MP_SERVICE_ID),
    ],
    ids=["awaiting_response", "reading_body", "5xx_no_redirect"],
)
@pytest.mark.parametrize("where", ["check_auth", "database_version"])
def test_materials_project_is_never_degraded_whatever_the_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error: DependencyUnavailable,
    where: str,
) -> None:
    """The M11 doctor half: only the OPTIMADE ``/v1/info`` probe has a degraded outcome."""

    async def raises(self: Any) -> Any:
        raise error

    async def fine(self: Any) -> Any:
        return "2026.09.28"

    monkeypatch.setattr(
        MaterialsProjectClient, "check_auth", raises if where == "check_auth" else fine
    )
    monkeypatch.setattr(
        MaterialsProjectClient, "database_version", raises if where == "database_version" else fine
    )
    outcome = run_materials_project(tmp_path, load_package_policy())
    check = outcome.check("materials_project")
    assert check["status"] == "failed" and check["exit_code"] == 3
    assert outcome.lines("check", status="degraded") == []
    assert outcome.line("summary")["checks_degraded"] == 0 and outcome.code == 3


def test_optimade_a_degraded_line_is_counted_and_printed_through_the_result_channel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _point_at(monkeypatch, 1, trust=None)
    _check_raises(monkeypatch, _timed_out("reading_body"))
    outcome = run_optimade(tmp_path, _oqmd_policy())
    assert [r["command"] for r in outcome.records] == ["doctor", "doctor"]
    assert outcome.lines("check", status="degraded") and outcome.line("summary")["checks_degraded"]


def test_optimade_strict_fails_on_a_degraded_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _point_at(monkeypatch, 1, trust=None)
    _check_raises(monkeypatch, _timed_out("awaiting_response"))
    outcome = run_optimade(tmp_path, _oqmd_policy(), strict=True)
    assert outcome.check("optimade")["status"] == "degraded"  # still printed as degraded
    summary = outcome.line("summary")
    assert summary["strict"] is True and summary["checks_degraded"] == 1
    assert summary["outcome"] == "failed" and summary["exit_code"] == 3
    assert summary["monitoring_class"] == "operational_alert"
    assert outcome.code == 3


def test_optimade_strict_leaves_an_ok_run_ok(
    tmp_path: Path, provider: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    _point_at(monkeypatch, provider.port, trust=provider.cert)
    outcome = run_optimade(tmp_path, _oqmd_policy(), strict=True)
    assert outcome.line("summary")["outcome"] == "ok" and outcome.code == 0


@pytest.mark.parametrize(
    ("base", "reason"),
    [
        ("http://oqmd.org/optimade", "optimade_base_url_invalid"),
        ("https://oqmd.org/optimade?x=1", "optimade_base_url_invalid"),
        ("https://unlisted.example.org/optimade", "optimade_base_url_not_listed"),
    ],
    ids=["not_https", "query_in_base", "host_not_in_policy"],
)
def test_optimade_a_construction_time_refusal_is_failed_exit_3_not_70(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, base: str, reason: str
) -> None:
    """The client refuses before any request: an ``EgressPolicyInvalid``, a dependency fault.

    It is raised by the constructor, outside ``probe``, so it takes doctor's own branch; the exit
    table has no name for it and its fall-through is 70.
    """
    monkeypatch.setattr(doctor, "_OPTIMADE_BASES", {"oqmd": base})
    outcome = run_optimade(tmp_path, _oqmd_policy())
    check = _hard_failure(outcome, reason, "EgressPolicyInvalid")
    assert check["monitoring_class"] == "operational_alert"
    assert "timeout_phase" not in check
    assert outcome.lines("check", status="degraded") == []


@pytest.mark.parametrize(
    ("error", "error_type", "reason"),
    [
        (DependencyRateLimited(MP_SERVICE_ID), "DependencyRateLimited", "dependency_rate_limited"),
        (EgressRefused("host_not_listed", zone="service"), "EgressRefused", "host_not_listed"),
        (EgressRefused("redirect_off_host", zone="service"), "EgressRefused", "redirect_off_host"),
        (EgressPolicyInvalid("materials_project_key_invalid"), "EgressPolicyInvalid", None),
    ],
    ids=["429", "refusal_host", "refusal_redirect", "policy_invalid"],
)
@pytest.mark.parametrize("where", ["check_auth", "database_version"])
def test_materials_project_a_429_or_an_egress_refusal_is_its_named_error_exit_3(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    error_type: str,
    reason: str | None,
    where: str,
) -> None:
    """R13-1: the exit table has no name for these (it would say 70); doctor says 3."""

    async def raises(self: Any) -> Any:
        raise error

    async def fine(self: Any) -> Any:
        return "2026.09.28"

    monkeypatch.setattr(
        MaterialsProjectClient, "check_auth", raises if where == "check_auth" else fine
    )
    monkeypatch.setattr(
        MaterialsProjectClient, "database_version", raises if where == "database_version" else fine
    )
    outcome = run_materials_project(tmp_path, load_package_policy())
    check = outcome.check("materials_project")
    assert check["status"] == "failed" and check["error_type"] == error_type, check
    assert check["reason_code"] == (reason or error.reason_code)  # type: ignore[attr-defined]
    assert check["exit_code"] == 3 and check["monitoring_class"] == "operational_alert"
    assert outcome.lines("check", status="degraded") == []
    summary = outcome.line("summary")
    assert summary["checks_failed"] == 1 and summary["checks_degraded"] == 0
    assert summary["exit_code"] == 3 and outcome.code == 3


def test_materials_project_a_construction_time_policy_refusal_is_exit_3(tmp_path: Path) -> None:
    """The real client, built over a policy that does not list its service: refused, exit 3."""
    outcome = run_materials_project(tmp_path, _oqmd_policy())
    check = outcome.check("materials_project")
    assert check["status"] == "failed" and check["error_type"] == "EgressPolicyInvalid", check
    assert check["exit_code"] == 3 and outcome.code == 3
    assert outcome.lines("check", status="degraded") == []


def test_optimade_a_construction_time_egress_refusal_of_any_class_is_exit_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E-1, any ``EgressError`` subclass: not only ``EgressPolicyInvalid`` (the other cases)."""

    def refuse(self: Any, *args: Any, **kwargs: Any) -> None:
        raise EgressRefused("host_not_listed", zone="service")

    monkeypatch.setattr(OptimadeClient, "__init__", refuse)
    outcome = run_optimade(tmp_path, _oqmd_policy())
    _hard_failure(outcome, "host_not_listed", "EgressRefused")
    assert outcome.lines("check", status="degraded") == []


def test_optimade_a_second_provider_still_runs_after_a_degraded_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    documents = load_package_documents()
    service = documents["zones"]["zones"]["service"]
    service["hosts"] = {
        k: v for k, v in service["hosts"].items() if k in {"optimade-oqmd", "optimade-cod"}
    }
    policy = policy_from_documents(**documents)
    monkeypatch.setattr(
        doctor,
        "_OPTIMADE_BASES",
        {"oqmd": "https://oqmd.org/optimade", "cod": "https://www.crystallography.net/cod/x"},
    )

    async def check(self: Any) -> str:
        if self.service_id == "optimade-oqmd":
            raise _timed_out("awaiting_response")
        return "1.0.0"

    monkeypatch.setattr(OptimadeClient, "check", check)
    outcome = run_optimade(tmp_path, policy)
    assert outcome.check("optimade", provider="oqmd")["status"] == "degraded"
    assert outcome.check("optimade", provider="cod")["status"] == "ok"
    assert outcome.line("summary")["checks_ok"] == 1 and outcome.code == 0


# ----------------------------------------------------------------------------- --strict itself


def test_doctor_accepts_only_the_strict_option() -> None:
    assert doctor.OPTIONS == ("--strict",)
    assert doctor._parse_arguments([]) is False
    assert doctor._parse_arguments(["--strict"]) is True
    for refused in (["--verbose"], ["strict"], ["--strict", "--strict"], ["--strict", "x"]):
        with pytest.raises(ConfigInvalid) as raised:
            doctor._parse_arguments(refused)
        assert raised.value.reason_code == "argument_unknown" and raised.value.exit_code == 6


def test_cli_help_lists_the_doctor_option_and_the_table_lets_doctor_take_it() -> None:
    from martes import cli

    outcome = capture_help(cli.run, ["--help"])
    help_line = outcome.fields
    assert help_line["commands"] == ("ask, audit verify, config show, doctor, eval, ingest, triage")
    options = str(help_line["options"]).split(", ")
    # The global option leads: it is the one option every command accepts.
    assert options[0] == "--site PATH (all commands)"
    options = options[1:]
    # Commands list in word order, so ``ask`` precedes ``doctor``.
    ask_options = [f"ask {flag}" for flag in cli.ask.FLAGS]
    assert options[: len(ask_options)] == ask_options
    options = options[len(ask_options) :]
    assert options[0] == "doctor --strict"
    assert options[1] == "ingest --doi"
    assert options[2] == "ingest --pdf"
    assert options[3] == "ingest --operator-rights-attested"
    assert options[4] == "ingest --document-manifest"
    assert options[5] == "ingest --document-authored-by"
    assert options[6:] == [f"triage {flag}" for flag in cli.triage.FLAGS]
    spec = cli.COMMANDS[("doctor",)]
    assert spec.takes_arguments is True and spec.options == doctor.OPTIONS
    assert cli.COMMANDS[("config", "show")].takes_arguments is False


@dataclass
class HelpOutcome:
    code: int
    fields: dict[str, Any]


def capture_help(function: Any, *args: Any) -> HelpOutcome:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = function(*args)
    (record,) = [json.loads(line) for line in buffer.getvalue().splitlines() if line]
    assert validate_result_record(record) == [] and record["command"] == "help"
    return HelpOutcome(code, record["fields"])


# ----------------------------------------------- D08: ``daemon_reached`` only once it answered


def test_doctor_a_refused_endpoint_is_not_a_reached_daemon_whatever_the_key_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``daemon.endpoint`` is a locked key too, and its refusal comes before any byte is sent.

    The host resolves (here, by a stand-in resolver) to a global address, so the endpoint pin
    refuses. Only a ``models.<role>`` refusal that the static registry accepts is the daemon's own
    answer (``role_check``); this one is ``config`` and the daemon was not reached.
    """

    def global_answer(host: str, port: int, *args: Any, **kwargs: Any) -> Any:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.9", port))]

    monkeypatch.setattr(socket, "getaddrinfo", global_answer)
    outcome = run_doctor(load(tmp_path, "http://localhost:11434"))
    failed = outcome.check("daemon")
    assert failed["status"] == "failed" and failed["error_type"] == "ConfigLocked"
    assert failed["setting"] == "daemon.endpoint" and failed["exit_code"] == 6
    assert failed["reason_code"] == "daemon_endpoint_not_local"
    assert failed["startup_stage"] == "config" and failed["daemon_reached"] is False
    _assert_dependents(outcome, "daemon_endpoint_not_local", reached=False)
    assert outcome.code == 6


# ------------------------------------------------------- S-48: the M1 report lines and FU-M0-44


def test_doctor_with_no_classifier_configured_prints_no_classifier_line(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, _, _ = working
    assert outcome.lines("classifier") == []


def test_doctor_classifier_line_shows_the_tag_and_the_digest_against_the_pin(
    tmp_path: Path,
) -> None:
    tags = [
        *daemon_tags(),
        support.tags_entry(support.CLASSIFIER_TAG, support.CLASSIFIER_DIGEST),
    ]
    site = support.site_text(
        data_dir=tmp_path / "data",
        classifier=(support.CLASSIFIER_TAG, support.CLASSIFIER_DIGEST),
    )
    with ThreadedDaemon(loopback(tags=tags)) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url, site=site))
    line = outcome.line("classifier")
    assert line["tag"] == support.CLASSIFIER_TAG
    assert line["digest"] == line["digest_pin"] == support.CLASSIFIER_DIGEST
    assert line["digest_state"] == "matches_pin"
    assert outcome.check("role", role="classifier", status="ok")["digest"] == line["digest"]


def test_doctor_a_role_stage_tag_absent_for_the_classifier_fails_on_the_role_row(
    tmp_path: Path,
) -> None:
    """FU-M0-63 for the classifier: the daemon answered; the failing row is its ``role`` row."""
    site = support.site_text(
        data_dir=tmp_path / "data",
        classifier=(support.CLASSIFIER_TAG, support.CLASSIFIER_DIGEST),
    )
    with ThreadedDaemon(loopback()) as daemon:  # the daemon's list has no classifier tag
        outcome = run_doctor(load(tmp_path, daemon.url, site=site))
    failed = outcome.check("role", status="failed")
    assert failed["error_type"] == "ModelUnavailable" and failed["reason_code"] == "tag_absent"
    assert failed["role"] == "classifier" and failed["exit_code"] == 3
    assert all(c["status"] == "not_run" for c in outcome.checks("daemon"))
    assert outcome.code == 3


def test_doctor_bind_line_is_observed_on_the_bare_host(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, _, _ = working
    line = outcome.line("bind_check")
    assert line["profile"] == "bare_host"
    assert line["bind_check"] == "loopback_only"
    assert line["bind_check_label"] == "observed_by_engine"


def test_doctor_bind_line_in_the_container_profile_is_not_observed_by_the_engine(
    tmp_path: Path,
) -> None:
    from martes.orchestrate.bind import check_daemon_bind

    assert asyncio.run(check_daemon_bind("container", 11434)) == "not_observed_by_engine"
    report = doctor._Report()
    config = load(tmp_path, "http://127.0.0.1:9")
    container = replace(config, snapshot=_with_profile(config, "container"))
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        asyncio.run(doctor._bind_line(report, container))
    (record,) = [json.loads(line) for line in buffer.getvalue().splitlines()]
    assert validate_result_record(record) == []
    fields = record["fields"]
    assert fields["bind_check"] == "not_observed_by_engine" and fields["profile"] == "container"
    assert fields["bind_check_label"] == (
        "attestation-grade, operator-run, point-in-time, prose-dependent"
    )
    assert "not_observable_in_profile" not in buffer.getvalue()


def _with_profile(config: LoadedConfig, profile: str) -> Any:
    entries = dict(config.snapshot.entries)
    entries["deployment.profile"] = replace(entries["deployment.profile"], value=profile)
    return replace(config.snapshot, entries=entries)


def test_doctor_key_file_line_is_a_presence_flag_and_nothing_else(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, _, tmp = working
    line = outcome.line("audit_key")
    assert line == {"record": "audit_key", "audit_key_file_present": True}
    assert key_file_of(tmp).is_file()
    assert key_file_of(tmp).read_text(encoding="utf-8").strip() not in outcome.stdout


def test_doctor_alert_summary_lists_every_m1_alert_and_the_absent_ones(
    working: tuple[Outcome, Any, Path],
) -> None:
    outcome, _, _ = working
    header = outcome.line("alerts")
    rows = outcome.lines("alert")
    assert header["alert_rows"] == len(rows) == len(alert_rules()) + len(absent_alerts())
    assert header["alert_store"] == "readable"
    assert {r["alert"] for r in rows if r["status"] == "absent"} == {
        k for _, k, _ in absent_alerts()
    }
    assert {r["alert"] for r in rows if r["status"] != "absent"} == {r.key for r in alert_rules()}
    assert all(r["status"] == "not_evaluated" for r in rows if r["status"] != "absent")


def test_doctor_alert_summary_shows_a_forced_crossing_from_the_stored_window(
    tmp_path: Path,
) -> None:
    """The S-31 forced-crossing method: a key set to its domain minimum, then a real evaluation."""
    data_dir = prepare_data_directory(tmp_path / "data")
    WindowStore(data_dir.root).append(
        RunObservation(
            run_id="run1",
            typed_calls={},
            validator_failures=0,
            retries={},
            classified=0,
            refusals={},
            classifier_unavailable=0,
            egress_denials={},
            spend_fraction=0.5,
            model_identity_changes=0,
            lock_wait_seconds=0.0,
            export_failures={},
        )
    )
    site = support.site_text(data_dir=tmp_path / "data", extra="[alerts]\nspend_fraction = 0\n")
    with ThreadedDaemon(loopback()) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url, site=site))
    spend = outcome.line("alert", alert="alerts.spend_fraction")
    assert spend["status"] == "crossed" and spend["observed"] == 0.5 and spend["threshold"] == 0
    assert spend["window_observed"] == 1
    others = [r for r in outcome.lines("alert") if r["alert"] != "alerts.spend_fraction"]
    assert all(r["status"] in {"not_evaluated", "ok", "absent"} for r in others)


def test_doctor_alert_summary_says_so_when_the_window_store_cannot_be_read(
    tmp_path: Path,
) -> None:
    data_dir = prepare_data_directory(tmp_path / "data")
    store = WindowStore(data_dir.root)
    store.path.parent.mkdir(parents=True)
    store.path.write_text("not a record\n", encoding="utf-8")
    with ThreadedDaemon(loopback()) as daemon:
        outcome = run_doctor(load(tmp_path, daemon.url))
    header = outcome.line("alerts")
    assert header["alert_store"] == "unreadable" and header["reason_code"] == "record_invalid"
    assert all(r["status"] != "crossed" for r in outcome.lines("alert"))


# ------------------------------------------- S-48r: the durable startup-probe artifact
#
# doctor reads ``<data_dir>/obs/startup_probe/last.json`` through ``read_last``: absent,
# unreadable or out-of-schema all print ``not recorded``; the probe is never run here and the
# line never affects the exit code. The artifact below is written through the probe's own
# ``write_last`` (its real directory posture and file mode) in its closed
# key set, the shape a real boot's ``_artifact_of`` produces.


def _seed_probe_artifact(tmp_path: Path, artifact: dict[str, Any]) -> None:
    (tmp_path / "data").mkdir()
    write_last(artifact, StartupProbeSettings(data_dir=tmp_path / "data"), step="shape_validation")


def failed_boot_artifact() -> dict[str, Any]:
    """A step-3 failure's artifact: the four results, step 4 ``not_run``, no band."""
    return {
        "schema": ARTIFACT_SCHEMA,
        "recorded_at": format_ts(time.time()),
        "run_id": "doctorprobe1",
        "daemon_version": "0.40.19",
        "model_tag": support.CLASSIFIER_TAG,
        "model_digest": support.CLASSIFIER_DIGEST,
        "steps": [
            {"step": "version_floor", "result": STEP_PASS, "duration_ms": 0.1},
            {"step": "tag_digest", "result": STEP_PASS, "duration_ms": 1.2},
            {
                "step": "shape_validation",
                "result": STEP_FAIL,
                "reason_code": "shape_not_refused",
                "duration_ms": 3.4,
            },
            {"step": "polarity", "result": STEP_NOT_RUN},
        ],
        "cold_load_comparison": "not_measured",
        "pre_load_refusal": "not_discriminating",
    }


def test_doctor_startup_probe_line_says_not_recorded_when_the_artifact_is_absent(
    tmp_path: Path,
) -> None:
    outcome = _only(doctor._startup_probe, load(tmp_path, "http://127.0.0.1:11434"))
    assert outcome.lines("startup_probe_step") == []
    assert outcome.line("startup_probe") == {
        "record": "startup_probe",
        "startup_probe": "not_recorded",
    }


def test_doctor_startup_probe_line_rejects_a_foreign_body_as_not_recorded(tmp_path: Path) -> None:
    data = tmp_path / "data"
    directory = data / "obs" / "startup_probe"
    directory.mkdir(parents=True)
    (directory / "last.json").write_text('{"schema": "not the probe schema"}', encoding="utf-8")
    outcome = _only(doctor._startup_probe, load(tmp_path, "http://127.0.0.1:11434"))
    assert outcome.line("startup_probe")["startup_probe"] == "not_recorded"


def test_doctor_startup_probe_line_prints_the_four_results_of_a_failed_boot(
    tmp_path: Path,
) -> None:
    _seed_probe_artifact(tmp_path, failed_boot_artifact())
    outcome = _only(doctor._startup_probe, load(tmp_path, "http://127.0.0.1:11434"))
    header = outcome.line("startup_probe")
    assert header["startup_probe"] == "recorded"
    assert header["run_id"] == "doctorprobe1"
    assert header["daemon_version"] == "0.40.19"
    assert header["model_tag"] == support.CLASSIFIER_TAG
    assert header["model_digest"] == support.CLASSIFIER_DIGEST
    assert header["cold_load_comparison"] == "not_measured"
    assert header["pre_load_refusal"] == "not_discriminating"
    steps = [dict(line, record=None) for line in outcome.lines("startup_probe_step")]
    for step in steps:
        del step["record"]
    assert steps == [
        {"step": "version_floor", "result": "pass", "duration_ms": 0.1},
        {"step": "tag_digest", "result": "pass", "duration_ms": 1.2},
        {
            "step": "shape_validation",
            "result": "fail",
            "reason_code": "shape_not_refused",
            "duration_ms": 3.4,
        },
        {"step": "polarity", "result": "not_run"},
    ]


def test_doctor_startup_probe_step_line_carries_step_4_duration_and_band(
    tmp_path: Path,
) -> None:
    """Step 4's ``duration_ms`` is the cold-start signal."""
    artifact = failed_boot_artifact()
    artifact["steps"][-1] = {"step": "polarity", "result": STEP_PASS, "duration_ms": 45123.5}
    artifact["polarity_band"] = BAND_AT_OR_ABOVE_FLOOR
    _seed_probe_artifact(tmp_path, artifact)
    outcome = _only(doctor._startup_probe, load(tmp_path, "http://127.0.0.1:11434"))
    assert outcome.line("startup_probe")["polarity_band"] == BAND_AT_OR_ABOVE_FLOOR
    polarity = outcome.line("startup_probe_step", step="polarity")
    assert polarity["result"] == "pass" and polarity["duration_ms"] == 45123.5


def test_doctor_startup_probe_line_is_information_and_never_fails_the_run(
    working: tuple[Outcome, Any, Path],
) -> None:
    """The full command prints the line (``not_recorded`` here) and exits on the checks only."""
    outcome, _, _ = working
    assert outcome.line("startup_probe")["startup_probe"] == "not_recorded"
    assert outcome.line("summary")["exit_code"] == 3 and outcome.code == 3


# FU-M0-44: mutant R02 (``_dependency_code`` returning 3 for any exception) must die.


def _run_probe(tmp_path: Path, probe: Any) -> tuple[doctor._Report, list[dict[str, Any]]]:
    key_file = key_file_of(tmp_path)
    data_dir = prepare_data_directory(tmp_path / "data")
    database = Database.open(data_dir)
    try:
        audit = AuditWriter.from_key_file(database, key_file, data_dir=data_dir.root)
        report = doctor._Report()
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), run_scope("probe1"):
            asyncio.run(probe(report, audit), loop_factory=new_event_loop)
    finally:
        database.close()
    records = [json.loads(line)["fields"] for line in buffer.getvalue().splitlines() if line]
    return report, records


def test_doctor_a_non_egress_error_in_the_materials_project_check_keeps_exit_70(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(self: MaterialsProjectClient) -> None:
        raise RuntimeError("a fault that is not an egress error")

    monkeypatch.setattr(MaterialsProjectClient, "check_auth", boom)
    config = load(tmp_path, "http://127.0.0.1:9", MARTES_MP_KEY=support.synthetic_key())

    async def probe(report: doctor._Report, audit: AuditWriter) -> None:
        await doctor._materials_project(report, config, load_package_policy(), audit)

    report, records = _run_probe(tmp_path, probe)
    (check,) = [r for r in records if r.get("check") == "materials_project"]
    assert check["status"] == "failed" and check["error_type"] == "RuntimeError"
    assert check["exit_code"] == 70 and check["monitoring_class"] == "internal_error"
    assert report.exit_code == 70


def test_doctor_a_non_egress_error_in_an_optimade_check_keeps_exit_70(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(self: OptimadeClient) -> InfoProbe:
        raise RuntimeError("a fault that is not an egress error")

    monkeypatch.setattr(OptimadeClient, "probe", boom)

    async def probe(report: doctor._Report, audit: AuditWriter) -> None:
        await doctor._optimade(report, load_package_policy(), audit)

    report, records = _run_probe(tmp_path, probe)
    checks = [r for r in records if r.get("check") == "optimade"]
    assert checks and all(c["status"] == "failed" and c["exit_code"] == 70 for c in checks)
    assert report.exit_code == 70


def test_doctor_dependency_code_is_3_for_an_egress_error_and_nothing_else() -> None:
    assert doctor._dependency_code(EgressRefused("r", zone="service")) == 3
    assert doctor._dependency_code(RuntimeError("x")) is None
    assert doctor._dependency_code(ValueError("x")) is None
