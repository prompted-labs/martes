"""S-12b offline tests: canary environment and N3-6 rule, the record, results, the session."""

from __future__ import annotations

import json
import pickle
import re
import stat
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from martes.audit import AuditKey
from martes.config.credentials import AUDIT_KEY, QDRANT_KEY, key_strength_problem
from martes.obs import emit_result
from martes.obs.records import build_record, finalize, to_line
from proving.runner import (
    CANARY_CREDENTIALS,
    CANARY_PREFIX,
    CREDENTIAL_VARIABLES,
    CanaryEnvironment,
    ProvingSession,
    RunnerRefused,
    RunRecord,
    new_run_id,
    parse_cli_output,
    request_text_canary,
    require_canary_environment,
)

PINNED = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64


# ---------------------------------------------------------------------- canary environment


def test_canary_set_is_g1_credential_set_plus_logfire_api_key() -> None:
    assert set(CANARY_CREDENTIALS) == {
        "MARTES_MP_KEY",
        "MARTES_OPENALEX_KEY",
        "MARTES_SEARCH_KEY",
        "MARTES_QDRANT_KEY",
        "MARTES_AUDIT_KEY",
        "MARTES_CONTACT_ADDRESS",
        "LOGFIRE_TOKEN",
        "LOGFIRE_API_KEY",
    }


def test_generated_canaries_are_prefixed_distinct_and_pass_the_key_rule() -> None:
    canary = CanaryEnvironment.generate()
    values = [v for _n, v in canary.items()]
    assert set(canary.names) == set(CANARY_CREDENTIALS)
    assert len(set(values)) == len(values)
    for value in values:
        assert value.startswith(CANARY_PREFIX) and len(value) == len(CANARY_PREFIX) + 40
        assert key_strength_problem(value) is None
    assert not any(v in repr(canary) for v in values)
    with pytest.raises(TypeError):
        pickle.dumps(canary)


def test_ephemeral_key_ids_only(canary: CanaryEnvironment) -> None:
    ids = canary.key_ids()
    assert set(ids) == {AUDIT_KEY, QDRANT_KEY}
    assert ids[AUDIT_KEY] == AuditKey(canary.value(AUDIT_KEY)).key_id
    for key_id in ids.values():
        assert re.fullmatch(r"[0-9a-f]{16}", key_id)
    assert canary.value(QDRANT_KEY) not in json.dumps(ids)


@pytest.mark.parametrize("name", sorted(CREDENTIAL_VARIABLES))
def test_runner_refuses_a_non_canary_credential(name: str) -> None:
    """N3-6: the runner refuses if any credential value lacks the CANARY- prefix."""
    real_looking = "sk-live-0123456789abcdefghijklmnop"
    with pytest.raises(RunnerRefused) as caught:
        require_canary_environment({name: real_looking})
    assert caught.value.reason_code == "credential_not_canary"
    assert caught.value.name == name
    assert real_looking not in str(caught.value)


def test_runner_refuses_empty_and_bare_prefix() -> None:
    for value in ("", CANARY_PREFIX):
        with pytest.raises(RunnerRefused):
            require_canary_environment({"MARTES_MP_KEY": value})


def test_runner_refuses_secrets_file_variable(canary: CanaryEnvironment) -> None:
    env = canary.as_environment() | {"MARTES_SECRETS_FILE": "/somewhere"}
    with pytest.raises(RunnerRefused) as caught:
        require_canary_environment(env)
    assert caught.value.reason_code == "secrets_file_set"


def test_runner_accepts_canary_only_environment_with_public_non_secrets(
    canary: CanaryEnvironment,
) -> None:
    require_canary_environment(canary.as_environment() | {"GPG_KEY": "7169605F62C7", "PATH": "/x"})


def test_request_text_canary_is_the_fixture_token() -> None:
    token = request_text_canary()
    assert re.fullmatch(r"CANARY-[0-9a-z]{20,}", token)


# ---------------------------------------------------------------------- results


def test_cli_output_parsed_by_the_result_validator(capsys: pytest.CaptureFixture[str]) -> None:
    emit_result("config_show", {"mp_key_present": False, "policy_digest": "ab" * 32})
    emit_result("doctor", {"daemon_reachable": True})
    out = capsys.readouterr().out.encode()
    log = to_line(
        finalize(
            build_record(
                created=time.time(),
                level="info",
                component="martes.cli",
                event="cli_started",
                fields={},
            ),
            time.time(),
        )
    )
    data = out + log.encode() + b"\n" + b"free text the CLI must not print\n" + b'{"schema":1}\n'
    parsed = parse_cli_output(data)
    assert [r.command for r in parsed.results] == ["config_show", "doctor"]
    assert parsed.only("config_show").fields["mp_key_present"] is False
    assert len(parsed.log_records) == 1
    assert parsed.unadmitted == 2
    with pytest.raises(RunnerRefused):
        parsed.only("absent_command")


def test_duplicate_keys_are_not_a_result() -> None:
    line = (
        b'{"schema":"martes.result/1","ts":"2026-11-27T10:00:00.000Z","component":"martes.cli",'
        b'"command":"doctor","command":"doctor","fields":{}}\n'
    )
    assert parse_cli_output(line).unadmitted == 1


# ---------------------------------------------------------------------- record


def _record(canary: CanaryEnvironment) -> RunRecord:
    return RunRecord(run_id="p15abc", step_id="S-15", key_ids=canary.key_ids())


def test_record_holds_the_recorded_fields(canary: CanaryEnvironment) -> None:
    record = _record(canary)
    versions = record.record_versions()
    assert versions["python"] and versions["pydantic-ai-slim"] == "2.68.0"
    record.record_model("ingestion", tag="glm-5.3-flash:cloud", digest="c" * 64, remote_model="x")
    record.record_image("engine", reference="martes-engine:m0", observed=PINNED, pinned=PINNED)
    record.observe("overlay", {"host": "httpbin.org", "address": "93.184.215.14"})
    record.finish()
    doc = record.as_dict()
    assert doc["schema"] == "martes.proving-run/1"
    assert doc["run_id"] == "p15abc" and doc["step_id"] == "S-15"
    assert doc["date_utc"] == datetime.now(UTC).date().isoformat()
    assert doc["key_ids"] == canary.key_ids()
    assert doc["models"]["ingestion"]["tag"] == "glm-5.3-flash:cloud"
    assert doc["images"]["engine"]["matches_pin"] is True
    for _name, value in canary.items():
        assert value not in record.serialise().decode()


def test_result_on_superseded_digest_does_not_count(canary: CanaryEnvironment) -> None:
    """A result recorded against a superseded image digest is refused and does not count."""
    record = _record(canary)
    with pytest.raises(RunnerRefused) as caught:
        record.add_result("pt0", image="engine", data={"matches": 0})
    assert caught.value.reason_code == "image_digest_unrecorded"
    record.record_image("engine", reference="martes-engine:m0", observed=PINNED, pinned=PINNED)
    record.record_image(
        "test_runner", reference="martes-test-runner:m0", observed=OTHER, pinned=PINNED
    )
    assert record.add_result("pt0_engine", image="engine", data={"matches": 0}) is True
    assert record.add_result("pt0_echo", image="test_runner", data={"matches": 0}) is False
    results = {r["name"]: r for r in record.as_dict()["results"]}
    assert results["pt0_echo"]["reason"] == "superseded_digest"
    assert results["pt0_engine"]["image_id"] == PINNED


def test_record_refuses_free_text_and_bad_ids(canary: CanaryEnvironment) -> None:
    record = _record(canary)
    with pytest.raises(RunnerRefused):
        record.observe("x", "two\nlines")
    with pytest.raises(RunnerRefused):
        record.record_image("engine", reference="r", observed="latest", pinned=PINNED)
    with pytest.raises(RunnerRefused):
        RunRecord(run_id="Bad-Id", step_id="S-15", key_ids={})
    with pytest.raises(RunnerRefused):
        RunRecord(run_id="ok", step_id="PT-0", key_ids={})


def test_record_write_checks_credentials_in_memory(tmp_path: Path) -> None:
    canary = CanaryEnvironment.generate()
    leaky = _record(canary)
    leaky.observe("oops", canary.value("MARTES_MP_KEY"))
    with pytest.raises(RunnerRefused) as caught:
        leaky.write(tmp_path / "leak.json", environ=canary.as_environment())
    assert caught.value.name == "MARTES_MP_KEY"
    assert not (tmp_path / "leak.json").exists()
    clean = _record(canary)
    path = clean.write(tmp_path / "rec.json", environ=canary.as_environment())
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(RunnerRefused):
        clean.write(tmp_path / "again.json", environ={})
    with pytest.raises(FileExistsError):
        _record(canary).write(path, environ={})


# ---------------------------------------------------------------------- session


def test_session_start_and_inside(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    session = ProvingSession.start("S-15", staging_root=tmp_path)
    assert re.fullmatch(r"p15[0-9a-z]{12}", session.run_id)
    assert session.staging == tmp_path / "S-15" / session.run_id
    assert session.record.as_dict()["key_ids"] == session.canary.key_ids()
    inside = ProvingSession.inside(
        "S-15", session.run_id, environ=session.canary.as_environment(), staging_root=tmp_path
    )
    assert inside.canary.key_ids() == session.canary.key_ids()
    with pytest.raises(RunnerRefused):
        ProvingSession.inside("S-15", session.run_id, environ={"MARTES_MP_KEY": "real-ish-value"})


def test_session_is_a_structured_input_pass_site() -> None:
    granted = ProvingSession.fixture_pass("canary.request_text")
    assert granted.persist_text == "never" and granted.payload_class == "fixture"
    assert granted.fixture_ids == ("canary.request_text",)


def test_run_ids_are_tag_safe() -> None:
    for step in ("S-15", "S-18", "S-14v"):
        run_id = new_run_id(step)
        assert re.fullmatch(r"[0-9a-z]{1,64}", run_id)


def test_the_offline_guard_refuses_every_live_route() -> None:
    """The autouse guard: no lookup, no non-loopback connect, nothing on 11434."""
    import socket

    with pytest.raises(OSError):
        socket.getaddrinfo("httpbin.org", 443)
    for address in (("93.184.215.14", 443), ("127.0.0.1", 11434)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            with pytest.raises(OSError, match="S-12b network guard"):
                sock.connect(address)
        finally:
            sock.close()
