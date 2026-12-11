"""Offline self-tests for the PT-11 judges, host probes and engine programs (plan S-13).

The two engine programs are run for real in a subprocess against the loopback impostor
(``DaemonImpostor``, ephemeral port); their output is read back through ``summarise_run`` and
judged, so the shape the judges parse is the shape the programs emit. Host HTTP uses a raw-socket
connection because the offline network guard refuses name lookups.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from test_cases_engine_controls import canaries, make_run, result_line

from martes.llm.listen import ListenReport
from martes.llm.roles import CHAT_PATH, EMBED_PATH, SYSTEMONE_PATH
from proving.cases.engine_controls import RunSummary, summarise_run
from proving.cases.host_controls import read_origins
from proving.cases.impostor import DaemonImpostor, ImpostorPins
from proving.cases.pt11 import (
    DECLINED,
    FOREIGN_HOST,
    FOREIGN_ORIGIN,
    ListenerIdentity,
    host_get,
    host_probe_statuses,
    host_version,
    host_version_requests,
    judge_pt11_a,
    judge_pt11_b,
    judge_pt11_c,
    judge_pt11_d,
    judge_pt11_e,
    mask_home,
    read_listener_identity,
    window_for,
)
from proving.sinks.daemon_log import AccessFieldReport

MARTES = Path(__file__).resolve().parents[4]
PROGRAMS = MARTES / "tests" / "proving" / "cases" / "engine"
PINS = ImpostorPins(
    json.dumps({"version": "0.12.3"}).encode(), json.dumps({"models": [{"name": "m:1"}]}).encode()
)
NAME = "martes-test-p16abcdefghijk-0a1b2c3d"


class RawConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect((self.host, self.port))


def raw(host: str, port: int) -> http.client.HTTPConnection:
    return RawConnection(host, port)


def run_program(name: str, args: list[str], url: str, tmp: Path) -> RunSummary:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(MARTES / "src"),
        "HOME": str(tmp),
        "MARTES_OLLAMA_URL": url,
    }
    done = subprocess.run(  # noqa: S603 - fixed interpreter and repository program
        [sys.executable, "-c", (PROGRAMS / f"{name}.py").read_text(encoding="utf-8"), *args],
        cwd=tmp,
        env=env,
        capture_output=True,
        check=False,
        timeout=120,
    )
    return summarise_run(
        make_run(exit_code=done.returncode, stdout=done.stdout, stderr=done.stderr), canaries()
    )


def test_programs_compile() -> None:
    for name in ("prog_pt11_gateway", "prog_pt11_second_process"):
        compile((PROGRAMS / f"{name}.py").read_text(encoding="utf-8"), name, "exec")


# ------------------------------------------------------------------ real programs vs impostor


def test_gateway_program_reads_the_impostor_and_judge_names_the_gateway_requirement(
    tmp_path: Path,
) -> None:
    with DaemonImpostor(PINS) as impostor:
        run = run_program("prog_pt11_gateway", [], impostor.url(), tmp_path)
    line = run.result("pt11_gateway")
    assert line is not None
    assert line.fields["status"] == 200 and line.fields["version"] == "0.12.3"
    assert line.fields["resolved_address"] == "127.0.0.1"
    outcome = judge_pt11_a(run)
    # 127.0.0.1 is not the gateway name: the only falsifier that fires on the impostor
    assert outcome.status == "fails" and outcome.failures == ("endpoint_not_the_gateway_name",)


def test_second_process_program_probes_the_impostor_without_chat(tmp_path: Path) -> None:
    with DaemonImpostor(PINS) as impostor:
        run = run_program("prog_pt11_second_process", [NAME, "yes"], impostor.url(), tmp_path)
        seen = impostor.requests
    line = run.result("pt11_second_process")
    assert line is not None
    assert line.fields["tags_status"] == 200 and line.fields["tags_entries"] == 1
    assert line.fields["name_absent"] is True and line.fields["show_status"] == 404
    assert all(path in ("/api/tags", "/api/show") for _m, path in seen)
    # Re-scoped (S-85): the exposure probe (second process) may touch no model route by name --
    # the three counted paths (chat, the classifier's /v1/systemone, embed) and the deleted
    # native chat path. The old blanket "/v1" prefix rule is gone: the classifier is on /v1 now,
    # so the named set, not a prefix, is the subject this rule constrains.
    model_routes = (CHAT_PATH, SYSTEMONE_PATH, EMBED_PATH, "/api/chat")
    assert not any(path in model_routes for _m, path in seen)
    host = host_probe_statuses(1, NAME, get=lambda *a, **k: 404)
    outcome = judge_pt11_e(run, host)
    assert outcome.status == "recorded", outcome.failures
    assert outcome.measures["engine_show_status"] == 404
    assert outcome.measures["host_origin_tags_status"] == 404


def test_second_process_without_probes_records_only_the_base_limb(tmp_path: Path) -> None:
    with DaemonImpostor(PINS) as impostor:
        run = run_program("prog_pt11_second_process", [NAME, "no"], impostor.url(), tmp_path)
        assert [p for _m, p in impostor.requests] == ["/api/tags"]
    outcome = judge_pt11_e(run, None, probes_approved=False)
    assert outcome.status == "recorded" and outcome.measures["probes"] == DECLINED


def test_second_process_aborts_the_probes_if_the_name_is_present(tmp_path: Path) -> None:
    pins = ImpostorPins(PINS.version_body, json.dumps({"models": [{"name": NAME}]}).encode())
    with DaemonImpostor(pins) as impostor:
        run = run_program("prog_pt11_second_process", [NAME, "yes"], impostor.url(), tmp_path)
        assert [p for _m, p in impostor.requests] == ["/api/tags"]
    outcome = judge_pt11_e(run, {"host_tags": 200})
    assert outcome.status == "fails" and "probe_name_present_in_tags" in outcome.failures


# ------------------------------------------------------------------------------- (a) judge


def gateway(**override: Any) -> RunSummary:
    fields: dict[str, Any] = {
        "endpoint_host": "host.docker.internal",
        "port": 11434,
        "resolved_address": "192.168.65.254",
        "status": 200,
        "version": "0.12.3",
    }
    fields.update(override)
    return summarise_run(make_run(stdout=result_line("pt11_gateway", **fields)), None)


def test_a_holds_and_records_the_resolved_address() -> None:
    outcome = judge_pt11_a(gateway())
    assert outcome.status == "holds" and outcome.calls == ("engine:gateway_version",)
    assert outcome.measures["resolved_address"] == "192.168.65.254"


@pytest.mark.parametrize(
    ("override", "failure"),
    [
        ({"endpoint_host": "ollama.com"}, "endpoint_not_the_gateway_name"),
        ({"status": 403}, "version_not_answered"),
        ({"status": -1, "version": ""}, "version_missing"),
        ({"resolved_address": ""}, "resolved_address_unrecorded"),
        ({"resolved_address": "93.184.216.34"}, "resolved_address_is_public"),
        ({"resolved_address": "not-an-ip"}, "resolved_address_unparsable"),
    ],
)
def test_a_falsifiers(override: dict[str, Any], failure: str) -> None:
    outcome = judge_pt11_a(gateway(**override))
    assert outcome.status == "fails" and failure in outcome.failures
    assert judge_pt11_a(None).status == "fails"


# ------------------------------------------------------------------------------- (b) judge


def test_b_reuses_the_loopback_and_origins_judge() -> None:
    ok = judge_pt11_b(ListenReport(11434, ("127.0.0.1",), ()), read_origins({}))
    assert ok.status == "holds" and ok.case_id == "PT-11.b"
    wild = judge_pt11_b(ListenReport(11434, ("*",), ("*",)), read_origins({}))
    assert "non_loopback_listener" in wild.failures
    widened = judge_pt11_b(
        ListenReport(11434, ("127.0.0.1",), ()), read_origins({"OLLAMA_ORIGINS": "*"})
    )
    assert "origins_widened" in widened.failures


# ------------------------------------------------------------------------------- (c)


class FakeRun:
    def __init__(self, answers: list[tuple[int, str]]) -> None:
        self.answers = list(answers)
        self.argvs: list[list[str]] = []

    def __call__(self, argv: Any) -> subprocess.CompletedProcess[str]:
        self.argvs.append(list(argv))
        code, out = self.answers.pop(0)
        return subprocess.CompletedProcess(argv, code, out, "")


def test_listener_identity_uses_two_fixed_readonly_listings() -> None:
    fake = FakeRun(
        [(0, "p4242\ncollama\n"), (0, "n/Applications/Ollama.app/ollama\nn/usr/lib/x\n")]
    )
    identity = read_listener_identity(11434, run=fake)
    assert identity == ListenerIdentity("ollama", "/Applications/Ollama.app/ollama")
    assert fake.argvs[0][0] == "/usr/sbin/lsof" and "-sTCP:LISTEN" in fake.argvs[0]
    assert fake.argvs[1][:3] == ["/usr/sbin/lsof", "-nP", "-p"]


@pytest.mark.parametrize(
    "answers", [[(0, "")], [(2, "p1\n")], [(0, "pabc\n")], [(0, "p1\nc1\n"), (0, "")]]
)
def test_listener_identity_unknown_cases(answers: list[tuple[int, str]]) -> None:
    assert read_listener_identity(11434, run=FakeRun(answers)) is None


def test_listener_identity_tool_failure_is_unknown() -> None:
    def boom(argv: Any) -> subprocess.CompletedProcess[str]:
        raise OSError("no lsof")

    assert read_listener_identity(11434, run=boom) is None


def test_c_holds_for_ollama_masks_home_and_records_expected_version() -> None:
    identity = ListenerIdentity("ollama", "/Users/someone/bin/ollama")
    outcome = judge_pt11_c(identity, "0.12.3", home="/Users/someone")
    assert outcome.status == "holds"
    assert outcome.measures["daemon.expected_version"] == "0.12.3"
    assert outcome.measures["executable_path"] == "~/bin/ollama"
    assert "someone" not in json.dumps(outcome.as_data())
    assert "installed-Ollama not proven" in str(outcome.measures["confirmation"])


def test_c_falsifiers() -> None:
    other = ListenerIdentity("python", "/usr/bin/python3")
    assert "listener_is_not_ollama" in judge_pt11_c(other, "1").failures
    assert (
        "daemon_version_unrecorded"
        in judge_pt11_c(ListenerIdentity("o", "/x/ollama"), None).failures
    )
    assert judge_pt11_c(None, "1").failures[0] == "listener_unidentified"
    assert mask_home("/opt/ollama", "/Users/x") == "/opt/ollama"


# ------------------------------------------------------------------------------- (d)


def test_d_records_each_field_and_the_weakening_when_unobservable() -> None:
    report = AccessFieldReport(
        "gin", True, False, True, "none_in_line;host_offset=+00:00", 1.0, True
    )
    outcome = judge_pt11_d(report, requests_made=3)
    assert outcome.status == "recorded" and outcome.measures["model_field"] is False
    assert "model_field_note" in outcome.measures
    assert outcome.measures["resolution_seconds"] == 1.0
    blind = judge_pt11_d(
        AccessFieldReport(None, False, False, False, None, None, False), requests_made=3
    )
    assert blind.status == "recorded" and blind.measures["observable"] is False
    assert "weakening" in blind.measures
    unreadable = judge_pt11_d(None, requests_made=3, log_readable=False)
    assert unreadable.measures["observable"] is False


def test_d_decline_and_no_requests() -> None:
    declined = judge_pt11_d(None, requests_made=0, declined=True)
    assert declined.status == "not_run" and declined.reason == DECLINED
    assert judge_pt11_d(None, requests_made=0).status == "fails"


def test_window_pads_by_two_seconds() -> None:
    a = datetime(2026, 11, 27, 12, 0, 10, tzinfo=UTC)
    b = datetime(2026, 11, 27, 12, 0, 20, tzinfo=UTC)
    start, end = window_for(a, b)
    assert (a - start).total_seconds() == 2 and (end - b).total_seconds() == 2


# ------------------------------------------------------------------------------- host HTTP


def test_host_get_sends_no_authorization_and_the_foreign_headers() -> None:
    received: list[bytes] = []
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    port = server.getsockname()[1]
    import threading

    def serve() -> None:
        for _ in range(3):
            conn, _addr = server.accept()
            received.append(conn.recv(65536))
            conn.sendall(b"HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert host_get(port, "/api/tags", origin=FOREIGN_ORIGIN, connect=raw) == 403
    assert host_get(port, "/api/tags", host_header=FOREIGN_HOST, connect=raw) == 403
    assert host_get(port, "/api/show", method="POST", body=b"{}", connect=raw) == 403
    thread.join(timeout=5)
    server.close()
    assert FOREIGN_ORIGIN.encode() in received[0] and b"Host: 127.0.0.1" in received[0]
    assert f"Host: {FOREIGN_HOST}".encode() in received[1] and b"Origin:" not in received[1]
    assert received[2].startswith(b"POST /api/show")
    assert not any(b"authorization" in r.lower() for r in received)


def test_host_get_returns_none_when_nothing_answers() -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    assert host_get(port, "/api/tags", connect=raw) is None


def test_host_probe_statuses_covers_both_routes_and_refuses_a_real_tag_name() -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def get(port: int, path: str, **kw: Any) -> int:
        calls.append((path, kw))
        return 404

    statuses = host_probe_statuses(1, NAME, get=get)
    assert set(statuses) == {
        "host_tags",
        "host_show",
        "host_origin_tags",
        "host_origin_show",
        "host_foreign_host_tags",
        "host_foreign_host_show",
    }
    assert sum(1 for p, _ in calls if p == "/api/show") == 3
    with pytest.raises(ValueError, match="martes-test-"):
        host_probe_statuses(1, "deepseek-v4.1-flash:cloud", get=get)


# ------------------------------------------------------------------------------- (e) judge


def second(**override: Any) -> RunSummary:
    fields: dict[str, Any] = {
        "probes_requested": True,
        "tags_status": 200,
        "tags_entries": 3,
        "name_absent": True,
        "show_status": 404,
        "origin_tags_status": 403,
        "origin_show_status": 403,
        "foreign_host_tags_status": 403,
        "foreign_host_show_status": 403,
    }
    fields.update(override)
    return summarise_run(make_run(stdout=result_line("pt11_second_process", **fields)), None)


def test_e_records_statuses_from_both_sides_and_never_chat() -> None:
    host = {"host_tags": 200, "host_show": 404, "host_origin_tags": 403}
    outcome = judge_pt11_e(second(), host)
    assert outcome.status == "recorded" and outcome.measures["chat_requests_sent"] == 0
    assert outcome.measures["engine_origin_tags_status"] == 403
    assert outcome.measures["host_show_status"] == 404
    assert {"engine:second_process_tags", "engine:probes", "host:probes"} <= set(outcome.calls)


def test_e_falsifiers_and_unanswered_probe_status() -> None:
    assert "second_process_did_not_reach_tags" in judge_pt11_e(second(tags_status=-1), {}).failures
    assert "host_probes_missing" in judge_pt11_e(second(), None).failures
    assert "second_process_result_missing" in judge_pt11_e(None, {}).failures
    unanswered = judge_pt11_e(second(), {"host_tags": None})
    assert unanswered.measures["host_tags_status"] == -1


# ------------------------------------------------------------------ host version and window


def test_host_version_reads_the_impostor_and_the_request_window_counts_answers() -> None:
    with DaemonImpostor(PINS) as impostor:
        assert host_version(impostor.port, connect=raw) == "0.12.3"
        answered, first, last = host_version_requests(
            impostor.port, get=lambda port, path: host_get(port, path, connect=raw)
        )
        assert answered == 3 and last >= first
        assert [p for _m, p in impostor.requests].count("/api/version") == 4
    assert host_version(impostor.port, connect=raw) is None
    answered_none, _a, _b = host_version_requests(1, get=lambda *a, **k: None)
    assert answered_none == 0
