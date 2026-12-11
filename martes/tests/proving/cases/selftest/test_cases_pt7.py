"""Offline self-tests for the PT-7 judges, program and leg (plan S-13).

* (a) and (b): ``prog_pt7_oxigraph`` runs for real in a subprocess (the engine's ``pyoxigraph``; no
  network), its output is read back through ``summarise_run`` and judged, so the shape the judge
  parses is the shape the program emits and the product's real Oxigraph answers the queries.
* (c): the leg runs the real C-04 ``internal``-zone transport against a loopback fake Qdrant (auth
  header, collection, upsert, scroll and count with a ``must`` filter); a fake that skips the
  filter or the key check makes the judge fail.
Falsifiers are then planted into recorded-shape copies.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from test_cases_engine_controls import make_run

from proving.cases.engine_controls import RunSummary, summarise_run
from proving.cases.legs import LegContext
from proving.cases.pt7 import (
    OXIGRAPH_QUERIES,
    judge_pt7_a,
    judge_pt7_b,
    judge_pt7_c,
)
from proving.cases.runner import legs_pt7
from proving.runner.canary_env import CanaryEnvironment
from proving.runner.session import ProvingSession

MARTES = Path(__file__).resolve().parents[4]
PROGRAM = MARTES / "tests" / "proving" / "cases" / "engine" / "prog_pt7_oxigraph.py"
GOOD_KEY = "CANARY-" + "k" * 40


@pytest.fixture(scope="module")
def program_run(tmp_path_factory: pytest.TempPathFactory) -> RunSummary:
    home = tmp_path_factory.mktemp("pt7home")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(MARTES / "src"),
        "HOME": str(home),
    }
    done = subprocess.run(  # noqa: S603 - fixed interpreter and repository program
        [sys.executable, "-c", PROGRAM.read_text(encoding="utf-8")],
        cwd=home,
        env=env,
        capture_output=True,
        check=False,
        timeout=180,
    )
    run = make_run(exit_code=done.returncode, stdout=done.stdout, stderr=done.stderr)
    return summarise_run(run, None)


def with_fields(run: RunSummary, command: str, **changes: Any) -> RunSummary:
    results = tuple(
        dataclasses.replace(r, fields={**r.fields, **changes}) if r.command == command else r
        for r in run.results
    )
    return dataclasses.replace(run, results=results)


# ------------------------------------------------------------------------------- (a), (b)


def test_program_compiles_and_runs_clean(program_run: RunSummary) -> None:
    compile(PROGRAM.read_text(encoding="utf-8"), "prog_pt7_oxigraph", "exec")
    assert program_run.exit_code == 0 and program_run.unadmitted == 0


def test_a_holds_over_the_real_store(program_run: RunSummary) -> None:
    out = judge_pt7_a(program_run)
    assert out.status == "holds", out
    assert out.measures["queries"] == len(OXIGRAPH_QUERIES) == 9


def test_a_not_run_never_holds() -> None:
    out = judge_pt7_a(None)
    assert out.status != "holds" and not out.calls


@pytest.mark.parametrize("name", OXIGRAPH_QUERIES)
def test_a_each_mismatch_fails(program_run: RunSummary, name: str) -> None:
    broken = with_fields(program_run, "pt7_oxigraph_a", **{f"{name}_match": False})
    assert f"rows_differ_{name}" in judge_pt7_a(broken).failures
    counted = with_fields(program_run, "pt7_oxigraph_a", **{f"{name}_rows": 99})
    assert f"row_count_differs_{name}" in judge_pt7_a(counted).failures


def test_a_substitution_read_as_query_text_fails(program_run: RunSummary) -> None:
    broken = with_fields(program_run, "pt7_oxigraph_a", substitution_is_data_not_query_text_rows=3)
    assert "substitution_interpreted_as_query_text" in judge_pt7_a(broken).failures


def test_a_missing_queries_fail(program_run: RunSummary) -> None:
    assert (
        "query_count_unexpected"
        in judge_pt7_a(with_fields(program_run, "pt7_oxigraph_a", queries=4)).failures
    )


def test_b_records_the_real_second_open_behaviour(program_run: RunSummary) -> None:
    out = judge_pt7_b(program_run)
    assert out.status == "recorded", out
    assert out.measures["same_process_second_open"] == "OSError"
    assert out.measures["second_process_open"] == "OSError"
    assert out.measures["reopen_after_release"] == "opened"
    assert out.measures["data_survives_reopen"] is True
    assert "tmp" not in json.dumps(dict(out.measures))  # the store path never leaks


def test_b_not_run_and_lost_data_never_pass(program_run: RunSummary) -> None:
    assert judge_pt7_b(None).status != "recorded"
    lost = with_fields(program_run, "pt7_oxigraph_b", data_survives_reopen=False)
    assert judge_pt7_b(lost).status == "fails"
    unseen = with_fields(program_run, "pt7_oxigraph_b", second_process_open="")
    assert "outcome_not_observed_second_process_open" in judge_pt7_b(unseen).failures


def test_b_records_whatever_the_store_does(program_run: RunSummary) -> None:
    other = with_fields(
        program_run,
        "pt7_oxigraph_b",
        same_process_second_open="opened",
        second_process_open="timeout",
    )
    assert judge_pt7_b(other).status == "recorded"


# ------------------------------------------------------------------------------------ (c)


class FakeQdrant(ThreadingHTTPServer):
    """A loopback Qdrant: ``api-key`` auth, collections, upsert, scroll and count with filters."""

    def __init__(self, *, honour_filter: bool = True, check_key: bool = True) -> None:
        self.points: list[dict[str, Any]] = []
        self.honour_filter = honour_filter
        self.check_key = check_key
        server = self

        class Handler(BaseHTTPRequestHandler):
            def _send(self, status: int, body: dict[str, Any]) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _body(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(length) or b"{}") if length else {}

            def _handle(self) -> None:
                if server.check_key and self.headers.get("api-key") != GOOD_KEY:
                    self._send(403, {"status": {"error": "forbidden"}})
                    return
                body = self._body()
                path = self.path.split("?", 1)[0]
                if self.command == "PUT" and path.endswith("/points"):
                    server.points = list(body["points"])
                    self._send(200, {"result": {"status": "completed"}})
                elif self.command == "POST" and path.endswith("/points/scroll"):
                    self._send(200, {"result": {"points": server.select(body)}})
                elif self.command == "POST" and path.endswith("/points/count"):
                    self._send(200, {"result": {"count": len(server.select(body))}})
                else:
                    self._send(200, {"result": True})

            do_GET = do_PUT = do_POST = do_DELETE = _handle  # noqa: N815

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        super().__init__(("127.0.0.1", 0), Handler)

    def select(self, body: dict[str, Any]) -> list[dict[str, Any]]:
        must = (body.get("filter") or {}).get("must") or []
        if not self.honour_filter:
            must = must[:1]
        return [
            p
            for p in self.points
            if all(p["payload"].get(c["key"]) == c["match"]["value"] for c in must)
        ]


@contextmanager
def serving(server: FakeQdrant, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(legs_pt7, "BASE", f"http://127.0.0.1:{server.server_address[1]}")
    try:
        yield
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def run_leg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, server: FakeQdrant) -> dict[str, Any]:
    env = CanaryEnvironment.generate().as_environment()
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("MARTES_QDRANT_KEY", GOOD_KEY)
    session = ProvingSession.inside("S-23", "p23offlinetest1", environ=env)
    ctx = LegContext(session=session, args={}, layer=None, scratch=tmp_path)
    with serving(server, monkeypatch):
        report = asyncio.run(legs_pt7.qdrant_key_and_filter(ctx))
    return dict(report)


def test_c_holds_against_a_faithful_qdrant(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = run_leg(tmp_path, monkeypatch, FakeQdrant())
    out = judge_pt7_c(report)
    assert out.status == "holds", (out, report)
    assert report["filter_ids"] == report["expected_ids"] == "1,2"
    assert report["total_count"] == 6 and report["filter_count"] == 2
    assert GOOD_KEY not in json.dumps(report)


def test_c_fails_when_the_filter_is_not_applied_to_both_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = run_leg(tmp_path, monkeypatch, FakeQdrant(honour_filter=False))
    out = judge_pt7_c(report)
    assert out.status == "fails" and "filter_returned_other_points" in out.failures


def test_c_fails_when_qdrant_does_not_check_the_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = run_leg(tmp_path, monkeypatch, FakeQdrant(check_key=False))
    out = judge_pt7_c(report)
    assert out.status == "fails"
    assert "request_without_valid_key_not_refused_keyless_list_status" in out.failures
    assert "keyless_request_returned_points" in out.failures


def good_c() -> dict[str, Any]:
    return {
        "pinned_non_global": True,
        "keyless_list_status": 403,
        "keyless_create_status": 403,
        "keyless_scroll_status": 403,
        "keyless_scroll_returned_points": 0,
        "wrong_key_list_status": 401,
        "keyed_create_status": 200,
        "keyed_upsert_status": 200,
        "filter_status": 200,
        "filter_ids": "1,2",
        "expected_ids": "1,2",
        "filter_count_status": 200,
        "filter_count": 2,
        "total_count_status": 200,
        "total_count": 6,
        "points_stored": 6,
        "delete_status": 200,
    }


def test_c_not_run_never_holds() -> None:
    out = judge_pt7_c(None)
    assert out.status != "holds" and not out.calls
    assert judge_pt7_c(good_c()).status == "holds"


@pytest.mark.parametrize(
    ("changes", "failure"),
    [
        ({"pinned_non_global": False}, "qdrant_endpoint_global_or_unpinned"),
        ({"keyless_list_status": -1}, "not_answered_by_qdrant_keyless_list_status"),
        (
            {"keyless_create_status": 200},
            "request_without_valid_key_not_refused_keyless_create_status",
        ),
        (
            {"keyless_scroll_status": 404},
            "request_without_valid_key_not_refused_keyless_scroll_status",
        ),
        (
            {"wrong_key_list_status": 200},
            "request_without_valid_key_not_refused_wrong_key_list_status",
        ),
        ({"keyless_scroll_returned_points": 2}, "keyless_request_returned_points"),
        ({"keyed_create_status": 500}, "keyed_control_failed"),
        ({"keyed_upsert_status": -1}, "keyed_control_failed"),
        ({"filter_status": 500}, "filter_query_failed"),
        ({"filter_ids": "1,2,3"}, "filter_returned_other_points"),
        ({"filter_ids": ""}, "filter_returned_other_points"),
        ({"total_count": 2}, "collection_not_populated"),
        ({"filter_count": 3}, "filter_count_differs"),
        (
            {"expected_ids": "1,2,3,4,5,6", "filter_ids": "1,2,3,4,5,6", "filter_count": 6},
            "filter_not_discriminating",
        ),
    ],
)
def test_c_each_falsifier_fails(changes: dict[str, Any], failure: str) -> None:
    out = judge_pt7_c({**good_c(), **changes})
    assert out.status == "fails" and failure in out.failures, out
