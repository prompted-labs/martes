"""Batch B (S-13): r11's R11-1 and R11-2 test gaps.

R11-1 drives the live PT-4 leg body (``legs_pt2_pt4._transcribe_pages``) and both leg wrappers over
a fake engine. Only the engine is replaced; the shipped specs, truths, fixtures and the scorer
all run. Model output is synthetic: each page "returns" its own 1.1.0 truth tokens plus one
discriminating token ``a-5``. Under 1.1.0 step 7 drops ``a-5``; under 1.0.0 it yields ``5``. So a
gate scored under the 1.0.0 rule, or a reported score under the 1.1.0 rule, shows in
``model_tokens``, and a swapped truth shows in ``ground_truth_tokens`` (268 against 278).
"""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from martes.contracts import Transcription
from martes.fixtures.loader import package_fixture_manifest
from martes.llm.client import DaemonClient
from martes.state import Database, ensure_ledger, prepare_data_directory
from proving.cases import sessiontags
from proving.cases.pt4score import spec_from_text
from proving.cases.replynames import (
    PAYLOAD_KEY,
    SCHEMA,
    ReplyNameObserver,
    observing,
)
from proving.cases.runner import legs_pt1, legs_pt2_pt4

TRUTH = json.loads(package_fixture_manifest().load("vision.ground_truth.pt4").text())
OLD_TRUTH = json.loads(package_fixture_manifest().load("vision.ground_truth.pt4.v1_0_0").text())
EXTRA = "a-5"


class Canaries:
    def __init__(self, *needles: bytes) -> None:
        self.needles = needles

    def count_bytes(self, data: bytes) -> int:
        return sum(data.count(n) for n in self.needles)


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_ledger(db)
    try:
        yield db
    finally:
        db.close()


def _engine(database: Database, replies: dict[str, list[str]]) -> Any:
    """A fake engine whose chat answers each page with ``replies[page_id]`` (synthetic)."""
    pages = iter(p["page_id"] for p in TRUTH["pages"])

    async def chat(role: str, prompt_id: str, granted: Any, *, output_mode: str) -> Any:
        page_id = next(pages)
        output = Transcription(page_id=page_id, text="page", numeric_tokens=replies[page_id])
        return SimpleNamespace(output=output)

    async def aclose() -> None:
        return None

    registry = SimpleNamespace(
        configured=lambda locality=None: (),
        binding=lambda role: SimpleNamespace(tag="glm-5.3-flash:cloud"),
    )
    client = SimpleNamespace(chat=chat, aclose=aclose, registry=registry)
    return SimpleNamespace(client=client, database=database, run_id="batchb1")


def _ctx(canaries: Canaries) -> Any:
    return SimpleNamespace(
        arg=lambda name, default=None: {"mode": "tool"}.get(name, default),
        session=SimpleNamespace(canaries=lambda: canaries),
        run_id="batchb1",
    )


def _run(monkeypatch: pytest.MonkeyPatch, database: Database, canaries: Canaries) -> Any:
    replies = {p["page_id"]: [*p["tokens"], EXTRA] for p in TRUTH["pages"]}

    async def open_engine(ctx: Any, *, name: str) -> Any:
        assert name == "pt4"
        return _engine(database, replies)

    monkeypatch.setattr(legs_pt2_pt4, "open_engine", open_engine)
    return asyncio.run(legs_pt2_pt4._transcribe_pages(_ctx(canaries), ReplyNameObserver("r")))


def test_the_pt4_leg_gates_on_1_1_0_and_reports_1_0_0(
    monkeypatch: pytest.MonkeyPatch, database: Database
) -> None:
    report = _run(monkeypatch, database, Canaries(b"never-present-canary"))
    rows = report["pages"]
    assert len(rows) == 12 and all(r["call_ok"] for r in rows)
    assert (report["spec_version"], report["reported_spec_version"]) == ("1.1.0", "1.0.0")
    assert report["spec_selftest_problems"] == report["reported_spec_selftest_problems"] == []
    # gate: the 1.1.0 truth (268) under the 1.1.0 rule (a-5 dropped by step 7)
    assert sum(r["ground_truth_tokens"] for r in rows) == 268
    assert sum(r["matched"] for r in rows) == 268
    assert sum(r["model_tokens"] for r in rows) == 268
    # reported: the 1.0.0 truth (278) under the 1.0.0 rule (a-5 yields 5)
    reported = [r["v1_0_0"] for r in rows]
    assert sum(r["ground_truth_tokens"] for r in reported) == 278
    assert sum(r["model_tokens"] for r in reported) == 268 + 12
    old = {p["page_id"]: p["tokens"] for p in OLD_TRUTH["pages"]}
    for row in rows:  # each page against its own 1.0.0 truth
        assert row["v1_0_0"]["ground_truth_tokens"] == len(old[row["page_id"]])
    assert report["numeric_tokens_canary_hits"] == 0
    for row in rows:  # a-5 is outside NUMERIC_FORM: saved by index, length and hash only
        (other,) = row["numeric_tokens_nonconforming"]
        assert (other["index"], other["length"]) == (len(row["numeric_tokens"]), len(EXTRA))


def test_the_pt4_leg_withholds_every_pages_tokens_on_a_canary_hit(
    monkeypatch: pytest.MonkeyPatch, database: Database
) -> None:
    needle = json.dumps(TRUTH["pages"][0]["tokens"][0]).encode()  # one saved token, quoted
    report = _run(monkeypatch, database, Canaries(needle))
    assert report["numeric_tokens_canary_hits"] >= 1
    assert all(r.get("numeric_tokens_withheld") is True for r in report["pages"])
    assert not any("numeric_tokens" in r for r in report["pages"])
    assert not any("numeric_tokens_nonconforming" in r for r in report["pages"])
    assert sum(r["matched"] for r in report["pages"]) == 268  # the scores stay


@pytest.mark.parametrize(
    ("module", "wrapper", "inner"),
    [
        (legs_pt2_pt4, "transcribe_pages", "_transcribe_pages"),
        (legs_pt1, "window_series", "_window_series"),
    ],
)
def test_both_leg_wrappers_gate_the_reply_name_payload(
    monkeypatch: pytest.MonkeyPatch, module: Any, wrapper: str, inner: str
) -> None:
    """R11-1 (G07, F03): the payload leaves each leg only through ``gate``."""

    async def body(ctx: Any, *args: Any) -> dict[str, Any]:
        observer = args[-1]
        observer.roles["ingestion"] = "glm-5.3-flash:cloud"
        return {"window": {}}

    monkeypatch.setattr(module, inner, body)
    args = {"mode": "tool", "role": "ingestion", "per_prompt": "1"}
    ctx = SimpleNamespace(
        arg=lambda name, default=None: args.get(name, default),
        session=SimpleNamespace(canaries=lambda: Canaries(SCHEMA.encode())),
        run_id="batchb1",
    )
    out = asyncio.run(getattr(module, wrapper)(ctx))
    assert out[PAYLOAD_KEY] == {"schema": SCHEMA, "withheld": True, "canary_hits": 1}
    ctx.session = SimpleNamespace(canaries=lambda: Canaries(b"never-present-canary"))
    clean = asyncio.run(getattr(module, wrapper)(ctx))
    assert clean[PAYLOAD_KEY]["canary_hits"] == 0 and "per_role" in clean[PAYLOAD_KEY]


# ----------------------------------------------------------------- R11-2: the observer


class _Binding:
    def __init__(self, tag: str, locality: str = "remote") -> None:
        self.role, self.tag = "embedding" if locality == "local" else "ingestion", tag
        self.spec = SimpleNamespace(locality=locality)


def test_a_local_role_reply_is_never_recorded() -> None:
    observer = ReplyNameObserver("r")
    observer.on_reply(_Binding("embeddinggemma-2:270m", "local"), SimpleNamespace(model_name="x"))
    assert observer.replies == [] and observer.roles == {} and observer.errors == 0


def test_equals_base_tag_is_false_when_the_name_and_the_base_are_both_absent() -> None:
    observer = ReplyNameObserver("r")
    observer.on_reply(_Binding("plain-tag"), SimpleNamespace(model_name=None))  # base: None
    (reply,) = observer.payload()["replies"]
    assert reply["equals_base_tag"] is False and reply["reply_name"] == {"absent": True}


def test_an_exception_in_the_tags_hook_never_reaches_the_product(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sentinel = (object(),)

    async def stub(self: Any) -> Any:
        return sentinel

    class Broken:
        @property
        def registry(self) -> Any:
            raise RuntimeError("registry unreadable")

    monkeypatch.setattr(DaemonClient, "read_tags", stub)
    observer = ReplyNameObserver("r")
    hooked: Any = None
    with observing(observer):
        hooked = DaemonClient.read_tags
        assert asyncio.run(hooked(Broken())) is sentinel
    assert observer.errors == 1 and observer.reads == []


# ----------------------------------------------------------------- R11-2: sessiontags


class _Response:
    def __init__(self, status: int, body: bytes) -> None:
        self.status, self.body = status, body

    def read(self, _n: int) -> bytes:
        return self.body


def _connection(status: int, body: bytes) -> Any:
    class Connection:
        def __init__(self, host: str, port: int) -> None:
            pass

        def request(self, method: str, path: str) -> None:
            pass

        def getresponse(self) -> _Response:
            return _Response(status, body)

        def close(self) -> None:
            pass

    return Connection


@pytest.mark.parametrize("status", [404, 500, 302])
def test_sessiontags_refuses_a_non_200_body(status: int) -> None:
    connect = _connection(status, b'{"models": []}')
    assert sessiontags.read_tags_body(11434, connect=connect) is None
    assert sessiontags.read_tags_body(11434, connect=_connection(200, b"{}")) == b"{}"


def test_the_model_list_hash_does_not_depend_on_listing_order() -> None:
    a = SimpleNamespace(name="b-model", digest="2" * 64)
    b = SimpleNamespace(name="a-model", digest="1" * 64)
    one, two = sessiontags.model_list([a, b]), sessiontags.model_list([b, a])
    assert one == two
    unsorted = "\n".join(f"{e.name} {e.digest}" for e in (a, b)).encode()
    assert one["sha256_name_digest_lines"] != hashlib.sha256(unsorted).hexdigest()


def _per_role(first: str, second: str) -> dict[str, Any]:
    return {
        "tag": {"name": "glm-5.3-flash:cloud"},
        "reads": 2,
        "listed": [True, True],
        "remote_model": [{"name": first}, {"name": second}],
        "remote_host": [{"name": "h"}, {"name": "h"}],
        "digest": [{"name": "d"}, {"name": "d"}],
    }


def test_the_startup_values_are_the_first_read(tmp_path: Path) -> None:
    directory = tmp_path / "reply_names"
    directory.mkdir()
    artifact = {"schema": SCHEMA, "per_role": {"ingestion": _per_role("first", "later")}}
    (directory / "a.json").write_text(json.dumps(artifact), encoding="utf-8")
    entry = SimpleNamespace(
        name="glm-5.3-flash:cloud",
        names=lambda: ("glm-5.3-flash:cloud",),
        remote_model="first",
        remote_fields={"remote_model": "first", "remote_host": "h"},
        digest="d",
    )
    record = sessiontags.session_end(tmp_path, body=b"x", parse=lambda _b: [entry])
    assert record["artifacts"][0]["roles"]["ingestion"]["codes"] == []
    entry.remote_model = "later"
    record = sessiontags.session_end(tmp_path, body=b"x", parse=lambda _b: [entry])
    assert record["artifacts"][0]["roles"]["ingestion"]["codes"] == ["remote_model_changed"]


def test_the_cli_exits_non_zero_when_a_code_is_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "reply_names"
    directory.mkdir()
    artifact = {"schema": SCHEMA, "per_role": {"ingestion": _per_role("first", "first")}}
    (directory / "a.json").write_text(json.dumps(artifact), encoding="utf-8")
    body = json.dumps(
        {
            "models": [
                {
                    "name": "glm-5.3-flash:cloud",
                    "model": "glm-5.3-flash:cloud",
                    "digest": "d" * 64,
                    "modified_at": "2026-11-27T00:00:00Z",
                    "size": 1234,
                    "details": {"format": "gguf", "family": "synthetic"},
                    "remote_model": "other",
                    "remote_host": "h",
                }
            ]
        }
    ).encode()
    monkeypatch.setattr(
        http.client, "HTTPConnection", lambda h, p, timeout: _connection(200, body)(h, p)
    )
    assert sessiontags.main(["--evidence", str(tmp_path), "--out", str(tmp_path / "o1.json")]) == 1
    record = json.loads((tmp_path / "o1.json").read_text())
    assert record["read"] == "ok"
    assert "remote_model_changed" in record["artifacts"][0]["roles"]["ingestion"]["codes"]
    monkeypatch.setattr(
        http.client, "HTTPConnection", lambda h, p, timeout: _connection(500, b"")(h, p)
    )
    assert sessiontags.main(["--evidence", str(tmp_path), "--out", str(tmp_path / "o2.json")]) == 1


# ----------------------------------------------------------------- R11-2: the scorer's pin


def test_spec_from_text_refuses_an_unpinned_version_even_when_the_file_says_it() -> None:
    spec = json.loads(package_fixture_manifest().load("vision.normalisation.pt4").text())
    spec["version"] = "1.2.0"
    with pytest.raises(ValueError, match="version asked for is not pinned"):
        spec_from_text(json.dumps(spec), "1.2.0")
