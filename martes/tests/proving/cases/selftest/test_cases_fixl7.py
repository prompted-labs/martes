"""fixL7 batch A (S-13): the reply-name observer (S-19 security ruling, section 2), the PT-4
numeric-token save, and the FU-M0-26 gaps (refused retry count, C15).

The observer is driven over a **real** ``DaemonClient`` whose daemon is the S-06 loopback
stand-in (``tests/unit/llm/llm_support.py``, read-only): the product's own chat path, reply-model
check, ledger and model-list read all run; only the wire is local.
"""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import importlib.util
import json
import logging
import sys
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from martes.audit import read_key_file, read_rows
from martes.egress import load_package_policy
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import DaemonClient, LedgeredModel
from martes.llm.prompts import package_prompt_registry
from martes.obs import run_scope
from martes.state import Database, ensure_ledger, prepare_data_directory, read_llm_calls
from proving.cases import counts, replynames
from proving.cases.counts import bracketed_leg_call
from proving.cases.pt2_pt4 import judge_pt4
from proving.cases.replynames import (
    PAYLOAD_KEY,
    SCHEMA,
    ReplyNameObserver,
    base_tag,
    gate,
    name_fact,
    observing,
    stage,
)
from proving.cases.runner.legs_pt1 import Engine, pair_fixtures, refused_retries, run_calls
from proving.cases.runner.legs_pt2_pt4 import NUMERIC_FORM, gate_tokens, numeric_token_facts
from proving.runner.record import _check_json

MARTES = Path(__file__).resolve().parents[4]


def _load_llm_support() -> Any:
    path = MARTES / "tests" / "unit" / "llm" / "llm_support.py"
    spec = importlib.util.spec_from_file_location("llm_support", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("llm_support", module)
    spec.loader.exec_module(module)
    return module


support = _load_llm_support()
REMOTE_MODEL = "glm-5.3-flash"
REMOTE_HOST = "https://ollama.com:443"
PROVIDER_NAME = "zz-provider-reported-7"
"""A reply name equal to nothing configured; it must reach only the gated payload."""


@pytest.fixture(autouse=True)
def _registry() -> Iterator[None]:
    with support.clean_registry():
        yield


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_ledger(db)
    try:
        yield db
    finally:
        db.close()


class Canaries:
    def __init__(self, *values: str) -> None:
        self.values = [v.encode() for v in values]

    def count_bytes(self, data: bytes) -> int:
        return sum(data.count(v) for v in self.values)


def _ingestion_prompt() -> str:
    known = set(package_fixture_manifest().ids(""))
    return next(
        p
        for p in sorted(package_prompt_registry().ids())
        if package_prompt_registry().get(p).role == "ingestion"
        and set(pair_fixtures(p, 1)) <= known
    )


def _drive(
    tmp_path: Path,
    database: Database,
    replies: list[Any],
    *,
    observer: ReplyNameObserver | None,
    remote_fields: Mapping[str, str] | None = None,
) -> tuple[list[dict[str, Any]], Any]:
    """One ``run_calls`` chat on the ingestion role over a real client (observed or not)."""
    prompt_id = _ingestion_prompt()

    async def main() -> tuple[list[dict[str, Any]], Any]:
        daemon = support.LoopbackDaemon()
        daemon.tags.append(
            support.tags_entry(support.REMOTE_TAG, digest=None, **dict(remote_fields or {}))
        )
        daemon.chat_replies.extend(replies)
        async with daemon:
            config = support.load_site(
                tmp_path, daemon.url, support.site_text(data_dir=tmp_path / "data")
            )
            audit = support.audit_writer(
                database, tmp_path / "secrets" / "audit.key", tmp_path / "data"
            )
            client = await DaemonClient.start(
                config, policy=load_package_policy(), audit=audit, database=database
            )
            try:
                with run_scope(support.RUN_ID) as run_id:
                    engine = Engine(client, database, audit, config, run_id)
                    facts, _ = await run_calls(
                        engine, "ingestion", prompt_id, "tool", [1], observer=observer
                    )
            finally:
                await client.aclose()
        return facts, daemon

    if observer is None:
        return asyncio.run(main())
    with observing(observer):
        return asyncio.run(main())


def _invalid(model: str) -> Any:
    return support.tool_reply(model, {})


_REFERENCE = Path(__file__).resolve().parents[3] / "unit" / "prompts" / "s08_reference_outputs.json"


def _valid(model: str) -> Any:
    """The shipped reference ClaimSet for ``contracts.claim_set.01`` (the drive's fixture)."""
    reference = json.loads(_REFERENCE.read_text(encoding="utf-8"))["contracts.claim_set.01"]
    return support.tool_reply(model, reference)


# ----------------------------------------------------------------- name facts


@pytest.mark.parametrize(
    "value",
    ["glm-5.3-flash", "glm-5.3-flash:cloud", "a/b_c.d:e-f", "x" * 128],
)
def test_a_conforming_name_is_recorded_verbatim(value: str) -> None:
    assert name_fact(value) == {"name": value}


@pytest.mark.parametrize(
    "value",
    ["", "x" * 129, "glm 5", "glm\n5", "glmé", "glm;rm", 'a"b', "‮gl", 7],
)
def test_any_other_name_is_recorded_by_length_and_sha256_only(value: object) -> None:
    fact = name_fact(value)
    text = value if isinstance(value, str) else repr(value)
    data = text.encode("utf-8", "surrogatepass")
    assert fact == {
        "nonconforming": True,
        "length": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    assert len(text) < 3 or text not in json.dumps(fact)


def test_an_absent_name_is_absent() -> None:
    assert name_fact(None) == {"absent": True}


@pytest.mark.parametrize(
    ("tag", "base"),
    [
        ("glm-5.3-flash:cloud", "glm-5.3-flash"),  # the site's form
        ("glm-5.3-flash:CLOUD", "glm-5.3-flash"),  # case-insensitive
        ("deepseek-v4.1-flash:cloud", "deepseek-v4.1-flash"),
        ("llama3:local", "llama3"),  # local is a source suffix too
        ("llama3:8b-cloud", "llama3:8b"),  # legacy -cloud after a colon
        ("llama3:8b-CLOUD", "llama3:8b"),
        ("a:b:cloud", "a:b"),  # split at the LAST colon
        ("deepseek-v4.1-flash-cloud", None),  # bare -cloud, no colon: not a source
        ("x-cloud", None),
        ("embeddinggemma-2:270m", None),  # a plain tag
        ("glm", None),
        (":cloud", None),  # empty base
        ("x:-cloud", None),  # legacy form with nothing before -cloud
        ("x:cloud:cloud", None),  # nested suffixes rejected
        ("x:8b-cloud:local", None),
        ("x:cloudy", None),
    ],
)
def test_base_tag_follows_the_daemons_verified_rule(tag: str, base: str | None) -> None:
    assert base_tag(tag) == base


# ----------------------------------------------------------------- the observer over the product


def test_the_observer_records_the_reply_name_and_the_tags_fields_on_the_real_path(
    tmp_path: Path, database: Database, caplog: pytest.LogCaptureFixture
) -> None:
    """The reply reports ``remote_model`` (the tag's base). Under S-19 option B the product admits
    a reply named in {tag, base(tag)}: an invalid reply, then a valid one, both naming the base,
    give a valid result after one retry (two chat POSTs). The observer saw both replies and the
    start-up model-list read."""
    caplog.set_level(logging.DEBUG)
    observer = ReplyNameObserver(support.RUN_ID)
    fields = {"remote_model": REMOTE_MODEL, "remote_host": REMOTE_HOST}
    replies = [_invalid(REMOTE_MODEL), _valid(REMOTE_MODEL)]
    facts, daemon = _drive(tmp_path, database, replies, observer=observer, remote_fields=fields)
    (entry,) = facts
    assert entry["valid"] is True and entry["reason_code"] is None, entry
    assert entry["ledger_rows"] == 2 and entry["retries"] == 1
    assert daemon.paths("POST").count("/v1/chat/completions") == 2
    payload = observer.payload()
    first, second = payload["replies"]
    for reply in (first, second):
        assert reply["reply_name"] == {"name": REMOTE_MODEL} and reply["role"] == "ingestion"
        assert reply["equals_tag"] is False and reply["equals_base_tag"] is True
        assert reply["equals_remote_model"] is True and reply["run_id"] == support.RUN_ID
        assert reply["call"].endswith("#1")
    assert (first["request"], second["request"]) == (1, 2)
    role = payload["per_role"]["ingestion"]
    assert role["measured"] and role["replies"] == 2 and role["distinct_reply_names"] == 1
    assert role["remote_model"] == [{"name": REMOTE_MODEL}]
    assert role["remote_host"] == [{"name": REMOTE_HOST}]
    assert role["reads"] == payload["tags_reads"] == 1 and role["listed"] == [True]
    assert role["remote_fields_changed_between_reads"] is None
    assert payload["per_role"]["martes"]["measured"] is False  # not reached: "not measured"
    assert payload["observer_errors"] == 0


def test_a_reply_named_outside_the_tag_and_its_base_is_refused_on_the_retry(
    tmp_path: Path, database: Database, caplog: pytest.LogCaptureFixture
) -> None:
    """A name in neither {tag, base(tag)}: the retry is refused
    (``pass_content_history_reply_model``); one chat POST, the refused retry counts 1."""
    caplog.set_level(logging.DEBUG)
    observer = ReplyNameObserver(support.RUN_ID)
    replies = [_invalid(PROVIDER_NAME), _valid(PROVIDER_NAME)]
    facts, daemon = _drive(tmp_path, database, replies, observer=observer)
    (entry,) = facts
    assert entry["valid"] is False
    assert entry["reason_code"] == "pass_content_history_reply_model", entry
    assert entry["ledger_rows"] == 1 and entry["retries"] == 1
    assert daemon.paths("POST").count("/v1/chat/completions") == 1
    (reply,) = observer.payload()["replies"]
    assert reply["equals_tag"] is False and reply["equals_base_tag"] is False
    assert reply["reply_name"] == {"name": PROVIDER_NAME}


def test_the_observer_changes_nothing_and_writes_no_name_to_the_product_sinks(
    tmp_path: Path, database: Database, caplog: pytest.LogCaptureFixture
) -> None:
    """Invariant 4 (closed record): with or without the observer, the product refuses the same
    way, and the provider-reported name is in no log line, ledger row or audit row."""
    caplog.set_level(logging.DEBUG)
    observed, _ = _drive(
        tmp_path / "a", database, [_invalid(PROVIDER_NAME)], observer=ReplyNameObserver("r")
    )
    (tmp_path / "b").mkdir()
    plain_db = Database.open(prepare_data_directory(tmp_path / "b" / "data"))
    try:
        ensure_ledger(plain_db)
        plain, _ = _drive(tmp_path / "b", plain_db, [_invalid(PROVIDER_NAME)], observer=None)
    finally:
        plain_db.close()
    keys = ("valid", "reason_code", "error_type", "ledger_rows", "retries")
    assert [{k: e[k] for k in keys} for e in observed] == [{k: e[k] for k in keys} for e in plain]
    assert PROVIDER_NAME not in caplog.text
    rows = read_llm_calls(database, run_id=support.RUN_ID)
    assert rows and PROVIDER_NAME not in json.dumps([dict(r) for r in rows], default=str)
    key = read_key_file(tmp_path / "a" / "secrets" / "audit.key", data_dir=tmp_path / "a" / "data")
    audit = read_rows(database, key)
    assert PROVIDER_NAME not in json.dumps([r.fields for r in audit], default=str)
    source = Path(replynames.__file__).read_text(encoding="utf-8")
    assert "import martes.obs" not in source and "from martes.obs" not in source
    assert "logging" not in source


def _request(self: object) -> Any:
    request: Any = LedgeredModel.request
    return request(self, [], None, None)


def test_observing_restores_the_product_methods_and_never_raises_into_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sentinel = object()

    async def stub_request(self: Any, *args: Any, **kwargs: Any) -> Any:
        return sentinel

    monkeypatch.setattr(LedgeredModel, "request", stub_request)
    original_tags = DaemonClient.read_tags
    observer = ReplyNameObserver("r")
    with observing(observer):
        assert LedgeredModel.request is not stub_request
        # a binding the observer cannot read: counted as an observer error, response unchanged
        assert asyncio.run(_request(object())) is sentinel
    assert LedgeredModel.request is stub_request and DaemonClient.read_tags is original_tags
    assert observer.errors == 1 and observer.replies == []


def test_a_change_of_remote_fields_between_reads_and_distinct_names_are_counted() -> None:
    class Binding:
        role, tag = "ingestion", "glm-5.3-flash:cloud"

        class spec:  # noqa: N801
            locality = "remote"

    class Entry:
        def __init__(self, name: str, model: str) -> None:
            self.name, self.remote_model = name, model
            self.remote_fields = {"remote_model": model, "remote_host": "h"}

    class Registry:
        def configured(self, locality: str) -> tuple[Any, ...]:
            return (Binding,) if locality == "remote" else ()

    class Client:
        registry = Registry()

    class Reply:
        def __init__(self, name: str | None) -> None:
            self.model_name = name

    observer = ReplyNameObserver("r", daemon_version="0.40.19")
    observer.on_tags(Client, [Entry(Binding.tag, "glm-5.3-flash")])
    observer.begin_call("p#1")
    observer.on_reply(Binding, Reply("glm-5.3-flash"))
    observer.on_reply(Binding, Reply("glm-5.3-flash:cloud"))
    observer.on_tags(Client, [Entry(Binding.tag, "glm-5.4")])
    observer.begin_call("p#2")
    observer.on_reply(Binding, Reply("glm-5.4"))
    payload = observer.payload()
    role = payload["per_role"]["ingestion"]
    assert role["distinct_reply_names"] == 3 and role["replies"] == 3
    assert (role["equals_tag"], role["equals_base_tag"], role["equals_remote_model"]) == (1, 1, 2)
    assert role["remote_fields_changed_between_reads"] is True and role["reads"] == 2
    assert [r["request"] for r in payload["replies"]] == [1, 2, 1]
    assert payload["replies"][2]["equals_remote_model"] is True  # against the latest read
    assert payload["replies"][1]["equals_remote_model"] is False
    observer.on_reply(Binding, Reply(None))
    assert observer.payload()["replies"][3]["reply_name"] == {"absent": True}
    assert payload["daemon_version"] == {"name": "0.40.19"}
    allowed = {
        "call",
        "request",
        "role",
        "run_id",
        "daemon_version",
        "reply_name",
        "equals_tag",
        "equals_base_tag",
        "equals_remote_model",
    }
    assert all(set(r) == allowed for r in payload["replies"])


# ----------------------------------------------------------------- the two canary gates


def _payload(name: str = "glm-5.3-flash") -> dict[str, Any]:
    observer = ReplyNameObserver("r")
    observer.roles["ingestion"] = "glm-5.3-flash:cloud"
    observer.replies.append(
        {
            "call": "p#1",
            "request": 1,
            "role": "ingestion",
            "run_id": "r",
            "daemon_version": None,
            "_name": name,
            "reply_name": name_fact(name),
            "equals_tag": False,
            "equals_base_tag": True,
            "equals_remote_model": None,
        }
    )
    return observer.payload()


def test_the_leg_gate_withholds_every_name_on_a_canary_hit() -> None:
    assert gate(_payload(), Canaries("sk-none"))["canary_hits"] == 0
    withheld = gate(_payload("sk-canary-1"), Canaries("sk-canary-1"))
    assert withheld == {"schema": SCHEMA, "withheld": True, "canary_hits": 1}


def test_stage_writes_the_artifact_only_after_both_scans_are_zero(tmp_path: Path) -> None:
    clean = Canaries("sk-none")
    report = {"window": {}, PAYLOAD_KEY: gate(_payload(), clean)}
    out = stage(report, canaries=clean, evidence=tmp_path, run_id="run1", label="pt1cglm")
    summary = out["reply_names_artifact"]
    assert PAYLOAD_KEY not in out and out["window"] == {}
    assert summary["staged"] is True and summary["artifact"] == "reply_names/run1-pt1cglm.json"
    written = (tmp_path / "reply_names" / "run1-pt1cglm.json").read_bytes()
    assert hashlib.sha256(written).hexdigest() == summary["sha256"]  # a plain shasum checks it
    assert written.endswith(b"}\n")
    assert json.loads(written)["replies"][0]["reply_name"] == {"name": "glm-5.3-flash"}
    assert (tmp_path / "reply_names" / "run1-pt1cglm.json").stat().st_mode & 0o777 == 0o600
    assert "glm-5.3-flash" not in json.dumps(summary)  # the outcome holds no name
    _check_json(summary, "measures.reply_names")  # record-safe keys and values
    again = stage(report, canaries=clean, evidence=tmp_path, run_id="run1", label="pt1cglm")
    assert again["reply_names_artifact"]["reason"] == "reply_names_artifact_exists"


@pytest.mark.parametrize(
    ("payload", "host", "evidence", "reason"),
    [
        (None, "sk-none", True, "reply_names_missing"),
        ({"schema": "other/1"}, "sk-none", True, "reply_names_missing"),
        (
            {"schema": SCHEMA, "withheld": True, "canary_hits": 2},
            "sk-none",
            True,
            "withheld_in_leg",
        ),
        ("ungated", "sk-none", True, "withheld_in_leg"),
        ("gated", "glm-5.3", True, "withheld_on_host_canary_hits"),
        ("gated", "sk-none", False, "no_evidence_directory"),
    ],
)
def test_stage_never_writes_on_any_other_path(
    tmp_path: Path, payload: Any, host: str, evidence: bool, reason: str
) -> None:
    if payload == "gated":
        payload = gate(_payload(), Canaries("sk-none"))
    elif payload == "ungated":
        payload = _payload()  # never passed the leg's gate: no canary_hits 0
    report: dict[str, Any] = {} if payload is None else {PAYLOAD_KEY: payload}
    out = stage(
        report,
        canaries=Canaries(host),
        evidence=tmp_path if evidence else None,
        run_id="run1",
        label="pt4",
    )
    summary = out["reply_names_artifact"]
    assert summary["staged"] is False and summary["reason"].startswith(reason), summary
    assert not (tmp_path / "reply_names").exists()
    assert "glm-5.3-flash" not in json.dumps(out)


# ----------------------------------------------------------------- PT-4 numeric tokens


@pytest.mark.parametrize("token", ["12", "1.5", "−3", "12,000", "2.0e-3", "45%", "(4)"])
def test_a_numeric_token_is_kept_verbatim(token: str) -> None:
    assert NUMERIC_FORM.fullmatch(token)
    assert numeric_token_facts([token]) == {
        "numeric_tokens": [token],
        "numeric_tokens_nonconforming": [],
    }


@pytest.mark.parametrize("token", ["abc", "e", "12 kg", "one2three", "1" * 65, " 1", "1\n"])
def test_any_other_token_is_kept_by_index_length_and_hash_only(token: str) -> None:
    facts = numeric_token_facts(["7", token])
    data = token.encode()
    assert facts["numeric_tokens"] == ["7"]
    assert facts["numeric_tokens_nonconforming"] == [
        {"index": 1, "length": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    ]


def test_page_tokens_are_withheld_on_a_canary_hit_and_reach_the_pt4_measures() -> None:
    rows: list[dict[str, Any]] = [{"page_id": "p1", **numeric_token_facts(["12", "sk-9"])}]
    assert gate_tokens(rows, Canaries("sk-none")) == 0 and rows[0]["numeric_tokens"] == ["12"]
    hit = [{"page_id": "p1", **numeric_token_facts(["12", "777"])}]
    assert gate_tokens(hit, Canaries("777")) == 1
    assert hit == [{"page_id": "p1", "numeric_tokens_withheld": True}]
    page = {
        "page_id": "p1",
        "matched": 1,
        "ground_truth_tokens": 1,
        "model_tokens": 1,
        "call_ok": True,
        "source_stem": "s",
        "paired_image_matches_page": True,
        **numeric_token_facts(["12", "abc"]),
    }
    out = judge_pt4({"pages": [page], "window": {"zone": []}, "numeric_tokens_canary_hits": 0})
    (measured,) = out.measures["per_page"]
    assert measured["numeric_tokens"] == ["12"]
    assert measured["numeric_tokens_nonconforming"][0]["index"] == 1
    assert out.measures["numeric_tokens_saved"] == 1


# ----------------------------------------------------------------- FU-M0-26


@pytest.mark.parametrize(("rows", "retries"), [(0, 0), (1, 1), (2, 2), (3, 3)])
def test_a_refused_retry_counts_as_an_attempted_retry(rows: int, retries: int) -> None:
    assert refused_retries(rows) == retries


def test_c15_a_bracketed_call_notes_its_own_span_and_the_next_waits_from_it() -> None:
    """C15 (r8): ``bracketed_leg_call`` notes the span from the opening bracket's start to the
    closing bracket's end; the next counted window waits out the quiet gap from that end, even
    when the leg itself recorded no activity (the host GETs are the margins)."""
    t0 = datetime(2026, 11, 28, 12, 0, 0, tzinfo=UTC)
    clock = [t0]
    sleeps: list[float] = []
    stamps = iter(
        [
            (t0, t0 + timedelta(milliseconds=50)),
            (t0 + timedelta(seconds=9), t0 + timedelta(seconds=9, milliseconds=70)),
            (t0 + timedelta(seconds=10), t0 + timedelta(seconds=10, milliseconds=10)),
            (t0 + timedelta(seconds=19), t0 + timedelta(seconds=19, milliseconds=10)),
        ]
    )

    def send() -> dict[str, Any]:
        start, end = next(stamps)
        return {
            "started_at": counts.format_utc(start),
            "ended_at": counts.format_utc(end),
            "status": 200,
        }

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    call = bracketed_leg_call(
        lambda leg, label, args: {"ok": True},
        case_id="PT-1.c.glm",
        send=send,
        sleep=sleep,
        now=lambda: clock[0],
    )
    call("legs_pt1.window_series", "w", {})
    assert counts._ACTIVITY == [("PT-1.c.glm", t0, t0 + timedelta(seconds=9, milliseconds=70))]
    gap = counts.BRACKET_GAP.total_seconds()
    assert sleeps == [gap, gap]
    clock[0] = t0 + timedelta(seconds=10)  # 0.93 s after the closing bracket ended
    sleeps.clear()
    call("legs_pt1.window_series", "w2", {})
    assert sleeps[0] == pytest.approx(gap - 0.93)


# ----------------------------------------------------------------- bind_legs stages the payload


@pytest.mark.parametrize(
    ("leg", "args"),
    [
        ("legs_pt1.window_series", {"role": "ingestion", "per_prompt": "3"}),
        ("legs_pt2_pt4.transcribe_pages", {"mode": "tool"}),
    ],
)
def test_bind_legs_takes_the_payload_out_and_stages_it_through_the_host_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leg: str, args: dict[str, str]
) -> None:
    from types import SimpleNamespace

    from proving.cases.livesupport import bind_legs

    monkeypatch.setattr(counts, "BRACKET_GAP", timedelta(0))
    payload = gate(_payload(), Canaries("sk-none"))

    def run_leg(_launcher: Any, name: str, **_kw: Any) -> Any:
        return SimpleNamespace(report={"leg": name, PAYLOAD_KEY: payload})

    h = SimpleNamespace(
        run_leg=run_leg,
        session=SimpleNamespace(canaries=lambda: Canaries("sk-none")),
        evidence_directory=lambda: tmp_path,
        run_id="run9",
        case_id="PT-4",
    )
    call = bind_legs(h, object(), tmp_path / "layer.toml")  # type: ignore[arg-type]
    out = call(leg, "lbl", args)
    assert out is not None and PAYLOAD_KEY not in out and out["leg"] == leg
    assert out["reply_names_artifact"]["staged"] is True
    assert (tmp_path / "reply_names" / "run9-lbl.json").is_file()
    other = call("legs_pt1.facts", "f", {})
    assert other is not None and PAYLOAD_KEY in other  # only the two observed legs are staged


# ----------------------------------------------------------------- session-end read (re-ruling 1 b)


def _tags_body(**remote: str) -> bytes:
    entries = [support.tags_entry(support.EMBED_TAG)]
    entries.append(support.tags_entry(support.REMOTE_TAG, digest="d" * 64, **remote))
    return json.dumps({"models": entries}).encode()


def _artifact(evidence: Path, body: bytes, name: str = "run1-pt4.json") -> dict[str, Any]:
    """A reply-name artifact whose start-up read is ``body``, built by the real observer."""
    from martes.llm.identity import parse_tags

    class Registry:
        def configured(self, locality: str) -> tuple[Any, ...]:
            class Binding:
                role, tag = "ingestion", support.REMOTE_TAG

            return (Binding,) if locality == "remote" else ()

    class Client:
        registry = Registry()

    observer = ReplyNameObserver("run1")
    observer.on_tags(Client, parse_tags(body))
    payload = gate(observer.payload(), Canaries("sk-none"))
    stage(
        {PAYLOAD_KEY: payload},
        canaries=Canaries("sk-none"),
        evidence=evidence,
        run_id="run1",
        label=name.removeprefix("run1-").removesuffix(".json"),
    )
    return payload


START = {"remote_model": REMOTE_MODEL, "remote_host": REMOTE_HOST}


def test_the_startup_read_records_the_remote_tags_digest() -> None:
    from martes.llm.identity import parse_tags

    observer = ReplyNameObserver("r")
    observer.roles["ingestion"] = support.REMOTE_TAG
    observer.on_tags(type("C", (), {"registry": None}), parse_tags(_tags_body(**START)))
    role = observer.payload()["per_role"]["ingestion"]
    assert role["digest"] == [{"name": "d" * 64}]
    assert role["listed"] == [True] and role["remote_model"] == [{"name": REMOTE_MODEL}]


def test_the_session_end_read_holds_when_the_three_fields_are_unchanged(tmp_path: Path) -> None:
    from proving.cases.sessiontags import session_end

    _artifact(tmp_path, _tags_body(**START))
    record = session_end(tmp_path, body=_tags_body(**START))
    assert record["read"] == "ok" and record["requests"] == 1
    (artifact,) = record["artifacts"]
    assert artifact["usable"] and artifact["roles"]["ingestion"] == {
        "listed_equal": True,
        "remote_model_equal": True,
        "remote_host_equal": True,
        "digest_equal": True,
        "codes": [],
    }
    assert record["model_list"]["entries"] == 2


@pytest.mark.parametrize(
    ("end", "codes"),
    [
        ({"remote_model": "glm-5.4", "remote_host": REMOTE_HOST}, ["remote_model_changed"]),
        (
            {"remote_model": REMOTE_MODEL, "remote_host": "https://x.example"},
            ["remote_host_changed"],
        ),
        ({"remote_model": REMOTE_MODEL}, ["remote_host_changed"]),
    ],
)
def test_a_changed_remote_field_is_a_code_never_the_string(
    tmp_path: Path, end: dict[str, str], codes: list[str]
) -> None:
    from proving.cases.sessiontags import session_end

    _artifact(tmp_path, _tags_body(**START))
    record = session_end(tmp_path, body=_tags_body(**end))
    role = record["artifacts"][0]["roles"]["ingestion"]
    assert role["codes"] == codes
    text = json.dumps(record)
    assert all(v not in text for v in (*end.values(), REMOTE_MODEL, REMOTE_HOST))
    _check_json(record, "session_tags")


def test_a_changed_digest_or_a_delisted_tag_is_recorded_by_code(tmp_path: Path) -> None:
    from proving.cases.sessiontags import session_end

    _artifact(tmp_path, _tags_body(**START))
    body = json.loads(_tags_body(**START))
    body["models"][1]["digest"] = "e" * 64
    role = session_end(tmp_path, body=json.dumps(body).encode())["artifacts"][0]["roles"]
    assert role["ingestion"]["codes"] == ["digest_changed"]
    gone = json.dumps({"models": [support.tags_entry(support.EMBED_TAG)]}).encode()
    role = session_end(tmp_path, body=gone)["artifacts"][0]["roles"]["ingestion"]
    assert role["codes"] == [
        "listing_changed",
        "remote_model_changed",
        "remote_host_changed",
        "digest_changed",
    ]


def test_a_failed_read_is_after_not_observed_and_no_startup_read_is_named(
    tmp_path: Path,
) -> None:
    from proving.cases.sessiontags import compare_role, session_end

    _artifact(tmp_path, _tags_body(**START))
    record = session_end(tmp_path, body=None)
    assert record["read"] == "not_observed" and record["model_list"] is None
    assert record["artifacts"][0]["roles"]["ingestion"]["codes"] == ["after_not_observed"]
    unreadable = session_end(tmp_path, body=b"not json")
    assert unreadable["read"] == "tags_not_json"
    assert compare_role(None, {"listed": True})["codes"] == ["startup_not_observed"]


def test_the_model_list_hash_is_the_verifiers_existing_format() -> None:
    from martes.llm.identity import parse_tags
    from proving.cases.sessiontags import model_list

    entries = parse_tags(_tags_body(**START))
    lines = sorted(f"{e.name} {e.digest or ''}" for e in entries)
    expected = hashlib.sha256("\n".join(lines).encode()).hexdigest()
    assert model_list(entries) == {"entries": 2, "sha256_name_digest_lines": expected}


def test_the_session_end_entry_makes_one_get_and_writes_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proving.cases import sessiontags

    _artifact(tmp_path, _tags_body(**START))
    requests: list[tuple[str, str]] = []

    class Response:
        status = 200

        def read(self, _n: int) -> bytes:
            return _tags_body(**START)

    class Connection:
        def __init__(self, host: str, port: int) -> None:
            assert (host, port) == ("127.0.0.1", 11434)

        def request(self, method: str, path: str) -> None:
            requests.append((method, path))

        def getresponse(self) -> Response:
            return Response()

        def close(self) -> None:
            pass

    monkeypatch.setattr(http.client, "HTTPConnection", lambda h, p, timeout: Connection(h, p))
    out = tmp_path / "session_end.json"
    assert sessiontags.main(["--evidence", str(tmp_path), "--out", str(out)]) == 0
    assert requests == [("GET", "/api/tags")]
    assert json.loads(out.read_text())["artifacts"][0]["roles"]["ingestion"]["codes"] == []
    assert out.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        sessiontags.main(["--evidence", str(tmp_path), "--out", str(out)])
