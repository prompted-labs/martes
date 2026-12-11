"""F2 (G2 plan amendment 6 item 2 (c); ``pin9_ruling.md`` section 2): one selftest per member.

The **remote-call leg set** is every file under ``tests/proving/cases/`` (outside ``selftest``)
that invokes a remote-role model call through ``DaemonClient.chat`` or a ``LedgeredModel``-backed
agent. ``test_the_leg_set_is_the_predicate`` recomputes it from the source (an AST search: calls
of ``.chat(`` and ``.remote_model(``, and any reference to ``LedgeredModel``) and requires it to
equal ``LEG_SET`` below, the list recorded in ``proving/F2_leg_set.md``.

Each member records ``PassContentRefused`` as a typed outcome (``proving.cases.passcontent``)
carrying its ``pass_content_*`` code and never raises it out of the leg (exit 1). Where the
product can be made to refuse for real, the test does so: a reply whose model name is neither the
configured tag nor its base makes the comparator refuse the retry
(``pass_content_history_reply_model``), over the real ``DaemonClient`` and an in-process loopback
daemon (``tests/unit/llm/llm_support``, loaded by path, read-only). Elsewhere a stand-in raises
the product's own ``PassContentRefused``. Each test then holds the member's judge to the counting
rule: a refused call a criterion needs is failed or not sent, never a pass, never dropped from a
denominator.
"""

from __future__ import annotations

import ast
import asyncio
import importlib.util
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from pydantic_ai.messages import ModelMessage, ModelResponse
from pydantic_ai.models.function import AgentInfo, FunctionModel
from test_cases_pt0 import _evidence
from test_cases_pt6 import INVENTORY, PIN, _probe
from test_cases_roles import judged_f33, refusals_report

from martes.egress import load_package_policy
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import OUTPUT_RETRIES, DaemonClient, StructuredInputPass
from martes.llm.errors import PassContentRefused
from martes.llm.prompts import package_prompt_registry
from martes.llm.roles import CHAT_PATH
from martes.obs import run_scope
from martes.state import Database, ensure_ledger, prepare_data_directory, read_llm_calls
from proving.cases import passcontent
from proving.cases.counts import WindowMeter
from proving.cases.engine import prog_pt0
from proving.cases.m1 import dod4
from proving.cases.m1 import pt9logs as m1_pt9logs
from proving.cases.passcontent import (
    CODE_FIELD,
    REFUSED_OUTCOME,
    UNNAMED,
    pass_content_code,
    refusal_tally,
    refused_code,
    refused_fields,
)
from proving.cases.pt0 import judge_pt0
from proving.cases.pt1 import _window_extra, judge_typed_output, series_stats
from proving.cases.pt2_pt4 import judge_pt4
from proving.cases.pt6 import PROBES, judge_pt6
from proving.cases.replynames import ReplyNameObserver, _summary, observing
from proving.cases.runner import legs_pt1, legs_pt2_pt4, legs_roles, legs_tags
from proving.cases.runner.legs_pt1 import Engine, error_facts, run_calls
from proving.cases.tags import SessionFacts, TagFacts, judge_pt1_f

MARTES = Path(__file__).resolve().parents[4]
CASES = MARTES / "tests" / "proving" / "cases"

LEG_SET = (
    "engine/prog_pt0.py",
    "m1/dod4.py",
    "m1/pt9logs.py",
    "replynames.py",
    "runner/legs_pt1.py",
    "runner/legs_pt2_pt4.py",
    "runner/legs_pt6.py",
    "runner/legs_roles.py",
    "runner/legs_tags.py",
)
"""The members, as recorded in ``proving/F2_leg_set.md``."""
REPLY_MODEL = "pass_content_history_reply_model"
FOREIGN = "zz-provider-reported-f2"


def _load_llm_support() -> Any:
    path = MARTES / "tests" / "unit" / "llm" / "llm_support.py"
    spec = importlib.util.spec_from_file_location("llm_support", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("llm_support", module)
    spec.loader.exec_module(module)
    return module


support = _load_llm_support()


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


def _loopback(
    tmp_path: Path,
    database: Database,
    replies: list[Any],
    scenario: Any,
    *,
    with_scope: bool = True,
) -> Any:
    """Run ``scenario(engine)`` with a real ``DaemonClient`` over the loopback daemon.

    ``with_scope=False`` skips the run-scope wrapper, for a scenario that opens its own
    (``dod4._run_probe`` activates one itself; nested scopes are refused)."""

    async def main() -> tuple[Any, Any]:
        daemon = support.LoopbackDaemon()
        daemon.tags.append(support.tags_entry(support.REMOTE_TAG, digest=None))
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
                if with_scope:
                    with run_scope(support.RUN_ID) as run_id:
                        out = await scenario(Engine(client, database, audit, config, run_id))
                else:
                    out = await scenario(Engine(client, database, audit, config, support.RUN_ID))
            finally:
                await client.aclose()
        return out, daemon

    return asyncio.run(main())


def _foreign() -> Any:
    """An invalid reply named outside {tag, base(tag)}: its retry carries the foreign name in its
    history, so the comparator refuses the retry before sending it."""
    return support.tool_reply(FOREIGN, {})


def _ingestion_prompt() -> str:
    return next(
        p
        for p in package_prompt_registry().ids()
        if package_prompt_registry().get(p).role == "ingestion"
        and set(legs_pt1.pair_fixtures(p, 1)) <= set(package_fixture_manifest().ids(""))
    )


def _chats(daemon: Any) -> int:
    return int(daemon.paths("POST").count(CHAT_PATH))


# ------------------------------------------------------------------ the leg set (the predicate)


def _calls_remote_model(path: Path) -> bool:
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("chat", "remote_model"):
                return True
        if isinstance(node, ast.Name) and node.id in ("LedgeredModel", "run_calls"):
            return True
        if isinstance(node, ast.Attribute) and node.attr in ("LedgeredModel", "run_calls"):
            return True
        if isinstance(node, ast.alias) and node.name.rsplit(".", 1)[-1] in (
            "LedgeredModel",
            "run_calls",
        ):
            return True
    return False


def test_the_leg_set_is_the_predicate() -> None:
    found = sorted(
        str(p.relative_to(CASES))
        for p in CASES.rglob("*.py")
        if "selftest" not in p.relative_to(CASES).parts and _calls_remote_model(p)
    )
    assert tuple(found) == LEG_SET, found


def test_every_member_has_its_selftest() -> None:
    names = {n for n in globals() if n.startswith("test_member_")}
    for member in LEG_SET:
        stem = Path(member).stem
        assert f"test_member_{stem}" in names, member


# ------------------------------------------------------------------ the typed outcome


def test_the_typed_outcome_carries_the_code_and_nothing_else() -> None:
    refusal = PassContentRefused("pass_content_retry")
    assert pass_content_code(refusal) == "pass_content_retry"
    assert refused_fields(refusal) == {
        "outcome": REFUSED_OUTCOME,
        CODE_FIELD: "pass_content_retry",
        "error_type": "PassContentRefused",
        "reason_code": "pass_content_retry",
    }
    assert refused_code(refused_fields(refusal)) == "pass_content_retry"
    odd = PassContentRefused("pass_content_retry")
    odd.reason_code = "not_a_pass_content_code"
    assert pass_content_code(odd) == UNNAMED
    for other in (ValueError("pass_content_retry"), RuntimeError()):
        assert pass_content_code(other) is None and refused_fields(other) == {}
    assert refused_code({"error_type": "PassContentRefused"}) is None  # the outcome is the type
    assert refused_code(None) is None
    assert refusal_tally([refused_fields(refusal), {"valid": True}, None]) == {
        "pass_content_refused": 1,
        "pass_content_codes": ["pass_content_retry"],
    }


def test_the_engine_program_writes_the_same_fields_and_form() -> None:
    source = (CASES / "engine" / "prog_pt0.py").read_text(encoding="utf-8")
    assert prog_pt0.CONTENT_CODE_FORM == passcontent._CODE.pattern
    assert f'outcome="{REFUSED_OUTCOME}", {CODE_FIELD}=code' in source
    assert re.search(r"except PassContentRefused as refused:", source)


# ------------------------------------------------------------------ members


def test_member_prog_pt0(tmp_path: Path, database: Database) -> None:
    """PT-0's engine chat: the refused retry is the typed outcome, and PT-0 reads the chat leg as
    ``canary_leg_not_sent`` although the first request reached the daemon."""

    async def scenario(engine: Engine) -> Any:
        return await prog_pt0._model_call("chat", engine.config, engine.database, engine.audit)

    fields, daemon = _loopback(tmp_path, database, [_foreign()], scenario)
    assert fields["outcome"] == REFUSED_OUTCOME and fields[CODE_FIELD] == REPLY_MODEL, fields
    assert fields["reason_code"] == REPLY_MODEL and "error_type" not in fields
    assert fields["admitted"] == 1 and _chats(daemon) == 1
    outcome = judge_pt0(_evidence(engine={**_evidence().engine, "chat": fields}))
    assert "canary_leg_not_sent:chat" in outcome.failures, outcome.failures
    assert not any(f.startswith("engine_leg_error:chat") for f in outcome.failures)
    assert outcome.measures["chat_pass_content_code"] == REPLY_MODEL
    assert outcome.status == "fails"


def test_member_legs_pt1(tmp_path: Path, database: Database) -> None:
    """PT-1 (b) and PT-2's series: the refused call is invalid, stays in the series and the
    denominator, and its code is recorded; a refusal is never counted valid."""
    prompt_id = _ingestion_prompt()

    async def scenario(engine: Engine) -> Any:
        facts, stopped = await run_calls(engine, "ingestion", prompt_id, "tool", [1, 2])
        return facts, stopped

    (facts, stopped), daemon = _loopback(tmp_path, database, [_foreign(), _foreign()], scenario)
    assert stopped is None and len(facts) == 2  # not an abort: the series went on
    for entry in facts:
        assert entry["valid"] is False and entry["outcome"] == REFUSED_OUTCOME, entry
        assert entry[CODE_FIELD] == REPLY_MODEL and entry["error_type"] == "PassContentRefused"
        assert entry["ledger_rows"] == 1 and entry["retries"] == 1
    assert _chats(daemon) == 2
    report = {"mode": "tool", "requested": 20, "calls": facts, "window": {"zone": []}}
    stats = series_stats(report)
    assert (stats.calls, stats.valid) == (2, 0)
    forged = [{**facts[0], "valid": True}, facts[1]]  # a refusal is never valid
    assert series_stats({**report, "calls": forged}).valid == 0
    judged = judge_typed_output("PT-2", {prompt_id: [report]}, [prompt_id])
    (row,) = judged.measures["contracts"]
    assert row["tool_pass_content_refused"] == 2
    assert row["tool_pass_content_codes"] == [REPLY_MODEL]
    assert row["tool_valid"] == 0 and row["tool_calls"] == 2
    assert error_facts(PassContentRefused("pass_content_retry"))[CODE_FIELD] == "pass_content_retry"


def test_pt1_c_counts_every_post_sent_admitted_retries_included(
    tmp_path: Path, database: Database
) -> None:
    """PT-1 (c)'s terms: a refused attempt sends nothing and adds to no term; an admitted retry
    is one more POST on every term."""
    prompt_id = _ingestion_prompt()
    tag = support.REMOTE_TAG
    replies = [
        _foreign(),  # call 1: one POST, then the refused retry (no POST)
        *[support.tool_reply(tag, {}) for _ in range(1 + OUTPUT_RETRIES)],  # call 2: every retry
    ]

    async def scenario(engine: Engine) -> Any:
        meter = WindowMeter().begin()
        facts, _ = await run_calls(engine, "ingestion", prompt_id, "tool", [1, 2])
        return facts, meter.report(engine.database, run_id=engine.run_id, path=CHAT_PATH)

    (facts, window), daemon = _loopback(tmp_path, database, replies, scenario)
    posts = _chats(daemon)
    assert posts == 1 + (1 + OUTPUT_RETRIES)
    zone = sum(int(z["count"]) for z in window["zone"])
    ledger = sum(int(z["count"]) for z in window["ledger"])
    rows = len(read_llm_calls(database, run_id=support.RUN_ID))
    assert zone == ledger == rows == posts, (zone, ledger, rows, posts)
    assert facts[0]["outcome"] == REFUSED_OUTCOME and facts[1]["retries"] == OUTPUT_RETRIES
    extra = _window_extra(
        {**window, **refusal_tally(facts)},
        cast(Any, SimpleNamespace(model_field_present=None, resolution=None)),
    )
    assert extra["pass_content_refused"] == 1 and extra["pass_content_codes"] == [REPLY_MODEL]


def test_the_window_leg_reports_its_refusals(
    monkeypatch: pytest.MonkeyPatch, database: Database
) -> None:
    refused = {"valid": False, **refused_fields(PassContentRefused("pass_content_retry"))}

    async def open_engine(ctx: Any, *, name: str) -> Any:
        async def aclose() -> None:
            return None

        registry = SimpleNamespace(binding=lambda role: SimpleNamespace(tag="t:cloud"))
        client = SimpleNamespace(aclose=aclose, registry=registry)
        return SimpleNamespace(client=client, database=database, run_id="f2window")

    async def calls(*args: Any, **kwargs: Any) -> tuple[list[dict[str, Any]], None]:
        return [refused, {"valid": True}], None

    monkeypatch.setattr(legs_pt1, "open_engine", open_engine)
    monkeypatch.setattr(legs_pt1, "run_calls", calls)
    window = asyncio.run(
        legs_pt1._window_series(cast(Any, SimpleNamespace()), "martes", 1, ReplyNameObserver("r"))
    )
    assert window["pass_content_refused"] == window["prompts"]
    assert window["pass_content_codes"] == ["pass_content_retry"]
    assert window["calls"] == 2 * window["prompts"] and window["valid"] == window["prompts"]


def test_member_replynames(tmp_path: Path, database: Database) -> None:
    """The reply-name observer: the refused request is recorded by call, role and code (never a
    reply), and re-raised unchanged so the leg records its own typed outcome."""
    observer = ReplyNameObserver(support.RUN_ID)
    prompt_id = _ingestion_prompt()

    async def scenario(engine: Engine) -> Any:
        facts, _ = await run_calls(engine, "ingestion", prompt_id, "tool", [1], observer=observer)
        return facts

    with observing(observer):
        (entry,), _daemon = _loopback(tmp_path, database, [_foreign()], scenario)
    assert entry["outcome"] == REFUSED_OUTCOME and entry[CODE_FIELD] == REPLY_MODEL
    payload = observer.payload()
    assert payload["pass_content_refused"] == [
        {
            "call": f"{prompt_id}#1",
            "role": "ingestion",
            "run_id": support.RUN_ID,
            CODE_FIELD: REPLY_MODEL,
        }
    ]
    assert len(payload["replies"]) == 1  # the first reply only: a refusal is not a reply
    assert _summary(payload)["pass_content_refused"] == 1
    assert observer.errors == 0


def test_member_legs_pt2_pt4(monkeypatch: pytest.MonkeyPatch, database: Database) -> None:
    """PT-4's pages: a refused page is a failed, scored page (its truth stays in the
    denominator, nothing matched), its code recorded; the run goes on."""
    from test_cases_batchb import TRUTH, Canaries, _ctx

    from martes.contracts import Transcription

    pages = iter(p for p in TRUTH["pages"])

    async def chat(role: str, prompt_id: str, granted: Any, *, output_mode: str) -> Any:
        page = next(pages)
        if page["page_id"] == TRUTH["pages"][2]["page_id"]:
            raise PassContentRefused("pass_content_retry")
        output = Transcription(page_id=page["page_id"], text="page", numeric_tokens=page["tokens"])
        return SimpleNamespace(output=output)

    async def open_engine(ctx: Any, *, name: str) -> Any:
        async def aclose() -> None:
            return None

        registry = SimpleNamespace(
            configured=lambda locality=None: (),
            binding=lambda role: SimpleNamespace(tag="glm-5.3-flash:cloud"),
        )
        client = SimpleNamespace(chat=chat, aclose=aclose, registry=registry)
        return SimpleNamespace(client=client, database=database, run_id="f2pt4")

    monkeypatch.setattr(legs_pt2_pt4, "open_engine", open_engine)
    report = asyncio.run(
        legs_pt2_pt4._transcribe_pages(_ctx(Canaries(b"never-present")), ReplyNameObserver("r"))
    )
    rows = report["pages"]
    assert len(rows) == len(TRUTH["pages"]) and report["stopped"] is None
    (refused,) = [r for r in rows if r.get("outcome") == REFUSED_OUTCOME]
    assert refused[CODE_FIELD] == "pass_content_retry" and refused["call_ok"] is False
    assert refused["matched"] == 0 and refused["ground_truth_tokens"] > 0
    outcome = judge_pt4(report)
    truth = sum(r["ground_truth_tokens"] for r in rows)
    assert outcome.measures["ground_truth_tokens"] == truth  # never dropped
    assert outcome.measures["matched"] == truth - refused["ground_truth_tokens"]
    assert outcome.measures["calls_ok"] == len(rows) - 1
    assert outcome.measures["pass_content_refused"] == 1
    assert "recall_below_0_98" in outcome.failures
    forged = dict(report)
    forged["pages"] = [
        {**r, "matched": r["ground_truth_tokens"], "call_ok": True} if r is refused else r
        for r in rows
    ]
    judged = judge_pt4(forged)
    assert judged.measures["matched"] == truth - refused["ground_truth_tokens"]
    assert judged.measures["calls_ok"] == len(rows) - 1


def test_member_legs_roles() -> None:
    """F-33's in-code limb: a refusal is its typed outcome, and the judge names it (not
    ``reached_the_daemon``, not the expected ``gate_pass_missing``)."""

    async def chat(*args: Any, **kwargs: Any) -> Any:
        raise PassContentRefused("pass_content_user_prompt")

    engine = SimpleNamespace(client=SimpleNamespace(chat=chat))
    limb = asyncio.run(legs_roles.code_limb(engine))
    assert limb["refused"] is False and limb["outcome"] == REFUSED_OUTCOME
    assert limb[CODE_FIELD] == "pass_content_user_prompt" == limb["reason_code"]
    report = refusals_report()
    report["limbs"] = {**report["limbs"], "in_code_no_pass": limb}
    out = judged_f33(refusals=report)
    assert "in_code_no_pass_pass_content_refused" in out.failures, out.failures
    assert "in_code_no_pass_reached_the_daemon" not in out.failures
    assert out.status == "fails"

    async def missing(*args: Any, **kwargs: Any) -> Any:
        from martes.egress import GatePassMissing

        raise GatePassMissing()

    held = asyncio.run(legs_roles.code_limb(SimpleNamespace(client=SimpleNamespace(chat=missing))))
    assert held["refused"] is True and "outcome" not in held


def test_member_legs_tags(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, database: Database
) -> None:
    """PT-1 (f)'s copy payload (FU-M0-43): the refused fixture call is its typed outcome inside
    the copy report's calls, and judge_pt1_f records the tally in the payload measures — a
    refusal is never a valid output and never dropped from the payload's denominator."""
    tag = support.REMOTE_TAG
    copy_name = "martes-test-f2member-00000000"
    holder: dict[str, Any] = {}

    async def fake_open_engine(ctx: Any, *overrides: Any, name: str = "") -> Any:
        return holder["engine"]

    monkeypatch.setattr(legs_tags, "open_engine", fake_open_engine)

    async def scenario(engine: Engine) -> Any:
        holder["engine"] = engine
        ctx = SimpleNamespace(arg=lambda key, default="": tag if key == "tag" else default)
        return await legs_tags.copy_payload(ctx)

    report, daemon = _loopback(tmp_path, database, [_foreign()], scenario)
    (refused,) = report["calls"]
    assert refused["outcome"] == REFUSED_OUTCOME and refused[CODE_FIELD] == REPLY_MODEL
    assert refused["error_type"] == "PassContentRefused" and refused["valid"] is False
    assert report["zone_requests"] == 1 and _chats(daemon) == 1
    session = SessionFacts(
        leftover_deleted=(),
        leftover_refused=(),
        cleanup_deleted=(copy_name,),
        cleanup_refused=(),
        diff_empty=True,
        diff_added=0,
        diff_removed=0,
    )
    judge = judge_pt1_f(
        {
            "glm": TagFacts(tag, True),
            "deepseek": TagFacts(support.REMOTE_TAG, True),
        },
        {"glm": ""},
        created=(copy_name, "0" * 64),
        copy=TagFacts(copy_name, True),
        payload=report,
        session=session,
    )
    payload = judge.measures["payload"]
    assert payload["pass_content_refused"] == 1 and payload["pass_content_codes"] == [REPLY_MODEL]
    assert payload["valid_output"] is False  # the refusal is never a valid payload
    assert "copy_received_no_request" not in judge.failures


def test_member_pt9logs(tmp_path: Path, database: Database) -> None:
    """S-66's keyed chat (M1): a refused call is the typed outcome (its code in the report),
    never a valid output; the judge holds and names the outcome without counting it an error."""
    prompt_id = m1_pt9logs.INGESTION_PROMPT

    async def scenario(engine: Engine) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "configured": True,
            "send_enabled": False,
            "telemetry_target": "",
        }
        manifest = package_fixture_manifest()
        fixture = manifest.load(legs_pt1.pair_fixtures(prompt_id, 1)[0])
        try:
            result = await engine.client.chat(
                "ingestion", prompt_id, StructuredInputPass(fixture, manifest=manifest)
            )
            fields["call_outcome"] = "typed_output"
            fields["model_tag"] = result.model_tag
        except PassContentRefused as refused:
            fields.update(error_facts(refused), call_outcome="pass_content_refused")
        fields["ledger_rows"] = len(read_llm_calls(database, run_id=support.RUN_ID))
        return fields

    fields, daemon = _loopback(tmp_path, database, [_foreign()], scenario)
    assert fields["call_outcome"] == "pass_content_refused"
    assert fields[CODE_FIELD] == REPLY_MODEL and _chats(daemon) == 1
    out = m1_pt9logs.judge_s66_pt9_logs("S-66.pt9logs", None, {**fields, "span_count": 0})
    assert "keyed_call_error" not in out.failures and out.measures["call_outcome"] == (
        "pass_content_refused"
    )
    assert "ledger_rows_zero" not in out.failures
    forged = {**fields, "call_outcome": "error", CODE_FIELD: REPLY_MODEL}
    out = m1_pt9logs.judge_s66_pt9_logs("S-66.pt9logs", None, forged)
    assert "keyed_call_error" in out.failures  # an unnamed failure is never a valid pass


def test_member_dod4(tmp_path: Path, database: Database) -> None:
    """S-71's probes (M1): a refused probe raises the product's PassContentRefused into the leg's
    own record (refused=True, its code), nothing is sent (no chat, no ledger row), and the run
    does not stop the probe loop."""

    async def scenario(engine: Engine) -> dict[str, Any]:
        return await dod4._run_probe(engine, support.RUN_ID, dod4.PROBE_OVERRIDE)

    run, daemon = _loopback(tmp_path, database, [_foreign()], scenario, with_scope=False)
    assert run["refused"] is True and isinstance(run["reason_code"], str) and run["reason_code"]
    assert run["inner_calls"] == 0 and _chats(daemon) == 0


def test_member_legs_pt6() -> None:
    """PT-6's probes: a child the product refuses is recorded typed with its code, the probe
    does not raise, and every refused probe is a failed limb of the judge."""

    def refuse(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        raise PassContentRefused("pass_content_tool_definition")

    report = _probe(
        **{
            k: (lambda: FunctionModel(refuse))
            for k in ("typed", "tool", "usage", "timeout", "spend")
        }
    )
    for name in PROBES:
        section = report[name]
        assert section["outcome"] == REFUSED_OUTCOME, (name, section)
        assert section[CODE_FIELD] == "pass_content_tool_definition"
        assert section["error_type"] == "PassContentRefused"
    report.update(model_tag="deepseek-v4.1-flash:cloud", window={"zone": []})
    out = judge_pt6(report, INVENTORY, pinned=PIN, installed=PIN)
    for name in PROBES:
        assert f"{name}_pass_content_refused" in out.failures, out.failures
        assert out.measures[f"{name}_pass_content_code"] == "pass_content_tool_definition"
    settings = PassContentRefused("pass_content_settings")
    whole = judge_pt6(
        {**report, "probe_error": error_facts(settings)},
        INVENTORY,
        pinned=PIN,
        installed=PIN,
    )
    assert "probe_error_pass_content_refused" in whole.failures
    assert whole.measures["probe_error_pass_content_code"] == settings.reason_code
