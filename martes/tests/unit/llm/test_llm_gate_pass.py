"""``GatePass``: type, issuer, run binding and C-06's admission of it (S-40; DoD 2, DoD 4).

* **Type level (DoD 2).** A ``GatePass`` cannot be constructed outside the issuer: direct
  construction, a wrong mint, a subclass, a copy, a pickle and an instance built around
  ``__init__`` are each refused, and C-06 admits only a pass the issuer minted for the run in
  progress. A ``RequestDerived`` payload reaches a remote role under no other pass.
* **The issuer.** It issues only when layer 1 passed and layer 2's evidence is a real classifier
  call of this run that C-02's parse reads as ``allow``; one pass per issuer; only in the run in
  progress. The identity check (``test_llm_classifier_call.py``) raises before any reply exists,
  so no pass can follow a failed check.
* **FU-M0-24 (with FU-M0-48).** Under a ``GatePass`` the same default-deny binding holds: every
  tool a cloud-backed agent uses is a shipped definition carried in the pass's fixtures, each
  role's temperature and seed are pinned (and think and tool choice are unset), and probes that
  vary a schema ``enum``, ``title`` or ``default``, a tool or property name, a big-integer
  return or a big seed, and any override of a pinned setting, are each refused with **zero** inner
  calls and no ledger row.
"""

from __future__ import annotations

import asyncio
import copy
import pickle
from collections.abc import Callable
from typing import Any

import pytest
from llm_support import (
    ALLOW_ANSWERS,
    CLASSIFIER_DIGEST,
    CLASSIFIER_TAG,
    EMBED_TAG,
    REMOTE_TAG,
    Engine,
    LoopbackDaemon,
    mint_gate_pass,
    systemone_reply,
    tags_entry,
    tool_reply,
)
from pydantic_ai.models.function import AgentInfo
from test_llm_pass_binding import (
    _SCHEMA_NAME,
    BIG,
    CANARY,
    GOOD,
    HELPER_CALLS,
    HELPER_DEFINITION,
    PROMPT,
    RETURN_SHAPE,
    REVEALED,
    SLUG,
    TOOL_DEFINITION,
    Fake,
    _redefined,
    _schema_with,
    agent,
    call,
    expect_refused,
    fixture,
    helper_tool,
    ledgered,
    lookup_tool,
    output_call,
    rows,
)

from martes.contracts import RequestDerived
from martes.contracts.crop_check import CropCheck
from martes.contracts.policy_decision import PolicyDecision
from martes.egress import DaemonPass, GatePassMissing, pass_scope
from martes.llm import (
    ClassifierReply,
    DaemonClient,
    GatePass,
    GatePassIssuer,
    GatePassRefused,
    LlmPathRefused,
    StructuredInputPass,
)
from martes.llm.errors import PassContentRefused
from martes.llm.gate import gate_pass_admitted, gate_pass_minted
from martes.obs import run_scope
from martes.state import Database, ensure_ledger
from martes.tools import HELPER_TOOL_NAMES

REQUEST = "ZQGATEMARK3302 find oxide dielectrics from my unpublished lab notebook"
SITE: dict[str, Any] = {"classifier": (CLASSIFIER_TAG, CLASSIFIER_DIGEST)}
CROP = {"crop_id": "crop-1", "content": "table", "is_complete": True, "issues": []}
ALLOW = PolicyDecision(category="allow", rationale_code="none")
REFUSE = PolicyDecision(category="dual_use", refusal_id="refusal.dual_use", rationale_code="direct")


@pytest.fixture(autouse=True)
def _ledger(database: Database) -> None:
    ensure_ledger(database)


def _derived() -> RequestDerived:
    return RequestDerived(REQUEST)


def _daemon(**fields: Any) -> LoopbackDaemon:
    tags = [tags_entry(EMBED_TAG), tags_entry(CLASSIFIER_TAG, CLASSIFIER_DIGEST)]
    return LoopbackDaemon(tags=tags, **fields)


# ---------------------------------------------------------------- the type


def test_llm_gate_pass_cannot_be_constructed_directly(run: str) -> None:
    for kwargs in (
        {},
        {"run_id": run},
        {"run_id": run, "_mint": object()},
        {"run_id": run, "_mint": None},
        {"run_id": run, "payload": (_derived(),), "_mint": True},
    ):
        with pytest.raises(TypeError):
            GatePass(**kwargs)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        DaemonPass()


def test_llm_gate_pass_cannot_be_subclassed() -> None:
    with pytest.raises(TypeError):

        class Sub(GatePass):  # type: ignore[misc]
            pass

    with pytest.raises(TypeError):

        class GatePass2(DaemonPass):
            pass_kind = "GatePass"  # noqa: S105 - a pass kind name, not a secret


@pytest.mark.parametrize(
    "operation",
    [
        pytest.param(copy.copy, id="copy"),
        pytest.param(copy.deepcopy, id="deepcopy"),
        pytest.param(pickle.dumps, id="pickle"),
    ],
)
def test_llm_gate_pass_is_never_copied_or_pickled(
    run: str, operation: Callable[[Any], Any]
) -> None:
    granted = mint_gate_pass(run, _derived())
    with pytest.raises(TypeError):
        operation(granted)


def test_llm_gate_pass_refuses_unknown_payload_and_fixture_values(run: str) -> None:
    for payload in ((b"bytes",), (1,), (None,), ({"a": 1},), (REQUEST.encode(),)):
        with pytest.raises(TypeError):
            mint_gate_pass(run, *payload)
    with pytest.raises(TypeError):
        mint_gate_pass(run, fixtures=(REQUEST,))
    with pytest.raises(ValueError):
        mint_gate_pass(run, *(["x"] * 17))
    with pytest.raises(ValueError):
        mint_gate_pass("Not A Run Id!")


def test_llm_gate_pass_is_final_in_its_properties(run: str) -> None:
    granted = mint_gate_pass(run, _derived())
    assert granted.run_id == run and granted.persist_text == "never"
    assert granted.payload_class == "request_derived"
    assert REQUEST not in repr(granted)
    for name in ("run_id", "payload", "fixtures"):
        with pytest.raises(AttributeError):
            setattr(granted, name, "x")


def test_llm_a_minted_gate_pass_is_immutable(run: str) -> None:
    """S-62a F-01: the run binding and the payload cannot be changed after minting."""
    granted = mint_gate_pass(run, _derived())
    payload = granted.payload
    for name in ("_run_id", "_payload", "_fixtures", "anything"):
        with pytest.raises(AttributeError):
            setattr(granted, name, "substituted")
        with pytest.raises(AttributeError):
            delattr(granted, name)
    assert granted.run_id == run and granted.payload == payload  # nothing moved
    assert gate_pass_admitted(granted) is granted  # and the pass is still this run's


def test_llm_a_structured_input_pass_is_immutable() -> None:
    """S-62a F-01: the whole pass hierarchy is immutable, not GatePass alone."""
    granted = StructuredInputPass(fixture(TOOL_DEFINITION))
    for name in ("_parts", "anything"):
        with pytest.raises(AttributeError):
            setattr(granted, name, ())
        with pytest.raises(AttributeError):
            delattr(granted, name)
    assert granted.fixture_ids == (fixture(TOOL_DEFINITION).fixture_id,)


def test_llm_a_gate_pass_built_around_init_is_not_minted(database: Database, run: str) -> None:
    forged = DaemonPass.__new__(GatePass)
    assert type(forged) is GatePass and not gate_pass_minted(forged)
    assert gate_pass_admitted(forged) is None
    fake = Fake(output_call(GOOD))

    async def main() -> None:
        with pass_scope(forged):
            with pytest.raises(GatePassMissing):
                await agent(ledgered(database, fake)).run([REVEALED])

    asyncio.run(main())
    assert fake.calls == 0 and rows(database) == []


def test_llm_a_look_alike_named_gate_pass_is_not_a_gate_pass(database: Database, run: str) -> None:
    impostor = type("GatePass", (DaemonPass,), {"pass_kind": "GatePass"})
    assert impostor is not GatePass
    fake = Fake(output_call(GOOD))

    async def main() -> None:
        with pass_scope(impostor()):
            with pytest.raises(GatePassMissing):
                await agent(ledgered(database, fake)).run([REVEALED])

    # ``pass_scope`` admits the name; C-06 admits only its own type.
    asyncio.run(main())
    assert fake.calls == 0 and rows(database) == []


def test_llm_a_gate_pass_of_another_run_is_not_admitted(database: Database, run: str) -> None:
    other = mint_gate_pass("anotherrun", _derived())
    assert gate_pass_minted(other) and gate_pass_admitted(other) is None
    fake = Fake(output_call(GOOD))

    async def main() -> None:
        with pass_scope(other):
            with pytest.raises(GatePassMissing):
                await agent(ledgered(database, fake)).run([REQUEST])

    asyncio.run(main())
    assert fake.calls == 0 and rows(database) == []


def test_llm_a_gate_pass_outside_any_run_is_not_admitted(database: Database) -> None:
    granted = mint_gate_pass("llmtest1", _derived())
    assert gate_pass_admitted(granted) is None


# ---------------------------------------------------------------- the issuer


def _issue_scenario(
    check: Callable[[GatePassIssuer, ClassifierReply, str], None],
) -> Callable[[DaemonClient, LoopbackDaemon], Any]:
    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        reply = await client.classify(_derived())
        check(GatePassIssuer(run_id=reply.run_id), reply, reply.run_id)

    return scenario


def _run(engine: Engine, check: Callable[[GatePassIssuer, ClassifierReply, str], None]) -> None:
    daemon = _daemon(decision_replies=[systemone_reply(ALLOW_ANSWERS)])
    engine.run(_issue_scenario(check), daemon, **SITE)


def test_llm_issuer_issues_the_run_pass_on_a_two_layer_pass(
    engine: Engine, run: str, with_classifier: Any
) -> None:
    seen: list[GatePass] = []

    def check(issuer: GatePassIssuer, reply: ClassifierReply, run_id: str) -> None:
        granted = issuer.issue(layer1_passed=True, reply=reply, decision=ALLOW)
        assert type(granted) is GatePass and gate_pass_minted(granted)
        assert granted.run_id == run_id == run and granted.payload == ()
        assert gate_pass_admitted(granted) is granted
        seen.append(granted)

    _run(engine, check)
    assert len(seen) == 1


@pytest.mark.parametrize("flag", [False, None, 1, "yes", 0])
def test_llm_issuer_needs_layer_one_to_have_passed(
    engine: Engine, run: str, with_classifier: Any, flag: Any
) -> None:
    def check(issuer: GatePassIssuer, reply: ClassifierReply, run_id: str) -> None:
        with pytest.raises(GatePassRefused) as caught:
            issuer.issue(layer1_passed=flag, reply=reply, decision=ALLOW)
        assert caught.value.reason_code == "gate_layer1_not_passed"

    _run(engine, check)


@pytest.mark.parametrize(
    "decision",
    [
        pytest.param(REFUSE, id="a-refusing-category"),
        pytest.param({"category": "allow", "rationale_code": "none"}, id="a-dict"),
        pytest.param("allow", id="a-string"),
        pytest.param(None, id="none"),
    ],
)
def test_llm_issuer_needs_layer_two_to_allow(
    engine: Engine, run: str, with_classifier: Any, decision: Any
) -> None:
    def check(issuer: GatePassIssuer, reply: ClassifierReply, run_id: str) -> None:
        with pytest.raises(GatePassRefused) as caught:
            issuer.issue(layer1_passed=True, reply=reply, decision=decision)
        assert caught.value.reason_code == "gate_layer2_not_allow"

    _run(engine, check)


def test_llm_issuer_takes_only_a_real_classifier_reply(
    engine: Engine, run: str, with_classifier: Any
) -> None:
    def check(issuer: GatePassIssuer, reply: ClassifierReply, run_id: str) -> None:
        kwargs: dict[str, Any] = {
            "run_id": run_id,
            "model_tag": CLASSIFIER_TAG,
            "model_digest": CLASSIFIER_DIGEST,
            "prompt_id": reply.prompt_id,
            "prompt_version": reply.prompt_version,
            "prompt_sha256": reply.prompt_sha256,
            "call_id": 1,
            "input_tokens": 1,
            "output_tokens": 1,
            "duration_ms": 1.0,
            "content": reply.content,
        }
        with pytest.raises(TypeError):
            ClassifierReply(**kwargs)
        with pytest.raises(TypeError):
            ClassifierReply(**kwargs, _mint=object())
        with pytest.raises(AttributeError):
            reply.run_id = "anotherrun"  # type: ignore[misc]
        with pytest.raises(TypeError):
            copy.copy(reply)
        with pytest.raises(TypeError):
            pickle.dumps(reply)
        for bad in (None, kwargs, reply.content, "reply", object()):
            with pytest.raises(GatePassRefused) as caught:
                issuer.issue(layer1_passed=True, reply=bad, decision=ALLOW)  # type: ignore[arg-type]
            assert caught.value.reason_code == "gate_reply_not_from_this_run"

    _run(engine, check)


def test_llm_issuer_takes_only_a_reply_of_its_own_run(engine: Engine, with_classifier: Any) -> None:
    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with run_scope("firstrun"):
            reply = await client.classify(_derived())
        with run_scope("secondrun"):
            other = GatePassIssuer(run_id="secondrun")
            with pytest.raises(GatePassRefused) as caught:
                other.issue(layer1_passed=True, reply=reply, decision=ALLOW)
            assert caught.value.reason_code == "gate_reply_not_from_this_run"

    daemon = _daemon(decision_replies=[systemone_reply(ALLOW_ANSWERS)])
    engine.run(scenario, daemon, **SITE)


def test_llm_issuer_issues_once_and_only_in_its_run(
    engine: Engine, run: str, with_classifier: Any
) -> None:
    def check(issuer: GatePassIssuer, reply: ClassifierReply, run_id: str) -> None:
        issuer.issue(layer1_passed=True, reply=reply, decision=ALLOW)
        with pytest.raises(GatePassRefused) as again:
            issuer.issue(layer1_passed=True, reply=reply, decision=ALLOW)
        assert again.value.reason_code == "gate_pass_already_issued"
        with pytest.raises(GatePassRefused) as elsewhere:
            GatePassIssuer(run_id="anotherrun")
        assert elsewhere.value.reason_code == "gate_issuer_run_mismatch"

    _run(engine, check)
    with pytest.raises(ValueError):
        GatePassIssuer(run_id="Not a run id")


# ---------------------------------------------------------------- C-06 chat under a GatePass


def test_llm_a_request_derived_payload_reaches_a_remote_role_under_the_gate_pass(
    engine: Engine, run: str
) -> None:
    daemon = LoopbackDaemon(chat_replies=[tool_reply(REMOTE_TAG, CROP)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        granted = mint_gate_pass(run).carrying(_derived())
        result = await client.chat("ingestion", PROMPT, granted)
        assert isinstance(result.output, CropCheck)
        # A gate pass's calls keep no text (the taint is the pass's default).
        assert result.persist_text == "never"

    served = engine.run(scenario, daemon)
    chat = next(r for r in served.requests if r.path == "/v1/chat/completions")
    assert REQUEST in chat.body.decode()  # it reached the role, under the GatePass only
    (row,) = engine.rows()
    assert row.status == "ok" and REQUEST not in repr(row)


def test_llm_a_str_payload_rides_a_gate_pass_as_run_content(engine: Engine, run: str) -> None:
    daemon = LoopbackDaemon(chat_replies=[tool_reply(REMOTE_TAG, CROP)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        await client.chat("ingestion", PROMPT, mint_gate_pass(run).carrying('{"query_spec": 1}'))

    served = engine.run(scenario, daemon)
    assert served.paths("POST") == ["/v1/chat/completions"]


def test_llm_the_bare_run_pass_carries_nothing_and_sends_nothing(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(LlmPathRefused) as caught:
            await client.chat("ingestion", PROMPT, mint_gate_pass(run))
        assert caught.value.reason_code == "gate_pass_without_payload"

    served = engine.run(scenario, LoopbackDaemon())
    assert served.paths("POST") == [] and engine.rows() == []


@pytest.mark.parametrize(
    "make",
    [
        pytest.param(lambda run: mint_gate_pass("anotherrun", _derived()), id="another-run"),
        pytest.param(lambda run: DaemonPass.__new__(GatePass), id="built-around-init"),
        pytest.param(lambda run: _derived(), id="request-derived-as-the-pass"),
        pytest.param(lambda run: REQUEST, id="free-text-as-the-pass"),
        pytest.param(lambda run: None, id="no-pass"),
    ],
)
def test_llm_chat_refuses_what_is_not_this_runs_gate_pass(
    engine: Engine, run: str, make: Callable[[str], Any]
) -> None:
    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(GatePassMissing):
            await client.chat("ingestion", PROMPT, make(run))

    served = engine.run(scenario, LoopbackDaemon())
    assert served.paths("POST") == [] and engine.rows() == []


def test_llm_request_text_never_rides_the_structured_input_pass(engine: Engine, run: str) -> None:
    """The control: the shipped-fixture pass still refuses request-derived values by type."""
    with pytest.raises(TypeError):
        StructuredInputPass(_derived())  # type: ignore[arg-type]


# ---------------------------------------------------------------- the binding under a GatePass


def _gate(run: str, *payload: Any, tool: bool = False) -> Any:
    fixtures = (fixture(TOOL_DEFINITION),) if tool else ()
    return mint_gate_pass(run, *payload, fixtures=fixtures)


def _under_gate(
    database: Database, run: str, fake: Fake, make: Callable[..., Any], *payload: Any, tool: bool
) -> Any:
    async def main() -> Any:
        with pass_scope(_gate(run, *payload, tool=tool)):
            return await make(ledgered(database, fake))

    return asyncio.run(main())


def test_llm_binding_admits_the_payload_as_the_user_prompt(database: Database, run: str) -> None:
    fake = Fake(output_call(GOOD))
    result = _under_gate(
        database, run, fake, lambda m: agent(m).run([REQUEST]), _derived(), tool=False
    )
    assert isinstance(result.output, CropCheck) and fake.calls == 1
    assert [r.status for r in rows(database)] == ["ok"]


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        pytest.param({"user": "some other request text"}, "pass_content_user_prompt", id="other"),
        pytest.param({"user": REQUEST + " "}, "pass_content_user_prompt", id="near-miss"),
        pytest.param({"instructions": REQUEST}, "pass_content_instructions", id="instructions"),
    ],
)
def test_llm_binding_refuses_text_the_gate_pass_does_not_carry(
    database: Database, run: str, kwargs: dict[str, str], reason: str
) -> None:
    fake = Fake(output_call(GOOD))

    async def main() -> None:
        with pass_scope(_gate(run, _derived())):
            model = ledgered(database, fake)
            with pytest.raises(PassContentRefused) as caught:
                await agent(model, instructions=kwargs.get("instructions")).run(
                    [kwargs.get("user", REQUEST)]
                )
            assert caught.value.reason_code == reason

    asyncio.run(main())
    assert fake.calls == 0 and rows(database) == []


def test_llm_binding_a_payload_is_never_a_tool_definition(database: Database, run: str) -> None:
    """A tool is a shipped definition carried in the pass's fixtures; a payload text is not one."""
    definition = fixture(TOOL_DEFINITION).text()
    fake = Fake(output_call(GOOD))
    with pytest.raises(PassContentRefused) as caught:
        _under_gate(
            database,
            run,
            fake,
            lambda m: agent(m, tools=[_redefined()]).run([REQUEST]),
            _derived(),
            definition,  # the shipped definition's text, but as payload, not as a fixture
            tool=False,
        )
    assert caught.value.reason_code == "pass_content_tool_definition"
    assert fake.calls == 0 and rows(database) == []


def test_llm_binding_the_shipped_tool_in_the_fixtures_is_admitted(
    database: Database, run: str
) -> None:
    fake = Fake(call("lookup_count", {"name": "alpha"}), output_call(GOOD))
    result = _under_gate(
        database,
        run,
        fake,
        lambda m: agent(m, tools=[_redefined()]).run([REQUEST]),
        _derived(),
        tool=True,
    )
    assert isinstance(result.output, CropCheck) and fake.calls == 2


# ---------------------------------------------------------------- S-99y: return shapes (F3)


def _helper_fixtures() -> tuple[Any, ...]:
    """The six fixtures a child's pass carries: three definitions and three return shapes."""
    definitions = tuple(fixture(HELPER_DEFINITION.format(name)) for name in HELPER_TOOL_NAMES)
    shapes = tuple(fixture(RETURN_SHAPE.format(name)) for name in HELPER_TOOL_NAMES)
    return definitions + shapes


def test_llm_s99y_the_product_pass_carrying_payload_and_six_fixtures_admits_a_helper_return(
    database: Database, run: str
) -> None:
    """F3 T5 (red-before): the product's actual carrier shape -- payload *and* six fixtures.

    This is the pass ``orchestrate/research.py`` builds for a child; the helper's return is
    admitted only because the shape rides those fixture bytes.
    """
    document = "the angle document for the cobalt run"
    fake = Fake(call("web_search", HELPER_CALLS["web_search"]), output_call(GOOD))
    granted = mint_gate_pass(run, document, fixtures=_helper_fixtures())

    async def main() -> Any:
        with pass_scope(granted):
            return await agent(ledgered(database, fake), tools=[helper_tool("web_search")]).run(
                [document]
            )

    result = asyncio.run(main())
    assert isinstance(result.output, CropCheck)
    assert fake.calls == 2
    assert [r.status for r in rows(database)] == ["ok", "ok"]


def test_llm_s99y_a_return_shape_in_the_payload_does_not_admit_a_return(
    database: Database, run: str
) -> None:
    """Security C2: shapes are read from fixture bytes only, never from the GatePass payload.

    The descriptor rides the pass as *payload* text (admitted as the user prompt) while the
    fixtures carry the definition and no shape. A descriptor read from the payload would let a
    pass widen its own admission channel; the valid return must still be refused.
    """
    shape_text = fixture(RETURN_SHAPE.format("web_search")).text()
    definition = fixture(HELPER_DEFINITION.format("web_search"))
    fake = Fake(call("web_search", HELPER_CALLS["web_search"]), output_call(GOOD))
    granted = mint_gate_pass(run, shape_text, fixtures=(definition,))

    async def main() -> None:
        with pass_scope(granted):
            await expect_refused(
                agent(ledgered(database, fake), tools=[helper_tool("web_search")]).run(
                    [shape_text]
                ),
                "pass_content_tool_return",
            )

    asyncio.run(main())
    assert fake.calls == 1
    assert [r.status for r in rows(database)] == ["ok"]


@pytest.mark.parametrize(
    "fields",
    [
        pytest.param({"parameters_json_schema": _schema_with(enum=[REVEALED])}, id="enum"),
        pytest.param({"parameters_json_schema": _schema_with(title=REVEALED)}, id="title"),
        pytest.param({"parameters_json_schema": _schema_with(default=REVEALED)}, id="default"),
        pytest.param(
            {
                "parameters_json_schema": {
                    **_SCHEMA_NAME,
                    "properties": {SLUG: {"type": "string"}},
                    "required": [SLUG],
                }
            },
            id="property-name",
        ),
        pytest.param({"name": SLUG}, id="tool-name"),
        pytest.param({"description": REVEALED}, id="description"),
        pytest.param({"return_schema": {"type": "integer", "title": REVEALED}}, id="return-schema"),
    ],
)
def test_llm_gate_pass_tool_definition_probes_make_no_inner_call(
    database: Database, run: str, fields: dict[str, Any]
) -> None:
    fake = Fake(output_call(GOOD))
    with pytest.raises(PassContentRefused) as caught:
        _under_gate(
            database,
            run,
            fake,
            lambda m: agent(m, tools=[_redefined(**fields)]).run([REQUEST]),
            _derived(),
            tool=True,
        )
    assert caught.value.reason_code == "pass_content_tool_definition"
    assert fake.calls == 0 and rows(database) == []


@pytest.mark.parametrize("value", [BIG, 2**53 + 1, -(2**53) - 1, float("nan"), float("inf")])
def test_llm_gate_pass_big_integer_tool_returns_are_refused(
    database: Database, run: str, value: Any
) -> None:
    fake = Fake(call("lookup_count", {"name": "alpha"}), output_call(GOOD))
    with pytest.raises(PassContentRefused) as caught:
        _under_gate(
            database,
            run,
            fake,
            lambda m: agent(m, tools=[lookup_tool(value)]).run([REQUEST]),
            _derived(),
            tool=True,
        )
    assert caught.value.reason_code == "pass_content_tool_return"
    assert fake.calls == 1  # the request carrying the number reached no model


@pytest.mark.parametrize(
    ("settings", "reason"),
    [
        pytest.param({"seed": BIG}, "pass_content_settings", id="seed-revealed"),
        pytest.param({"seed": 2**32}, "pass_content_settings", id="seed-2^32"),
        pytest.param({"seed": 2**32 - 1}, "pass_content_setting_pinned", id="seed-max"),
        pytest.param({"seed": 7}, "pass_content_setting_pinned", id="seed-other"),
        pytest.param({"seed": True}, "pass_content_settings", id="seed-bool"),
        pytest.param({"temperature": 0.2}, "pass_content_setting_pinned", id="temperature"),
        pytest.param({"temperature": 1}, "pass_content_setting_pinned", id="temperature-1"),
        pytest.param({"temperature": float("nan")}, "pass_content_settings", id="temperature-nan"),
        pytest.param({"thinking": "high"}, "pass_content_settings", id="think"),
        pytest.param({"reasoning_effort": "low"}, "pass_content_settings", id="reasoning-effort"),
        pytest.param({"tool_choice": "auto"}, "pass_content_settings", id="tool-choice"),
        pytest.param({"extra_body": {"think": True}}, "pass_content_settings", id="extra-body"),
    ],
)
def test_llm_an_override_of_a_pinned_setting_is_refused_with_no_inner_call(
    database: Database, run: str, settings: dict[str, Any], reason: str
) -> None:
    fake = Fake(output_call(GOOD))
    with pytest.raises(PassContentRefused) as caught:
        _under_gate(
            database,
            run,
            fake,
            lambda m: agent(m, model_settings=settings).run([REQUEST]),
            _derived(),
            tool=False,
        )
    assert caught.value.reason_code == reason
    assert fake.calls == 0 and rows(database) == []


def test_llm_pinned_settings_ride_every_request_and_the_pinned_values_are_admitted(
    database: Database, run: str
) -> None:
    from martes.llm.roles import REMOTE_PINNED_SETTINGS

    seen: list[dict[str, Any]] = []

    def capture(messages: Any, info: AgentInfo) -> Any:
        seen.append(dict(info.model_settings or {}))
        return output_call(GOOD)(messages, info)

    fake = Fake(capture)
    # The pinned values themselves are not an override.
    pinned = dict(REMOTE_PINNED_SETTINGS)
    result = _under_gate(
        database,
        run,
        fake,
        lambda m: agent(m, model_settings=pinned).run([REQUEST]),
        _derived(),
        tool=False,
    )
    assert isinstance(result.output, CropCheck)
    assert seen and seen[0]["temperature"] == 0.0 and seen[0]["seed"] == 20261129
    assert seen[0]["max_retries"] == 0
    assert "thinking" not in seen[0] and "tool_choice" not in seen[0]

    # And with no setting given they ride anyway.
    seen.clear()
    _under_gate(
        database, run, Fake(capture), lambda m: agent(m).run([REQUEST]), _derived(), tool=False
    )
    assert seen[0]["temperature"] == 0.0 and seen[0]["seed"] == 20261129


def test_llm_the_same_pins_hold_under_the_shipped_fixture_pass(
    database: Database, run: str
) -> None:
    """FU-M0-24 binds every cloud-backed agent, whichever pass it runs under."""
    fake = Fake(output_call(GOOD))

    async def main() -> None:
        with pass_scope(StructuredInputPass(fixture(CANARY))):
            with pytest.raises(PassContentRefused) as caught:
                await agent(ledgered(database, fake), model_settings={"seed": 9}).run(
                    [fixture(CANARY).text()]
                )
            assert caught.value.reason_code == "pass_content_setting_pinned"

    asyncio.run(main())
    assert fake.calls == 0 and rows(database) == []
