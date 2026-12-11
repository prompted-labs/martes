"""The C-06 daemon client against an in-process loopback daemon (S-06 success criteria).

* a remote-role call with no pass is refused in code before the provider is invoked: zero chat
  requests reach the listener, no ``egress_denied`` row, no ledger row;
* a non-loopback, non-gateway endpoint is ``ConfigLocked("daemon.endpoint")`` before any byte
  leaves; so is a daemon port listening beyond loopback (bare host);
* startup runs the version record and the role-class check with no chat or embed request;
* chat in tool and prompted mode writes one ledger row per request with the required fields;
  transient failures retry within bounds; failures map to the named errors;
* the embedding role runs the before/after check, with ``ModelIdentityChanged``, the error
  event and the audit row on a change; vectors are checked for NaN and dimension.

No live call: the daemon here is ``llm_support.LoopbackDaemon`` on an ephemeral 127.0.0.1 port.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
from collections.abc import Callable
from typing import Any, ClassVar

import pydantic_ai
import pytest
from llm_support import (
    EMBED_DIGEST,
    EMBED_TAG,
    MARTES_TAG,
    REMOTE_TAG,
    Engine,
    LoopbackDaemon,
    audit_fields,
    error_reply,
    json_reply,
    synthetic_digest,
    tags_entry,
    text_reply,
    tool_reply,
)
from pydantic_ai import Agent

from martes.config import ConfigInvalid, ConfigLocked
from martes.config.environment import DaemonEndpoint as ConfigEndpoint
from martes.contracts.crop_check import CropCheck
from martes.contracts.research_plan import ResearchPlan
from martes.egress import (
    DaemonPass,
    DependencyAuthFailed,
    GatePassMissing,
    pass_scope,
)
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import (
    DaemonClient,
    LedgeredModel,
    LlmPathRefused,
    ModelIdentityChanged,
    ModelUnavailable,
    StructuredInputPass,
    TypedOutputFailed,
    ValidationFailed,
)
from martes.llm import model as llm_model
from martes.llm.prompts import package_prompt_registry
from martes.obs import counter
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import validate_log_record

PROMPT = "martes.prompt.crop_check"
CROP = {"crop_id": "crop-1", "content": "table", "is_complete": True, "issues": []}


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(llm_model, "BACKOFF_SECONDS", (0.0, 0.0))


def _canary_pass() -> StructuredInputPass:
    return StructuredInputPass(package_fixture_manifest().load("canary.request_text"))


def _lines(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    out = []
    for record in caplog.records:
        if record.name.startswith("martes.llm"):
            parsed = json.loads(MartesFormatter().format(record))
            assert validate_log_record(parsed) == [], parsed
            out.append(parsed)
    return out


# ---------------------------------------------------------------- startup


def test_llm_startup_reads_version_and_tags_only(engine: Engine) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        startup = client.startup
        assert startup.version.reported == "0.0.0" and not startup.version.changed
        assert startup.listen is not None and startup.listen.loopback_only
        assert [r.role for r in startup.local_roles] == ["embedding"]
        reports = {r.role: r for r in await client.role_report()}
        assert reports["classifier"].status.startswith("not configured")
        assert reports["embedding"].digest == reports["embedding"].digest_pin

    daemon = engine.run(scenario)
    assert daemon.paths() == ["/api/version", "/api/tags", "/api/tags"]
    assert daemon.paths("POST") == []
    assert engine.rows() == []


def test_llm_startup_refuses_a_non_loopback_endpoint_before_any_byte(engine: Engine) -> None:
    async def main() -> LoopbackDaemon:
        async with LoopbackDaemon() as daemon:
            config = engine.config(daemon)
            for host in ("192.0.2.10", "10.1.2.3", "8.8.8.8"):
                endpoint = ConfigEndpoint(
                    base_url=f"http://{host}:{daemon.port}",
                    host=host,
                    port=daemon.port,
                    form=config.endpoint.form,
                )
                moved = dataclasses.replace(config, endpoint=endpoint)
                with pytest.raises(ConfigLocked) as caught:
                    await DaemonClient.start(
                        moved, policy=engine.policy, audit=engine.audit, database=engine.database
                    )
                assert caught.value.key == "daemon.endpoint"
            return daemon

    daemon = asyncio.run(main())
    assert daemon.connections == 0 and daemon.requests == []


def test_llm_startup_refuses_a_daemon_port_open_beyond_loopback(engine: Engine) -> None:
    async def main() -> LoopbackDaemon:
        async with LoopbackDaemon(host="0.0.0.0") as daemon:  # noqa: S104 - the case under test
            with pytest.raises(ConfigLocked) as caught:
                await engine.start(daemon)
            assert caught.value.key == "daemon.endpoint"
            assert caught.value.reason_code == "daemon_listen_not_loopback"
            return daemon

    daemon = asyncio.run(main())
    assert daemon.requests == []


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        (tags_entry(EMBED_TAG, digest=synthetic_digest("moved")), "digest_mismatch"),
        (tags_entry(EMBED_TAG, remote_model="m", remote_host="https://h.invalid"),
         "remote_field_present"),
        (tags_entry("something-else:latest"), "tag_absent"),
    ],
)  # fmt: skip
def test_llm_startup_role_class_check(
    engine: Engine, entry: dict[str, Any], reason: str, llm_log: pytest.LogCaptureFixture
) -> None:
    async def main() -> LoopbackDaemon:
        async with LoopbackDaemon(tags=[entry]) as daemon:
            with pytest.raises(ConfigLocked) as caught:
                await engine.start(daemon)
            assert caught.value.key == "models.embedding"
            assert caught.value.reason_code == reason
            return daemon

    daemon = asyncio.run(main())
    assert daemon.paths("POST") == []
    assert any(line["event"] == "role_class_refused" for line in _lines(llm_log))


def test_llm_startup_records_a_daemon_version_change(
    engine: Engine, llm_log: pytest.LogCaptureFixture
) -> None:
    before = counter("daemon_version_changed_count").total()

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        assert client.startup.version.changed

    engine.run(scenario, LoopbackDaemon(version="0.0.1"))
    assert counter("daemon_version_changed_count").total() == before + 1
    warnings = [line for line in _lines(llm_log) if line["event"] == "daemon_version_changed"]
    assert warnings and warnings[0]["level"] == "warning"


# ---------------------------------------------------------------- the remote-role pass


class GatePass(DaemonPass):
    """A test-side pass of the other designed kind: C-06 accepts only its own pass at M0."""

    pass_kind: ClassVar[str] = "GatePass"  # noqa: S105 - a pass kind name, not a secret


def test_llm_remote_call_without_pass_is_refused_before_the_provider(
    engine: Engine, run: str
) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies.append(tool_reply(REMOTE_TAG, CROP))
        model = client.remote_model("ingestion", PROMPT)
        agent: Agent[None, Any] = Agent(model, output_type=CropCheck)
        with pytest.raises(GatePassMissing):
            await agent.run("free text")
        with pytest.raises(GatePassMissing):
            await client.chat("ingestion", PROMPT, "free request text")  # type: ignore[arg-type]

    daemon = engine.run(scenario)
    assert daemon.paths("POST") == []
    assert engine.rows() == []
    assert audit_fields(engine.database, "egress_denied") == []


def test_llm_a_pass_of_another_kind_is_refused_in_code(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        model = client.remote_model("ingestion", PROMPT)
        agent: Agent[None, Any] = Agent(model, output_type=CropCheck)
        with pass_scope(GatePass()), pytest.raises(GatePassMissing):
            await agent.run("free text")

    daemon = engine.run(scenario)
    assert daemon.paths("POST") == [] and engine.rows() == []


def test_llm_model_call_outside_a_run_is_refused(engine: Engine) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        with pytest.raises(LlmPathRefused):
            await client.chat("ingestion", PROMPT, _canary_pass())

    daemon = engine.run(scenario)
    assert daemon.paths("POST") == []


def test_llm_prompt_role_must_match(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        with pytest.raises(LlmPathRefused):
            await client.chat("martes", PROMPT, _canary_pass())
        with pytest.raises(LlmPathRefused):
            client.remote_model("embedding", PROMPT)

    engine.run(scenario)


# ------------------------------------------------------- the research prompt role (S-97b)

# The three registered angle templates and the plan prompt are role ``research``; the one
# binding they ride is ``helpers`` (the research class's only model role). ``REMOTE_ROLES`` is
# exactly the three ``remote`` C-06 roles: ``embedding``/``classifier`` are local, and
# ``_remote_binding`` refuses them before the prompt-role comparison.
ANGLE_PROMPTS = (
    "martes.prompt.research_angle_literature",
    "martes.prompt.research_angle_handbooks",
    "martes.prompt.research_angle_dataset",
)
REMOTE_ROLES = ("martes", "helpers", "ingestion")
RESEARCH_ON_HELPERS = ("research", "helpers")
RESEARCH_PLAN = {
    "properties": [
        {
            "property": "band_gap",
            "angle_tasks": [
                {"angle": "literature", "focus": "focus", "task": "task"},
                {"angle": "handbooks", "focus": "focus", "task": "task"},
                {"angle": "dataset", "focus": "focus", "task": "task"},
            ],
        }
    ]
}


def test_llm_research_calls_are_admitted_on_the_helpers_binding(engine: Engine, run: str) -> None:
    """The research-plan call and the three angle-child calls pass the role guard (S-97b)."""

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        for prompt_id in ANGLE_PROMPTS:
            model = client.remote_model("helpers", prompt_id)
            assert isinstance(model, LedgeredModel)
            assert (model.binding.role, model.prompt.prompt_id) == ("helpers", prompt_id)
        daemon.chat_replies.append(tool_reply(MARTES_TAG, RESEARCH_PLAN))
        result = await client.chat("helpers", "martes.prompt.research_plan", _canary_pass())
        assert isinstance(result.output, ResearchPlan)
        assert (result.role, result.prompt_id) == ("helpers", "martes.prompt.research_plan")

    daemon = engine.run(scenario)
    chat = [request for request in daemon.requests if request.path == "/v1/chat/completions"]
    assert len(chat) == 1
    assert chat[0].json()["model"] == MARTES_TAG
    (row,) = engine.rows()
    assert (row.role, row.prompt_id, row.status) == (
        "helpers",
        "martes.prompt.research_plan",
        "ok",
    )  # fmt: skip


def test_llm_prompt_role_admits_only_the_declared_pairs(engine: Engine) -> None:
    """Every shipped prompt × every remote role is admitted iff identity or research→helpers.

    The negative is the load-bearing half: any table row beyond ``research``→``helpers``, or any
    relaxation of the comparison, trips it. A refused pair writes no request.
    """
    registry = package_prompt_registry()
    pairs = [(registry.get(pid), role) for pid in registry.ids() for role in REMOTE_ROLES]
    outcomes: dict[tuple[str, str], str] = {}

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        for template, role in pairs:
            admitted = template.role == role or (template.role, role) == RESEARCH_ON_HELPERS
            try:
                client.remote_model(role, template.prompt_id)
            except LlmPathRefused as refusal:
                assert not admitted, (template.prompt_id, role)
                assert refusal.reason_code == "prompt_role_mismatch", (template.prompt_id, role)
                outcomes[(template.prompt_id, role)] = "refused"
            else:
                assert admitted, (template.prompt_id, role)
                outcomes[(template.prompt_id, role)] = "admitted"

    daemon = engine.run(scenario)
    assert daemon.paths("POST") == []
    assert len(outcomes) == len(pairs)
    expected = {
        (template.prompt_id, role)
        for template, role in pairs
        if template.role == role or (template.role, role) == RESEARCH_ON_HELPERS
    }
    assert {pair for pair, verdict in outcomes.items() if verdict == "admitted"} == expected
    research_prompts = {pid for pid in registry.ids() if registry.get(pid).role == "research"}
    assert research_prompts == {
        "martes.prompt.research_plan",
        "martes.prompt.research_brief",
        *ANGLE_PROMPTS,
    }
    for prompt_id in research_prompts:
        assert outcomes[(prompt_id, "helpers")] == "admitted", prompt_id
    for pair in (
        ("martes.prompt.research_plan", "martes"),
        ("martes.prompt.research_plan", "ingestion"),
        ("martes.prompt.query_spec", "helpers"),
        ("martes.prompt.crop_check", "helpers"),
    ):
        assert outcomes[pair] == "refused", pair


# ---------------------------------------------------------------- remote-role chat


def test_llm_chat_tool_mode_writes_the_ledger_row(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies.append(tool_reply(REMOTE_TAG, CROP, prompt=11, out=7))
        result = await client.chat("ingestion", PROMPT, _canary_pass())
        assert isinstance(result.output, CropCheck) and result.output.crop_id == "crop-1"
        assert result.persist_text == "never" and result.output_mode == "tool"
        assert (result.input_tokens, result.output_tokens, result.requests) == (11, 7, 1)

    daemon = engine.run(scenario)
    chat = [r for r in daemon.requests if r.path == "/v1/chat/completions"]
    assert len(chat) == 1
    assert "authorization" not in chat[0].headers
    body = chat[0].json()
    assert body["model"] == REMOTE_TAG and body["tool_choice"] == "required"
    assert body["tools"][0]["function"]["name"] == "final_result"
    user = [m for m in body["messages"] if m["role"] == "user"]
    canary = package_fixture_manifest().load("canary.request_text").text()
    assert json.dumps(user).count(canary.strip()[:40]) == 1
    (row,) = engine.rows()
    template = package_prompt_registry().get(PROMPT)
    assert (row.prompt_id, row.prompt_version, row.prompt_sha256) == (
        PROMPT, template.version, template.sha256
    )  # fmt: skip
    assert (row.role, row.call_kind, row.model_tag, row.model_digest) == (
        "ingestion", "chat", REMOTE_TAG, None
    )  # fmt: skip
    assert (row.output_mode, row.input_tokens, row.output_tokens, row.status) == (
        "tool", 11, 7, "ok"
    )  # fmt: skip
    assert row.duration_ms >= 0 and row.run_id == run


def test_llm_chat_prompted_mode(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies.append(text_reply(REMOTE_TAG, json.dumps(CROP)))
        result = await client.chat("ingestion", PROMPT, _canary_pass(), output_mode="prompted")
        assert isinstance(result.output, CropCheck) and result.output_mode == "prompted"

    daemon = engine.run(scenario)
    body = next(r for r in daemon.requests if r.path == "/v1/chat/completions").json()
    assert "tools" not in body or not body["tools"]
    (row,) = engine.rows()
    assert row.output_mode == "prompted" and row.status == "ok"


def test_llm_chat_retries_a_transient_failure(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies += [error_reply(503), tool_reply(REMOTE_TAG, CROP)]
        result = await client.chat("ingestion", PROMPT, _canary_pass())
        assert len(result.call_ids) == 2

    daemon = engine.run(scenario)
    assert daemon.paths("POST").count("/v1/chat/completions") == 2
    first, second = engine.rows()
    assert (first.status, first.reason_code, first.input_tokens) == (
        "failed", "daemon_server_error", None
    )  # fmt: skip
    assert second.status == "ok"


def test_llm_chat_retries_are_bounded(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies += [error_reply(503)] * 5
        with pytest.raises(Exception) as caught:
            await client.chat("ingestion", PROMPT, _canary_pass())
        assert type(caught.value).__name__ == "DependencyUnavailable"

    daemon = engine.run(scenario)
    assert daemon.paths("POST").count("/v1/chat/completions") == 1 + llm_model.TRANSIENT_RETRIES
    assert [r.status for r in engine.rows()] == ["failed"] * (1 + llm_model.TRANSIENT_RETRIES)


@pytest.mark.parametrize(
    ("status", "error"), [(404, ModelUnavailable), (401, DependencyAuthFailed)]
)
def test_llm_chat_maps_rejections(
    engine: Engine, run: str, status: int, error: type[Exception]
) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies.append(error_reply(status))
        with pytest.raises(error):
            await client.chat("ingestion", PROMPT, _canary_pass())

    daemon = engine.run(scenario)
    assert daemon.paths("POST").count("/v1/chat/completions") == 1
    (row,) = engine.rows()
    assert row.status == "failed" and row.reason_code


def test_llm_chat_invalid_output_is_typed_output_failed(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies += [tool_reply(REMOTE_TAG, {"crop_id": "x"})] * 4
        with pytest.raises(TypedOutputFailed) as caught:
            await client.chat("ingestion", PROMPT, _canary_pass())
        assert caught.value.step == "crop_check"

    daemon = engine.run(scenario)
    assert daemon.paths("POST").count("/v1/chat/completions") == 3
    assert [r.status for r in engine.rows()] == ["ok"] * 3


def test_llm_unset_remote_tag_is_refused(engine: Engine, run: str) -> None:
    async def main() -> None:
        async with LoopbackDaemon() as daemon:
            config = engine.config(daemon)
            entries = dict(config.snapshot.entries)
            entry = entries["models.helpers.tag"]
            entries["models.helpers.tag"] = dataclasses.replace(entry, value=None)
            snapshot = dataclasses.replace(config.snapshot, entries=entries)
            client = await DaemonClient.start(
                dataclasses.replace(config, snapshot=snapshot),
                policy=engine.policy,
                audit=engine.audit,
                database=engine.database,
            )
            try:
                with pytest.raises(ConfigInvalid) as caught:
                    client.remote_model("helpers", "martes.prompt.query_spec")
                assert caught.value.reason_code == "role_tag_unset"
            finally:
                await client.aclose()

    asyncio.run(main())


# ---------------------------------------------------------------- the embedding role


def _embed_ok(vectors: list[list[float]], tokens: int = 4) -> tuple[int, bytes]:
    return json_reply({"model": EMBED_TAG, "embeddings": vectors, "prompt_eval_count": tokens})


def test_llm_embed_checks_identity_before_and_after(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.embed_replies.append(_embed_ok([[0.25, -0.5, 1.0]]))
        fixture = package_fixture_manifest().load("canary.request_text")
        result = await client.embed([fixture], dimension=3)
        assert result.dimension == 3 and result.vectors == ((0.25, -0.5, 1.0),)
        assert result.model_tag == EMBED_TAG and result.input_tokens == 4

    daemon = engine.run(scenario)
    assert daemon.paths()[2:] == ["/api/tags", "/api/embed", "/api/tags"]
    embed = next(r for r in daemon.requests if r.path == "/api/embed").json()
    assert embed["model"] == EMBED_TAG and len(embed["input"]) == 1
    (row,) = engine.rows()
    assert (row.call_kind, row.output_mode, row.prompt_id, row.prompt_sha256) == (
        "embed", "embedding", None, None
    )  # fmt: skip
    assert (row.model_digest, row.input_tokens, row.output_tokens) == (
        EMBED_DIGEST, 4, 0
    )  # fmt: skip


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (b'{"embeddings": [[0.1, NaN]]}', "embedding_not_finite"),
        (b'{"embeddings": [[0.1, 1e999]]}', "embedding_not_finite"),
        (b'{"embeddings": [[0.1, 0.2]]}', "embedding_dimension_mismatch"),
        (b'{"embeddings": [[0.1, 0.2, 0.3], [0.1]]}', "embedding_count_mismatch"),
        (b'{"embeddings": [["a", 0.2, 0.3]]}', "embedding_value_invalid"),
    ],
)
def test_llm_embed_refuses_bad_vectors(engine: Engine, run: str, body: bytes, reason: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.embed_replies.append((200, body))
        fixture = package_fixture_manifest().load("canary.request_text")
        with pytest.raises(ValidationFailed) as caught:
            await client.embed([fixture], dimension=3)
        assert caught.value.reason_code == reason

    engine.run(scenario)
    (row,) = engine.rows()
    assert row.status == "failed" and row.reason_code == reason


def _repoint(**fields: Any) -> Callable[[LoopbackDaemon], None]:
    def change(daemon: LoopbackDaemon) -> None:
        daemon.tags = [tags_entry(EMBED_TAG, **fields)]

    return change


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (_repoint(digest=synthetic_digest("repointed")), "digest_changed"),
        (_repoint(remote_model="m", remote_host="https://h.invalid"), "remote_fields_changed"),
    ],
)
def test_llm_embed_identity_change_after_the_call(
    engine: Engine,
    run: str,
    llm_log: pytest.LogCaptureFixture,
    change: Callable[[LoopbackDaemon], None],
    reason: str,
) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.on_embed = change
        daemon.embed_replies.append(_embed_ok([[0.1, 0.2, 0.3]]))
        fixture = package_fixture_manifest().load("canary.request_text")
        with pytest.raises(ModelIdentityChanged) as caught:
            await client.embed([fixture])
        assert caught.value.possible_disclosure is True
        assert caught.value.reason_code == reason

    engine.run(scenario)
    (audit_row,) = audit_fields(engine.database, "model_identity_changed")
    assert audit_row["possible_disclosure"] is True
    assert audit_row["payload_class"] == "fixture" and audit_row["role"] == "embedding"
    events = [line for line in _lines(llm_log) if line["event"] == "model_identity_changed"]
    assert events and events[0]["level"] == "error"
    assert events[0]["possible_disclosure"] is True
    assert [r.reason_code for r in engine.rows()] == ["model_identity_changed"]


def test_llm_embed_identity_failure_before_the_call_sends_nothing(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.tags = [tags_entry(EMBED_TAG, digest=synthetic_digest("moved"))]
        fixture = package_fixture_manifest().load("canary.request_text")
        with pytest.raises(ModelIdentityChanged) as caught:
            await client.embed([fixture])
        assert caught.value.possible_disclosure is False

    daemon = engine.run(scenario)
    assert "/api/embed" not in daemon.paths()
    (audit_row,) = audit_fields(engine.database, "model_identity_changed")
    assert audit_row["possible_disclosure"] is False
    assert engine.rows() == []


def test_llm_embed_refuses_free_text(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        with pytest.raises(TypeError):
            await client.embed(["free request text"])  # type: ignore[list-item]

    daemon = engine.run(scenario)
    assert "/api/embed" not in daemon.paths()


# ---------------------------------------------------------------- process hygiene


def test_llm_import_turns_off_the_terminal_banner() -> None:
    assert pydantic_ai.BANNER_ENABLED is False


def test_llm_log_lines_validate(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies += [error_reply(503), tool_reply(REMOTE_TAG, CROP)]
        await client.chat("ingestion", PROMPT, _canary_pass())

    engine.run(scenario)
    lines = _lines(llm_log)
    events = {line["event"] for line in lines}
    assert {"policy_structured_input", "llm_request_retried", "llm_daemon_ready"} <= events
    canary = package_fixture_manifest().load("canary.request_text").text()
    marker = canary.split("marker ", 1)[1].split(" ", 1)[0]
    assert all(marker not in json.dumps(line) for line in lines)
