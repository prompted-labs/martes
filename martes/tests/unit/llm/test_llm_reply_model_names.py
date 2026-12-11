"""S-19 option B: the reply-reported model name is bound to the configured tag by exact equality.

Live fact (``proving/reply_names/verdict.md``): 18 of 18 replies for ``glm-5.3-flash:cloud`` name
``glm-5.3-flash``, the base the daemon asks ollama.com for. Security's ruling
(``S-19_reply_model_ruling.md``, Re-ruling 1 (3)) admits exactly ``{tag, base(tag)}``, with the
base computed from the configured tag by the daemon's v0.40.19 rule, for the ``:cloud`` form only.
One test per invariant:

* **exact equality** -- the tag and its base are admitted; every near miss (case, prefix,
  suffix, whitespace, another source suffix) is ``pass_content_history_reply_model``;
* **local tags are not widened** -- a tag without ``:cloud`` admits only itself;
* **the base comes from configuration** -- fixed when the binding is built, before any request,
  and unchanged by any reply; no reply-shaped name widens it;
* **``-cloud`` is not stripped** -- with or without a colon (the legacy form is not implemented);
* **empty or odd tags fail closed** -- no base, and an empty tag admits nothing;
* **the reply name is never recorded** -- not in the log record, the ledger or the database, and
  the span attribute the product's pydantic-ai instrumentation sets for it is dropped before
  export (end to end);
* end to end through the real client and the loopback daemon, a reply naming the base passes its
  output retry.
"""

from __future__ import annotations

import json
import secrets
from typing import Any

import pytest
from llm_support import REMOTE_TAG, Engine, LoopbackDaemon, tool_reply
from opentelemetry.sdk.trace import ReadableSpan, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic_ai.messages import ModelMessage, ModelRequest, ModelResponse, TextPart, UserPromptPart
from pydantic_ai.models import ModelRequestParameters, instrumented

from martes.contracts.crop_check import CropCheck
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import DaemonClient, StructuredInputPass
from martes.llm import client as client_module
from martes.llm.binding import (
    ContentBinding,
    OutputReference,
    cloud_base,
    reply_model_names,
)
from martes.llm.errors import PassContentRefused
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import validate_log_record
from martes.obs.telemetry import AllowlistSpanProcessor
from martes.state import Database

CANARY = "canary.request_text"
PROMPT = "martes.prompt.crop_check"
BASE = "glm-5.3-flash"
GOOD = {"crop_id": "crop-1", "content": "table", "is_complete": True, "issues": []}
BAD = {"crop_id": "crop-1"}
REPLY_REFUSED = "pass_content_history_reply_model"

# ---------------------------------------------------------------- the base rule


@pytest.mark.parametrize(
    ("tag", "base"),
    [
        pytest.param("glm-5.3-flash:cloud", "glm-5.3-flash", id="site-glm"),
        pytest.param("deepseek-v4.1-flash:cloud", "deepseek-v4.1-flash", id="site-deepseek"),
        pytest.param("library/qwen3:cloud", "library/qwen3", id="namespaced"),
        pytest.param("x-cloud:cloud", "x-cloud", id="base-with-dash-cloud-no-colon"),
        # local tags: no base
        pytest.param("glm-5.3-flash", None, id="local-bare"),
        pytest.param("qwen3:8b", None, id="local-with-tag"),
        pytest.param("embeddinggemma-2:latest", None, id="local-latest"),
        # ``-cloud`` is not stripped, with or without a colon
        pytest.param("glm-5.3-flash-cloud", None, id="dash-cloud-no-colon"),
        pytest.param("llama3:8b-cloud", None, id="legacy-dash-cloud-after-colon"),
        # other cases and forms
        pytest.param("glm-5.3-flash:CLOUD", None, id="upper-case-suffix"),
        pytest.param("glm-5.3-flash:Cloud", None, id="mixed-case-suffix"),
        pytest.param("glm-5.3-flash:local", None, id="local-source-suffix"),
        pytest.param("glm-5.3-flash:cloudy", None, id="longer-suffix"),
        pytest.param("glm-5.3-flash:xcloud", None, id="suffix-ends-in-cloud"),
        # nested source suffixes
        pytest.param("x:local:cloud", None, id="nested-local"),
        pytest.param("x:cloud:cloud", None, id="nested-cloud"),
        pytest.param("x:8b-cloud:cloud", None, id="nested-legacy"),
        # nested source suffixes in another case (R12-1): the nested check is case-insensitive
        pytest.param("x:Local:cloud", None, id="nested-local-title-case"),
        pytest.param("x:LOCAL:cloud", None, id="nested-local-upper-case"),
        pytest.param("x:Cloud:cloud", None, id="nested-cloud-title-case"),
        pytest.param("x:CLOUD:cloud", None, id="nested-cloud-upper-case"),
        pytest.param("x:8b-CLOUD:cloud", None, id="nested-legacy-upper-case"),
        pytest.param("x:8b-Cloud:cloud", None, id="nested-legacy-title-case"),
        # a nested segment that only contains, or starts with, a source word is not a source
        pytest.param("x:8b-cloudy:cloud", "x:8b-cloudy", id="nested-segment-cloudy"),
        pytest.param("x:localhost:cloud", "x:localhost", id="nested-segment-localhost"),
        # empty or odd tags
        pytest.param(":cloud", None, id="empty-base"),
        pytest.param("x::cloud", None, id="colon-terminated-base"),
        pytest.param("::cloud", None, id="colon-only-base"),
        pytest.param(":x:cloud", None, id="colon-leading-base"),
        pytest.param("a::b:cloud", None, id="empty-inner-segment"),
        pytest.param("", None, id="empty"),
        pytest.param("cloud", None, id="bare-cloud"),
        pytest.param("glm 5:cloud", None, id="space"),
        pytest.param("glm-5.3-flash:cloud ", None, id="trailing-space"),
        pytest.param("glm-5.3-flash:cloud\n", None, id="trailing-newline"),
        pytest.param("glmé:cloud", None, id="non-ascii"),
        pytest.param("a" * 123 + ":cloud", None, id="too-long"),
        pytest.param(None, None, id="none"),
        pytest.param(7, None, id="not-a-string"),
    ],
)
def test_llm_cloud_base_follows_the_configured_tag_rule(tag: Any, base: str | None) -> None:
    assert cloud_base(tag) == base


def test_llm_cloud_base_rejects_a_str_subclass() -> None:
    class Tag(str):
        __slots__ = ()

    assert cloud_base(Tag("glm-5.3-flash:cloud")) is None
    assert reply_model_names(Tag("glm-5.3-flash:cloud")) == frozenset()


@pytest.mark.parametrize(
    ("tag", "names"),
    [
        pytest.param(REMOTE_TAG, {REMOTE_TAG, BASE}, id="cloud"),
        pytest.param("qwen3:8b", {"qwen3:8b"}, id="local"),
        pytest.param("glm-5.3-flash-cloud", {"glm-5.3-flash-cloud"}, id="dash-cloud"),
        pytest.param("llama3:8b-cloud", {"llama3:8b-cloud"}, id="legacy"),
        pytest.param(":cloud", {":cloud"}, id="empty-base"),
        pytest.param("x::cloud", {"x::cloud"}, id="colon-terminated-base"),
        pytest.param("", set(), id="empty"),
        pytest.param(None, set(), id="none"),
    ],
)
def test_llm_reply_model_names_are_the_tag_and_its_base(tag: Any, names: set[str]) -> None:
    assert reply_model_names(tag) == frozenset(names)


# ---------------------------------------------------------------- the check, directly


def _history(tag: str | None, reply_name: Any, model_id: Any = "unset") -> str | None:
    """Record one reply naming ``reply_name``; check a retry carrying it as history."""
    binding = ContentBinding(
        prompt_text="unused",
        contract=CropCheck,
        reference=OutputReference.of(ModelRequestParameters()),
        tag=tag,
    )
    text = package_fixture_manifest().load(CANARY).text()
    response = ModelResponse(parts=[TextPart('{"crop_id": "crop-1"}')], model_name=reply_name)
    binding.record(response)
    response.model_id = f"ollama:{tag}" if model_id == "unset" else model_id
    messages: list[ModelMessage] = [ModelRequest(parts=[UserPromptPart(text)]), response]
    granted = StructuredInputPass(package_fixture_manifest().load(CANARY))
    return binding.check(granted, messages, None, ModelRequestParameters())


@pytest.mark.parametrize("name", [REMOTE_TAG, BASE])
def test_llm_tag_and_base_are_admitted(name: str) -> None:
    assert _history(REMOTE_TAG, name) is None


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("glm-5.3-flash:CLOUD", id="case-suffix"),
        pytest.param("GLM-5.3-flash", id="case-base"),
        pytest.param("glm-5.3-flash ", id="trailing-space"),
        pytest.param(" glm-5.3-flash", id="leading-space"),
        pytest.param("glm-5.3", id="prefix-of-base"),
        pytest.param("glm-5.3-flash-x", id="base-is-prefix"),
        pytest.param("glm-5.3-flash:cloud:x", id="tag-is-prefix"),
        pytest.param("flash", id="suffix-of-base"),
        pytest.param("cloud", id="suffix-of-tag"),
        pytest.param("flash:cloud", id="suffix-of-tag-2"),
        pytest.param("x/glm-5.3-flash", id="base-is-suffix"),
        pytest.param("glm-5.3-flash:local", id="other-source"),
        pytest.param("glm-5.3-flash-cloud", id="dash-cloud"),
        pytest.param("another-model:cloud", id="another-model"),
        pytest.param("", id="empty"),
        pytest.param(None, id="none"),
    ],
)
def test_llm_near_miss_reply_names_are_refused(name: Any) -> None:
    """Exact equality: no prefix, suffix, case-folding or whitespace tolerance."""
    assert _history(REMOTE_TAG, name) == REPLY_REFUSED


def test_llm_colon_terminated_base_fails_closed_to_the_tag() -> None:
    """S-19 B-1: ``x::cloud`` has no base, so ``x:`` and ``x`` refuse; the tag is admitted."""
    assert _history("x::cloud", "x::cloud") is None
    assert _history("x::cloud", "x:") == REPLY_REFUSED
    assert _history("x::cloud", "x") == REPLY_REFUSED


@pytest.mark.parametrize("value", [REMOTE_TAG, BASE])
def test_llm_str_subclass_reply_name_is_refused(value: str) -> None:
    """S-19 B-2: a reply name that equals an accepted name but is not exactly ``str`` refuses."""

    class Name(str):
        __slots__ = ()

    name = Name(value)
    assert name == value and hash(name) == hash(value)
    assert _history(REMOTE_TAG, name) == REPLY_REFUSED


def test_llm_local_tag_is_not_widened() -> None:
    assert _history("qwen3:8b", "qwen3:8b") is None
    for name in ("qwen3", "qwen3:8b:cloud", "8b", "qwen3:latest"):
        assert _history("qwen3:8b", name) == REPLY_REFUSED, name


def test_llm_dash_cloud_tag_is_not_stripped() -> None:
    assert _history("glm-5.3-flash-cloud", "glm-5.3-flash-cloud") is None
    assert _history("glm-5.3-flash-cloud", "glm-5.3-flash") == REPLY_REFUSED
    assert _history("llama3:8b-cloud", "llama3:8b") == REPLY_REFUSED


def test_llm_empty_tag_admits_nothing() -> None:
    assert _history("", "") == REPLY_REFUSED
    assert _history(":cloud", "") == REPLY_REFUSED


def test_llm_model_id_must_name_the_served_tag() -> None:
    """The model id names the requested tag behind a short provider prefix, or it is refused."""
    assert _history(REMOTE_TAG, BASE, model_id=f"ollama:{BASE}") == "pass_content_history"
    assert _history(REMOTE_TAG, BASE, model_id="x" * 40 + ":" + REMOTE_TAG) == (
        "pass_content_history"
    )
    assert _history(REMOTE_TAG, BASE, model_id=None) is None


def test_llm_accepted_names_are_fixed_from_configuration_before_any_request() -> None:
    """Built from the tag at construction; no reply under check, nor any earlier, changes it."""
    binding = ContentBinding(prompt_text="unused", contract=CropCheck, tag=REMOTE_TAG)
    assert binding.reply_names == frozenset({REMOTE_TAG, BASE})
    for name in ("evil", "evil:cloud", f"{BASE}:local", BASE):
        binding.record(ModelResponse(parts=[TextPart("x")], model_name=name))
    assert binding.reply_names == frozenset({REMOTE_TAG, BASE})
    # A reply that is itself a ``:cloud`` name does not bring its own base in.
    assert _history(REMOTE_TAG, "evil:cloud") == REPLY_REFUSED
    assert _history(REMOTE_TAG, "evil") == REPLY_REFUSED


# ---------------------------------------------------------------- end to end, and the record


def _records(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    out = []
    for record in caplog.records:
        if record.name.startswith("martes"):
            parsed = json.loads(MartesFormatter().format(record))
            assert validate_log_record(parsed) == [], parsed
            out.append(parsed)
    return out


def _cells(database: Database) -> list[object]:
    cells: list[object] = []
    with database.transaction() as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for table in tables:
            for row in conn.execute(f'SELECT * FROM "{table}"'):  # noqa: S608 - sqlite_master names
                cells.extend(row)
    return cells


def _never_recorded(name: str, caplog: pytest.LogCaptureFixture, database: Database) -> None:
    for record in _records(caplog):
        assert name not in record.values(), record
    for cell in _cells(database):
        assert cell != name and cell != name.encode()


@pytest.mark.parametrize(
    ("reply_model", "admitted"),
    [
        pytest.param(BASE, True, id="base"),
        pytest.param(REMOTE_TAG, True, id="tag"),
        pytest.param("glm-5.3-flash:latest", False, id="other"),
    ],
)
def test_llm_reply_names_through_the_client(
    engine: Engine,
    run: str,
    llm_log: pytest.LogCaptureFixture,
    reply_model: str,
    admitted: bool,
) -> None:
    """The daemon's reply names ``reply_model``; the output retry carries it as history."""

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies += [tool_reply(reply_model, BAD), tool_reply(reply_model, GOOD)]
        granted = StructuredInputPass(package_fixture_manifest().load(CANARY))
        if admitted:
            result = await client.chat("ingestion", PROMPT, granted)
            assert isinstance(result.output, CropCheck) and result.requests == 2
            return
        with pytest.raises(PassContentRefused) as caught:
            await client.chat("ingestion", PROMPT, granted)
        assert caught.value.reason_code == REPLY_REFUSED

    daemon = engine.run(scenario)
    chats = [r for r in daemon.requests if r.path == "/v1/chat/completions"]
    assert len(chats) == (2 if admitted else 1)
    refusals = [r for r in _records(llm_log) if r["event"] == "pass_content_refused"]
    if admitted:
        assert refusals == []
    else:
        (record,) = refusals
        assert record["reason_code"] == REPLY_REFUSED and record["model_tag"] == REMOTE_TAG
    if reply_model != REMOTE_TAG:
        _never_recorded(reply_model, llm_log, engine.database)


def test_llm_reply_name_is_absent_from_every_record_even_when_admitted(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    """The base is admitted, and still appears in no log field and no database cell."""

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies += [tool_reply(BASE, GOOD)]
        granted = StructuredInputPass(package_fixture_manifest().load(CANARY))
        assert isinstance((await client.chat("ingestion", PROMPT, granted)).output, CropCheck)

    engine.run(scenario)
    _never_recorded(BASE, llm_log, engine.database)


class _Snapshot(SpanProcessor):
    """Records what each span carried when it ended, before the allowlist rewrites it."""

    def __init__(self) -> None:
        self.raw: list[str] = []

    def on_end(self, span: ReadableSpan) -> None:
        events = [(e.name, dict(e.attributes or {})) for e in span.events]
        self.raw.append(json.dumps([span.name, dict(span.attributes or {}), events], default=str))


def test_llm_reply_name_span_attribute_is_dropped_before_export_end_to_end(
    engine: Engine, run: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S-19 B-3: the product's own instrumentation (``client._instrumentation()``) on a real chat
    whose daemon reply names a sentinel. pydantic-ai puts it on the span; after the export
    allowlist processor it is in no exported span name, attribute or event.
    """
    sentinel = "zz-sentinel-reply-name-" + secrets.token_hex(6)
    snapshot = _Snapshot()
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(snapshot)
    provider.add_span_processor(AllowlistSpanProcessor())
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(instrumented, "get_tracer_provider", lambda: provider)
    settings = client_module._instrumentation().settings
    assert settings.include_content is False

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies += [tool_reply(sentinel, GOOD)]
        granted = StructuredInputPass(package_fixture_manifest().load(CANARY))
        assert isinstance((await client.chat("ingestion", PROMPT, granted)).output, CropCheck)

    try:
        engine.run(scenario)
        exported = exporter.get_finished_spans()
    finally:
        provider.shutdown()
    # The instrument is live: the reply name reached a span, under ``gen_ai.response.model``.
    assert any(sentinel in raw and "gen_ai.response.model" in raw for raw in snapshot.raw)
    assert exported
    for span in exported:
        events = [(e.name, dict(e.attributes or {})) for e in span.events]
        text = json.dumps([span.name, dict(span.attributes or {}), events], default=str)
        assert sentinel not in text and "gen_ai.response.model" not in text
