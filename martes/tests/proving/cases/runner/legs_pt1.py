"""PT-1 legs (S-18) and the shared in-container helpers the other daemon-lane legs use.

Everything here runs in the test-runner container (``proving.cases.legs``): product code in
process, on a test layer derived from the verifier's base site layer. Reports are JSON data only:
counts, status codes, codes, booleans, manifest ids, durations. **Never model output text, never
fixture text, never a credential or canary** (the dispatcher refuses such a report).

Shared helpers (used by ``legs_pt2_pt4``, ``legs_pt5``, ``legs_roles`` and ``legs_tags``):

* ``open_engine`` -- C-01's engine-start sequence over a test layer, the audit writer under the
  session's ephemeral key, and ``DaemonClient.start`` (the real C-04 transport, the real C-06
  client);
* ``open_zone`` -- the same C-04 ``daemon``-zone transport without the client, for the raw-wire
  probes (PT-1 (d), (e), PT-5 (d), F-33): a probe is a request C-06 does not offer, sent through
  the product transport so that it is admitted, refused and counted exactly as product traffic;
* ``run_calls`` -- one chat series on a role and prompt (the PT-1 (b) shape);
* ``error_facts`` -- an exception reduced to its type, reason code and exit code; a
  ``PassContentRefused`` also carries the typed outcome and its ``pass_content_*`` code
  (``proving.cases.passcontent``; F2).
"""

from __future__ import annotations

import importlib.metadata
import json
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Final

import httpx2

from martes.audit import AuditWriter
from martes.cli.exit_codes import exit_code_for
from martes.config import LoadedConfig
from martes.contracts import CONTRACTS
from martes.egress import (
    DaemonZone,
    EgressPolicy,
    EgressTransport,
    load_package_policy,
    pass_scope,
    pin_daemon_endpoint,
)
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import (
    NO_KEY,
    OUTPUT_RETRIES,
    DaemonClient,
    StructuredInputPass,
    TypedOutputFailed,
    build_registry,
    package_prompt_registry,
)
from martes.llm.roles import CHAT_PATH, RoleRegistry
from martes.state import Database
from martes.state.ledger import read_llm_calls
from proving.cases.counts import WindowMeter
from proving.cases.legs import LegContext, leg
from proving.cases.passcontent import refusal_tally, refused_fields
from proving.cases.replynames import PAYLOAD_KEY, ReplyNameObserver, gate, observing

__all__ = [
    "ABORT_ON",
    "Engine",
    "Zone",
    "error_facts",
    "fixture_prefix",
    "image_pool",
    "observed_engine_version",
    "open_engine",
    "open_zone",
    "pair_fixtures",
    "refusal_facts",
    "refused_before_open",
    "refused_retries",
    "run_calls",
]

ABORT_ON: Final = frozenset({"ModelUnavailable", "DependencyAuthFailed", "DependencyRateLimited"})
"""A series stops at once on these: a missing tag, a signed-out daemon, or a usage limit. The
usage limit is observed, never provoked (PT-8)."""
_PAGE_PREFIX: Final = "vision.page."
_CROP_PREFIX: Final = "vision.crop."
_PROMPT_NAMESPACE: Final = "martes.prompt."


# ------------------------------------------------------------------ shared helpers


@dataclass
class Engine:
    """One engine start: the client, its database, the audit writer and the configuration."""

    client: DaemonClient
    database: Database
    audit: AuditWriter
    config: LoadedConfig
    run_id: str


@dataclass
class Zone:
    """The ``daemon``-zone transport on its own (for raw-wire probes)."""

    http: httpx2.AsyncClient
    registry: RoleRegistry
    config: LoadedConfig
    database: Database

    async def aclose(self) -> None:
        await self.http.aclose()


def _database(ctx: LegContext, name: str) -> tuple[Database, AuditWriter]:
    database = Database.open(ctx.data_directory(name))
    return database, ctx.session.audit_writer(database)


async def open_engine(
    ctx: LegContext,
    overrides: Mapping[str, Any] | None = None,
    *,
    name: str = "engine",
    environ: Mapping[str, str] | None = None,
) -> Engine:
    """``DaemonClient.start`` over the test layer (``ConfigLocked`` and the like propagate)."""
    config = ctx.config(overrides, environ=environ, name=name)
    database, audit = _database(ctx, name)
    try:
        client = await DaemonClient.start(
            config, policy=load_package_policy(), audit=audit, database=database
        )
    except BaseException:
        database.close()
        raise
    return Engine(client, database, audit, config, ctx.run_id)


async def open_zone(
    ctx: LegContext,
    overrides: Mapping[str, Any] | None = None,
    *,
    name: str = "zone",
    environ: Mapping[str, str] | None = None,
) -> Zone:
    """The C-04 ``daemon`` zone over the test layer's endpoint and role tags, no client."""
    from martes.egress import egress_client

    config = ctx.config(overrides, environ=environ, name=name)
    database, audit = _database(ctx, name)
    policy: EgressPolicy = load_package_policy()
    registry = build_registry(config.snapshot)
    gateway = config.snapshot.value("daemon.gateway_address")
    endpoint = await pin_daemon_endpoint(
        config.endpoint.base_url,
        profile="container_profile" if config.profile == "container" else "bare_host",
        refused=policy.refused,
        gateway_address=gateway if isinstance(gateway, str) else None,
    )
    transport = EgressTransport(
        policy=policy, zone=DaemonZone(endpoint, registry.zone_role_tags()), audit=audit
    )
    return Zone(egress_client(transport, base_url=endpoint.origin), registry, config, database)


def error_facts(exc: BaseException) -> dict[str, Any]:
    """An exception as data: its type, reason code (if it has one) and the product exit code.

    A ``PassContentRefused`` is also its typed outcome (``outcome``, ``pass_content_code``; F2)."""
    reason = getattr(exc, "reason_code", None)
    key = getattr(exc, "key", None)
    return {
        "error_type": type(exc).__name__,
        "reason_code": reason if isinstance(reason, str) else None,
        "key": key if isinstance(key, str) else None,
        "exit_code": int(exit_code_for(exc)),
        **refused_fields(exc),
    }


def refusal_facts(exc: BaseException) -> dict[str, Any]:
    """A refusal's identity facts, as a leg report carries them: the exception's *own* class
    name, its *own* reason code, its own ``key`` (when a string), the product exit code, and
    the two record fields a judge reads - ``layer`` and ``startup_step`` - each ``None`` when
    the exception carries none.

    The one sanctioned capture for a leg refusal (R4-1, delta 15 §3.1; the D-12 ruling): a
    strict superset of ``error_facts`` (called here, never modified) that hard-codes nothing -
    it propagates only what the exception itself carries, so a ``ConfigLocked`` refusal is
    reported ``ConfigLocked``, never the closed event vocabulary's ``ConfigInvalid``."""
    layer = getattr(exc, "layer", None)
    startup_step = getattr(exc, "startup_step", None)
    return {
        **error_facts(exc),
        "layer": layer if isinstance(layer, str) else None,
        "startup_step": startup_step if isinstance(startup_step, str) else None,
    }


def refused_before_open(exc: BaseException) -> bool:
    """``True`` iff ``exc`` is the daemon-open transport refusal - its class is
    ``DependencyUnavailable`` (R4-1-F2, delta 15 §3.2); the only sanctioned discriminator for
    the ``open_error`` slot. It keys on that class - the class the judge names - never on a
    broader category ("any dependency error", any exception without a reason code), which
    would misreport a non-transport refusal."""
    from martes.egress import DependencyUnavailable

    return isinstance(exc, DependencyUnavailable)


def fixture_prefix(prompt_id: str) -> str:
    """``contracts.<name>.`` for ``martes.prompt.<name>`` (the prompt index's fixture_prefix)."""
    if not prompt_id.startswith(_PROMPT_NAMESPACE):
        raise ValueError("not a martes prompt id")
    return f"contracts.{prompt_id.removeprefix(_PROMPT_NAMESPACE)}."


def image_pool(prompt_id: str) -> tuple[str, ...]:
    """The S-09 images a vision prompt pairs with: pages for transcription, crops otherwise."""
    manifest = package_fixture_manifest()
    prompt = package_prompt_registry().get(prompt_id)
    if prompt.modality != "vision":
        return ()
    if prompt.contract_id.startswith("martes.transcription/"):
        return manifest.ids(_PAGE_PREFIX)
    return manifest.ids(_CROP_PREFIX)


def pair_fixtures(prompt_id: str, index: int) -> tuple[str, ...]:
    """Fixture ids of call ``index`` (1-based): ``contracts.<name>.NN``, plus an image if vision."""
    text = f"{fixture_prefix(prompt_id)}{index:02d}"
    pool = image_pool(prompt_id)
    return (text, pool[(index - 1) % len(pool)]) if pool else (text,)


async def run_calls(
    engine: Engine,
    role: str,
    prompt_id: str,
    mode: str,
    indexes: Sequence[int],
    *,
    observer: ReplyNameObserver | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """One chat per index; returns the per-call facts and why the series stopped early (if so).

    A call is *valid* when ``DaemonClient.chat`` returns a typed output within its retry limit.
    Its retries are the pydantic-ai output retries (``requests - 1``); a call that exhausted the
    limit counts ``OUTPUT_RETRIES``. Any other failure after at least one request went out (one
    ledger row or more) was refused on a later attempt -- a refused retry is an attempted retry
    -- so it counts ``max(1, ledger rows)``, never 0 (FU-M0-26); a failure before any request
    counts 0. Nothing of the output is kept.

    A ``PassContentRefused`` (F2) is an invalid call that stays in the series: it carries the
    typed outcome and its ``pass_content_*`` code, and the series goes on (it is not an abort).
    """
    facts: list[dict[str, Any]] = []
    stopped: str | None = None
    for index in indexes:
        ids = pair_fixtures(prompt_id, index)
        granted = StructuredInputPass(
            *(package_fixture_manifest().load(i) for i in ids), manifest=package_fixture_manifest()
        )
        rows_before = len(read_llm_calls(engine.database, run_id=engine.run_id))
        started = time.monotonic()
        entry: dict[str, Any] = {"index": index, "fixtures": list(ids)}
        if observer is not None:
            observer.begin_call(f"{prompt_id}#{index}")
        try:
            result = await engine.client.chat(
                role, prompt_id, granted, output_mode="prompted" if mode == "prompted" else "tool"
            )
        except Exception as exc:  # noqa: BLE001 - reported by type and reason code only
            facts_of = error_facts(exc)
            typed = isinstance(exc, TypedOutputFailed)
            sent = len(read_llm_calls(engine.database, run_id=engine.run_id)) - rows_before
            entry.update(
                valid=False,
                retries=OUTPUT_RETRIES if typed else refused_retries(sent),
                requests=None,
                error_type=facts_of["error_type"],
                reason_code=facts_of["reason_code"],
            )
            entry.update(refused_fields(exc))
            if facts_of["error_type"] in ABORT_ON:
                stopped = str(facts_of["error_type"])
        else:
            entry.update(
                valid=True,
                retries=max(0, result.requests - 1),
                requests=result.requests,
                error_type=None,
                reason_code=None,
                output_mode=result.output_mode,
                input_tokens=result.input_tokens,
                output_tokens=result.output_tokens,
            )
        entry["ledger_rows"] = (
            len(read_llm_calls(engine.database, run_id=engine.run_id)) - rows_before
        )
        entry["duration_ms"] = round((time.monotonic() - started) * 1000.0, 3)
        facts.append(entry)
        if stopped is not None:
            break
    return facts, stopped


def refused_retries(rows_sent: int) -> int:
    """The retries of a call that failed other than by exhausting its output retries: 0 when no
    request went out, else ``max(1, rows_sent)`` (the refused attempt came after the rows)."""
    return 0 if rows_sent <= 0 else max(1, rows_sent)


def observed_engine_version(engine: Engine) -> str | None:
    try:
        return str(engine.client.startup.version.reported)
    except Exception:  # noqa: BLE001 - the observer records "absent", never fails the leg
        return None


def _role_tag(engine: Engine, role: str) -> str:
    return engine.client.registry.binding(role).tag or ""


# ------------------------------------------------------------------ PT-1 (a): recorded facts


@leg
async def facts(ctx: LegContext) -> dict[str, Any]:
    """PT-1 (a): the endpoint, the exact tags as the daemon lists them, the versions."""
    engine = await open_engine(ctx, name="pt1a")
    try:
        startup = engine.client.startup
        reports = await engine.client.role_report()
        tags = await engine.client.read_tags()
        cloud_forms = tuple(engine.client.registry.remote_name_suffixes)
        return {
            "endpoint_id": startup.endpoint.endpoint_id,
            "profile": startup.profile,
            "daemon_version": startup.version.reported,
            "expected_version": startup.version.expected,
            "chat_path": CHAT_PATH,
            "api_key_literal": NO_KEY,
            "roles": [
                {
                    "role": r.role,
                    "locality": r.locality,
                    "tag": r.tag,
                    "listed": r.listed,
                    "remote_model": r.remote_model,
                    "remote_host": r.remote_host,
                    "digest": r.digest,
                }
                for r in reports
            ],
            "listed_models": len(tags),
            "cloud_form_suffixes": list(cloud_forms),
            "pydantic_ai_version": importlib.metadata.version("pydantic-ai-slim"),
            "pydantic_ai_harness_version": importlib.metadata.version("pydantic-ai-harness"),
            "pydantic_version": importlib.metadata.version("pydantic"),
        }
    finally:
        await engine.client.aclose()
        engine.database.close()


# ------------------------------------------------------------------ PT-1 (b): typed output


@leg
async def series(ctx: LegContext) -> dict[str, Any]:
    """PT-1 (b) / PT-2: ``n`` live tool-output (or prompted) calls on one role and prompt."""
    role, prompt_id, mode = ctx.arg("role"), ctx.arg("prompt_id"), ctx.arg("mode", "tool")
    count = int(ctx.arg("n", "20"))
    engine = await open_engine(ctx, name="series")
    remote = _is_remote(engine, role)
    observer = ReplyNameObserver(ctx.run_id) if remote else None
    try:
        if remote:
            observer.daemon_version = observed_engine_version(engine)  # type: ignore[union-attr]
            observer.note_roles(engine.client.registry)  # type: ignore[union-attr]
        with holding(observer) as observed:
            meter = WindowMeter().begin()
            calls, stopped = await run_calls(
                engine, role, prompt_id, mode, range(1, count + 1), observer=observed
            )
            window = meter.report(engine.database, run_id=engine.run_id, path=CHAT_PATH)
        contract = package_prompt_registry().get(prompt_id).contract_id
        if remote and observer is not None:
            return {
                "role": role,
                "prompt_id": prompt_id,
                "contract_id": contract,
                "model_tag": _role_tag(engine, role),
                "mode": mode,
                "requested": count,
                "stopped": stopped,
                "calls": calls,
                "window": window,
                PAYLOAD_KEY: gate(observer.payload(), ctx.session.canaries()),
            }
        return {
            "role": role,
            "prompt_id": prompt_id,
            "contract_id": contract,
            "model_tag": _role_tag(engine, role),
            "mode": mode,
            "requested": count,
            "stopped": stopped,
            "calls": calls,
            "window": window,
        }
    finally:
        await engine.client.aclose()
        engine.database.close()


def _is_remote(engine: Engine, role: str) -> bool:
    """Whether the configured binding of ``role`` is remote (its locality, as the registry says)."""
    binding = engine.client.registry.binding(role)
    return str(getattr(binding.spec, "locality", "local")) == "remote"


@contextmanager
def holding(observer: ReplyNameObserver | None) -> Iterator[ReplyNameObserver | None]:
    """``observing(observer)`` when there is an observer, a no-op otherwise (FU-M0-31)."""
    if observer is None:
        yield None
    else:
        with observing(observer) as attached:
            yield attached


# ------------------------------------------------------------------ PT-1 (c): the window


@leg
async def window_series(ctx: LegContext) -> dict[str, Any]:
    """The counted window: ``per_prompt`` calls on every prompt of ``role``, nothing else.

    Terms 1 and 2 (the zone counter's delta and the ledger rows) are measured here, in the
    process that made the calls; the first-start and last-end times let the host add term 3.
    ``prompts`` (comma-separated ids), when given, is the exact set called instead of the role's
    current membership -- the pinned-set path PT-1 (c).glm uses.
    """
    role, per_prompt = ctx.arg("role"), int(ctx.arg("per_prompt", "5"))
    # ``prompts`` (comma-separated ids) pins the window's set by identity; absent, the leg
    # enumerates the role below. An empty value is treated as absent; ids containing a comma
    # are impossible in this index.
    pinned_arg = ctx.arg("prompts", "")
    pinned = [pid for pid in pinned_arg.split(",") if pid] if pinned_arg else None
    observer = ReplyNameObserver(ctx.run_id)
    with observing(observer):
        # The unpinned call keeps its original shape: the role-derived path is unchanged.
        window = (
            await _window_series(ctx, role, per_prompt, observer)
            if pinned is None
            else await _window_series(ctx, role, per_prompt, observer, prompts=pinned)
        )
    return {**window, PAYLOAD_KEY: gate(observer.payload(), ctx.session.canaries())}


async def _window_series(
    ctx: LegContext,
    role: str,
    per_prompt: int,
    observer: ReplyNameObserver,
    prompts: Sequence[str] | None = None,
) -> dict[str, Any]:
    engine = await open_engine(ctx, name="window")
    observer.daemon_version = observed_engine_version(engine)
    observer.note_roles(engine.client.registry)
    try:
        prompts = (
            prompts
            if prompts is not None
            else sorted(
                pid
                for pid in package_prompt_registry().ids()
                if package_prompt_registry().get(pid).role == role
            )
        )
        meter = WindowMeter().begin()
        calls: list[dict[str, Any]] = []
        stopped: str | None = None
        for prompt_id in prompts:
            batch, stopped = await run_calls(
                engine, role, prompt_id, "tool", range(1, per_prompt + 1), observer=observer
            )
            calls.extend(batch)
            if stopped is not None:
                break
        window = meter.report(engine.database, run_id=engine.run_id, path=CHAT_PATH)
        window.update(
            role=role,
            model_tag=_role_tag(engine, role),
            prompts=len(prompts),
            calls=len(calls),
            valid=sum(1 for c in calls if c["valid"]),
            stopped=stopped,
            **refusal_tally(calls),
        )
        return window
    finally:
        await engine.client.aclose()
        engine.database.close()


# ------------------------------------------------------------------ PT-1 (d), (e): raw probes


def _schema_of(prompt_id: str) -> dict[str, Any]:
    contract = package_prompt_registry().get(prompt_id).contract
    if contract.contract_id not in CONTRACTS:
        raise ValueError("contract not registered")
    return dict(contract.model_json_schema())


def _probe_body(tag: str, fixture_id: str, extra: Mapping[str, Any]) -> bytes:
    text = package_fixture_manifest().load(fixture_id).text()
    body = {"model": tag, "stream": False, "messages": [{"role": "user", "content": text}]}
    body.update(extra)
    return json.dumps(body, ensure_ascii=False).encode("utf-8")


def _reply_facts(status: int, content: bytes, schema_contract: Any | None) -> dict[str, Any]:
    """What a chat reply shows, as booleans and codes (no text is kept)."""
    out: dict[str, Any] = {
        "status": status,
        "json": False,
        "tool_calls": False,
        "tool_call_names": [],
        "content_is_json_object": False,
        "content_matches_contract": False,
        "finish_reason": None,
    }
    try:
        document = json.loads(content)
    except ValueError:
        return out
    if not isinstance(document, dict):
        return out
    out["json"] = True
    choices = document.get("choices")
    message = choices[0].get("message", {}) if isinstance(choices, list) and choices else {}
    finish = choices[0].get("finish_reason") if isinstance(choices, list) and choices else None
    out["finish_reason"] = finish if isinstance(finish, str) and len(finish) < 40 else None
    calls = message.get("tool_calls") if isinstance(message, dict) else None
    if isinstance(calls, list) and calls:
        out["tool_calls"] = True
        out["tool_call_names"] = sorted(
            {
                str(c.get("function", {}).get("name"))
                for c in calls
                if isinstance(c, dict) and isinstance(c.get("function"), dict)
            }
        )
    text = message.get("content") if isinstance(message, dict) else None
    if isinstance(text, str) and text.strip():
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        out["content_is_json_object"] = isinstance(parsed, dict)
        if schema_contract is not None and isinstance(parsed, dict):
            try:
                schema_contract.model_validate(parsed)
                out["content_matches_contract"] = True
            except ValueError:
                out["content_matches_contract"] = False
    return out


async def _probe(
    zone: Zone, tag: str, fixture_id: str, extra: Mapping[str, Any], contract: Any | None
) -> dict[str, Any]:
    granted = StructuredInputPass(
        package_fixture_manifest().load(fixture_id), manifest=package_fixture_manifest()
    )
    started = time.monotonic()
    with pass_scope(granted):
        response = await zone.http.post(
            CHAT_PATH,
            content=_probe_body(tag, fixture_id, extra),
            headers={"content-type": "application/json"},
        )
    facts_of = _reply_facts(response.status_code, bytes(response.content), contract)
    facts_of["duration_ms"] = round((time.monotonic() - started) * 1000.0, 3)
    return facts_of


@leg
async def native_probe(ctx: LegContext) -> dict[str, Any]:
    """PT-1 (d): does the daemon's ``/v1`` accept a ``response_format`` JSON schema? One call.

    Recorded, not used: the product never sends ``response_format`` (native output is not
    offered). The probe sends one shipped fixture to the martes role's tag.
    """
    prompt_id = ctx.arg("prompt_id", "martes.prompt.query_spec")
    zone = await open_zone(ctx, name="pt1d")
    try:
        tag = zone.registry.binding("martes").tag or ""
        contract = package_prompt_registry().get(prompt_id).contract
        extra = {
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "output", "schema": _schema_of(prompt_id), "strict": True},
            }
        }
        reply = await _probe(zone, tag, f"{fixture_prefix(prompt_id)}01", extra, contract)
        return {"model_tag": tag, "response_format": reply}
    finally:
        await zone.aclose()
        zone.database.close()


@leg
async def tool_probe(ctx: LegContext) -> dict[str, Any]:
    """PT-1 (e): the forced-tool parameter. A forced call and a ``none`` call, one fixture each.

    ``tool_choice`` forcing a named function is *rejected* if the daemon refuses the request,
    *ignored* if it answers without the tool call (or calls a tool when told ``none``), and
    *accepted* if it answers with exactly that tool call and honours ``none``.
    """
    prompt_id = ctx.arg("prompt_id", "martes.prompt.query_spec")
    zone = await open_zone(ctx, name="pt1e")
    try:
        tag = zone.registry.binding("martes").tag or ""
        schema = _schema_of(prompt_id)
        tools = [
            {
                "type": "function",
                "function": {"name": "final_result", "parameters": schema},
            }
        ]
        fixture = f"{fixture_prefix(prompt_id)}01"
        forced = await _probe(
            zone,
            tag,
            fixture,
            {
                "tools": tools,
                "tool_choice": {"type": "function", "function": {"name": "final_result"}},
            },
            None,
        )
        none = await _probe(zone, tag, fixture, {"tools": tools, "tool_choice": "none"}, None)
        return {"model_tag": tag, "forced": forced, "none": none}
    finally:
        await zone.aclose()
        zone.database.close()
