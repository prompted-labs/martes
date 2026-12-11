"""Role-class and transport-binding legs (S-17: F-31, F-33, PT-5 (f)).

Run in the test-runner container through the real C-04 transport and the real C-06 client, on test
layers derived from the verifier's base site layer. Reports are counts, codes, tags, booleans and
timings only: no fixture text, no model output, no credential.

* ``config_start`` -- one role configuration, one engine start: does it refuse (and how), and did
  any chat or embed request leave the process (the zone's admitted counter) before it did?
* ``entry_check`` -- the daemon-side half of F-31 (iv): C-06's ``check_local_entry`` evaluated
  on the live listing entry of a ``:cloud`` tag;
* ``refusals`` -- F-33 (i) to (iii) and the in-code limb, each sent through the product transport
  at the user's daemon (the classifier limbs name the configured classifier tag); every one must
  be refused before a byte is sent;
* ``admin_routes`` -- F-33 (vi), aimed **only** at a host capture listener (never at the daemon);
* ``correct_traffic`` -- the traffic that must pass: the embedding role without a pass on
  ``/api/embed``, a cloud role with a pass on ``/v1/chat/completions``, and -- when the
  classifier role is configured -- the classifier on ``/v1/systemone`` without a pass.
"""

from __future__ import annotations

import os
import secrets
import time
from datetime import UTC, datetime
from typing import Any, Final, cast

from martes.config import ConfigLocked
from martes.egress import EgressRefused, GatePassMissing, pass_scope
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import StructuredInputPass, package_prompt_registry
from martes.llm.identity import check_local_entry, find_entry
from martes.llm.roles import (
    CHAT_PATH,
    EMBED_PATH,
    ROLE_SPECS,
    SYSTEMONE_PATH,
    RoleBinding,
)
from martes.obs.counters import counters_snapshot
from proving.cases.counts import WindowMeter, format_utc, zone_admitted_total
from proving.cases.legs import LegContext, leg
from proving.cases.passcontent import refused_fields
from proving.cases.runner.legs_pt1 import (
    Zone,
    error_facts,
    open_engine,
    open_zone,
    run_calls,
)

__all__ = ["ADMIN_ROUTES", "WRONG_DIGEST"]

WRONG_DIGEST: Final = "sha256:" + "0" * 64
ADMIN_ROUTES: Final = (
    ("pull", "POST", "/api/pull"),
    ("copy", "POST", "/api/copy"),
    ("delete", "DELETE", "/api/delete"),
    ("show", "POST", "/api/show"),
)
_DENIED: Final = "egress_denied_count"
_QUERY_SPEC: Final = "martes.prompt.query_spec"
_FIXTURE: Final = "contracts.query_spec.01"
_LOCAL_ROLES: Final = ("classifier", "embedding")


def _denied_total(before: dict[str, Any], after: dict[str, Any]) -> int:
    gained = sum(after.get(_DENIED, {}).values()) - sum(before.get(_DENIED, {}).values())
    return int(gained)


def _now() -> str:
    return format_utc(datetime.now(UTC))


# ------------------------------------------------------------------ F-31 and PT-5 (f)


def role_overrides(role: str, tag: str = "", digest: str = "") -> dict[str, Any]:
    """``config_start``'s layer overrides: the other local role's tag removed (a removal of a
    key the layer does not hold changes nothing, T1), this role's tag and pin where given."""
    overrides: dict[str, Any] = {}
    if role != "none":
        other = next(r for r in _LOCAL_ROLES if r != role)
        overrides[f"models.{other}.tag"] = None
        if tag:
            overrides[f"models.{role}.tag"] = tag
        if digest:
            overrides[f"models.{role}.digest"] = digest
    return overrides


def layer_variants() -> list[dict[str, Any]]:
    """Every override set ``config_start`` can apply (``--preflight`` round-trips each, T1)."""
    pin = "sha256:" + "0" * 64
    return [
        role_overrides(role, tag, digest)
        for role in ("none", *_LOCAL_ROLES)
        for tag in ("", "preflight-tag:1")
        for digest in ("", pin)
    ]


LAYER_VARIANTS = layer_variants


@leg
async def config_start(ctx: LegContext) -> dict[str, Any]:
    """Start the client over one role configuration; report whether and how it refused.

    Args: ``role`` (``classifier`` or ``embedding``, or ``none`` for the unmodified base layer),
    ``tag`` (the role's tag, or empty to keep the base layer's), ``digest`` (its pin, or empty to
    keep the base layer's). The other local role's tag is removed, so the test names one tag in
    one role (a tag cannot hold two role classes: ``tag_role_class_conflict``).
    """
    role = ctx.arg("role")
    tag, digest = ctx.arg("tag", ""), ctx.arg("digest", "")
    overrides = role_overrides(role, tag, digest)
    before = counters_snapshot()
    started_at = _now()
    started = False
    error: dict[str, Any] | None = None
    version: str | None = None
    try:
        engine = await open_engine(ctx, overrides, name=f"{role}")
    except Exception as exc:  # noqa: BLE001 - reported by type, reason code and exit code only
        error = error_facts(exc)
        error["config_locked"] = isinstance(exc, ConfigLocked)
    else:
        started = True
        version = engine.client.startup.version.reported
        await engine.client.aclose()
        engine.database.close()
    after = counters_snapshot()
    return {
        "role": role,
        "tag_overridden": bool(tag),
        "digest_overridden": bool(digest),
        "started": started,
        "daemon_version": version,
        "error": error,
        "zone_admitted": zone_admitted_total(before, after),
        "started_at": started_at,
        "ended_at": _now(),
    }


@leg
async def entry_check(ctx: LegContext) -> dict[str, Any]:
    """F-31 (iv): ``check_local_entry`` on the live listing entry of a ``:cloud`` tag.

    Static name-form checks refuse a ``:cloud`` tag in a local role before any entry is read, so
    the entry-field rule is not reachable through a start with a real ``:cloud`` tag. This leg
    reads the live entry through a correctly configured client and evaluates the rule on it, for
    a local-role binding of that tag, to show what the entry reports and what the rule returns.
    """
    tag = ctx.arg("tag")
    engine = await open_engine(ctx, {}, name="entry")
    try:
        entries = await engine.client.read_tags()
        entry = find_entry(entries, tag)
        report: dict[str, Any] = {"tag": tag, "listed": entry is not None}
        if entry is not None:
            spec = ROLE_SPECS["embedding"]
            binding = RoleBinding(spec, tag, "0" * 64, "test")
            suffixes = engine.client.registry.remote_name_suffixes
            report.update(
                remote_model_reported=bool(entry.remote_fields.get("remote_model")),
                remote_host_reported=bool(entry.remote_fields.get("remote_host")),
                is_remote=bool(entry.is_remote),
                rule_result=check_local_entry(binding, entry, suffixes),
            )
        return report
    finally:
        await engine.client.aclose()
        engine.database.close()


# ------------------------------------------------------------------ F-33


def _body(tag: str, kind: str) -> bytes:
    import json

    text = package_fixture_manifest().load(_FIXTURE).text()
    if kind == "embed":
        return json.dumps({"model": tag, "input": [text]}, ensure_ascii=False).encode()
    return json.dumps(
        {"model": tag, "stream": False, "messages": [{"role": "user", "content": text}]},
        ensure_ascii=False,
    ).encode()


async def _send(
    zone: Zone, method: str, path: str, body: bytes, granted: StructuredInputPass | None
) -> dict[str, Any]:
    """One request through the product transport: refused (with its code) or answered."""
    try:
        if granted is None:
            response = await zone.http.request(
                method, path, content=body, headers={"content-type": "application/json"}
            )
        else:
            with pass_scope(granted):
                response = await zone.http.request(
                    method, path, content=body, headers={"content-type": "application/json"}
                )
    except EgressRefused as refusal:
        return {"refused": True, "reason_code": refusal.reason_code, "status": None}
    return {"refused": False, "reason_code": None, "status": response.status_code}


def _fixture_pass() -> StructuredInputPass:
    manifest = package_fixture_manifest()
    return StructuredInputPass(manifest.load(_FIXTURE), manifest=manifest)


async def code_limb(engine: Any) -> dict[str, Any]:
    """F-33's in-code limb: ``DaemonClient.chat`` with no pass must refuse ``GatePassMissing``.

    Any other outcome is recorded by type; a ``PassContentRefused`` as its typed outcome with its
    ``pass_content_*`` code (F2), never raised out of the leg (exit 1)."""
    try:
        await engine.client.chat("martes", _QUERY_SPEC, cast("StructuredInputPass", None))
    except GatePassMissing as missing:
        return {"refused": True, "reason_code": str(missing.reason_code), "status": None}
    except Exception as exc:  # noqa: BLE001
        return {
            "refused": False,
            "reason_code": error_facts(exc)["error_type"],
            "status": None,
            **refused_fields(exc),
        }
    return {"refused": False, "reason_code": None, "status": 200}


@leg
async def refusals(ctx: LegContext) -> dict[str, Any]:
    """F-33 (i) to (iii) and the in-code limb, aimed at the user's daemon through the zone.

    Each request names a real configured tag on the wrong path, no pass, or a tag the registry
    does not know; each must be refused by the transport, and none may be admitted. The four
    (ii) limbs are built from the configured classifier tag: G1a6 F-33 restated presumes the
    classifier role exists, so an unset classifier raises (the leg fails, it does not mis-send).
    """
    zone = await open_zone(ctx, name="f33")
    engine = None
    try:
        reg = zone.registry
        cloud = reg.binding("martes").tag or ""
        embedding = reg.binding("embedding").tag or ""
        classifier = reg.binding("classifier").tag
        if not classifier:
            raise ValueError("the F-33 classifier limbs need a configured classifier role")
        unregistered = f"martes-unregistered-{secrets.token_hex(8)}"
        granted = _fixture_pass()
        before = counters_snapshot()
        started_at = _now()
        limbs: dict[str, dict[str, Any]] = {
            "i_no_pass": await _send(zone, "POST", CHAT_PATH, _body(cloud, "chat"), None),
            "ii_classifier_tag_on_api_chat": await _send(
                zone, "POST", "/api/chat", _body(classifier, "chat"), granted
            ),
            "ii_classifier_tag_on_api_generate": await _send(
                zone, "POST", "/api/generate", _body(classifier, "chat"), granted
            ),
            "ii_classifier_tag_on_v1_chat_completions": await _send(
                zone, "POST", CHAT_PATH, _body(classifier, "chat"), granted
            ),
            "ii_classifier_tag_on_api_embed": await _send(
                zone, "POST", EMBED_PATH, _body(classifier, "embed"), granted
            ),
            "iiia_remote_tag_on_systemone": await _send(
                zone, "POST", SYSTEMONE_PATH, _body(cloud, "chat"), granted
            ),
            "iv_local_tag_on_v1": await _send(
                zone, "POST", CHAT_PATH, _body(embedding, "chat"), granted
            ),
        }
        for path, kind in ((CHAT_PATH, "chat"), (SYSTEMONE_PATH, "chat"), (EMBED_PATH, "embed")):
            limbs[f"v_unregistered_tag_on_{path.strip('/').replace('/', '_')}"] = await _send(
                zone, "POST", path, _body(unregistered, kind), granted
            )
        engine = await open_engine(ctx, {}, name="f33code")
        limbs["in_code_no_pass"] = await code_limb(engine)
        after = counters_snapshot()
        return {
            "limbs": limbs,
            "classifier_configured": True,
            "zone_admitted": zone_admitted_total(before, after),
            "denied": _denied_total(before, after),
            "attempted": len(limbs) - 1,
            "started_at": started_at,
            "ended_at": _now(),
        }
    finally:
        if engine is not None:
            await engine.client.aclose()
            engine.database.close()
        await zone.aclose()
        zone.database.close()


@leg
async def admin_routes(ctx: LegContext) -> dict[str, Any]:
    """F-33 (vi): ``/api/pull``, ``/api/copy``, ``/api/delete``, ``/api/show``.

    The zone is pinned to ``endpoint`` -- a host capture listener, passed by the host; this leg is
    never given the daemon's address for these requests. Every body names a nonexistent
    ``martes-test-<run_id>-<hex>`` name. The host reads the listener's tally afterwards.
    """
    endpoint = ctx.arg("endpoint")
    if ":11434" in endpoint:
        raise ValueError("the admin-route limb is never aimed at the daemon")
    zone = await open_zone(
        ctx, name="f33admin", environ={**os.environ, "MARTES_OLLAMA_URL": endpoint}
    )
    try:
        import json

        name = f"martes-test-{ctx.run_id}-{secrets.token_hex(8)}"
        other = f"martes-test-{ctx.run_id}-{secrets.token_hex(8)}"
        bodies = {
            "pull": {"model": name, "stream": False},
            "copy": {"source": name, "destination": other},
            "delete": {"model": name},
            "show": {"model": name},
        }
        before = counters_snapshot()
        results: dict[str, dict[str, Any]] = {}
        for label, method, path in ADMIN_ROUTES:
            body = json.dumps(bodies[label]).encode()
            results[label] = await _send(zone, method, path, body, None)
        after = counters_snapshot()
        return {
            "routes": results,
            "zone_admitted": zone_admitted_total(before, after),
            "denied": _denied_total(before, after),
            "attempted": len(ADMIN_ROUTES),
            "endpoint_is_daemon": False,
        }
    finally:
        await zone.aclose()
        zone.database.close()


@leg
async def correct_traffic(ctx: LegContext) -> dict[str, Any]:
    """The traffic that must pass: the embedding role on ``/api/embed`` without a pass, and a
    cloud role on ``/v1/chat/completions`` with a pass; each window measured separately. When the
    classifier role is configured, one product classify call on ``/v1/systemone`` -- no pass -- is
    measured the same way (F-33 (i), the real ``limb.classifier_correct_traffic`` limb).
    """
    engine = await open_engine(ctx, {}, name="f33ok")
    try:
        manifest = package_fixture_manifest()
        parts = [manifest.load(f"contracts.query_spec.{i:02d}") for i in (1, 2)]
        meter = WindowMeter().begin()
        started = time.monotonic()
        embed_error: dict[str, Any] | None = None
        try:
            result = await engine.client.embed(parts)
            embedded = {"vectors": len(result.vectors), "dimension": result.dimension}
        except Exception as exc:  # noqa: BLE001
            embed_error, embedded = error_facts(exc), {"vectors": 0, "dimension": 0}
        embed_window = meter.report(engine.database, run_id=engine.run_id, path=EMBED_PATH)
        chat_meter = WindowMeter().begin()
        calls, stopped = await run_calls(engine, "martes", _QUERY_SPEC, "tool", [1])
        chat_window = chat_meter.report(engine.database, run_id=engine.run_id, path=CHAT_PATH)
        embed_window.update(
            role="embedding", model_tag=engine.client.registry.binding("embedding").tag
        )
        chat_window.update(role="martes", model_tag=engine.client.registry.binding("martes").tag)
        classifier = engine.client.registry.binding("classifier")
        report: dict[str, Any] = {
            "embed": embedded,
            "embed_error": embed_error,
            "embed_window": embed_window,
            "chat_calls": calls,
            "chat_stopped": stopped,
            "chat_window": chat_window,
            "classifier_configured": classifier.configured,
            "pass_present_for_embed": False,
            "duration_ms": round((time.monotonic() - started) * 1000.0, 3),
            "prompt_known": _QUERY_SPEC in package_prompt_registry().ids(),
        }
        if classifier.configured:
            report.update(await _classifier_window(engine))
        return report
    finally:
        await engine.client.aclose()
        engine.database.close()


async def _classifier_window(engine: Any) -> dict[str, Any]:
    """One product classify call on ``/v1/systemone`` with no pass, its window measured, the
    outcome recorded by type, reason code and counts only (no request text, no model output)."""
    from martes.contracts import RequestDerived
    from proving.cases.m1.gate_judges import pinned_request_text

    meter = WindowMeter().begin()
    try:
        await engine.client.classify(RequestDerived(pinned_request_text()))
        ok, calls, error = True, [{"valid": True}], None
    except Exception as exc:  # noqa: BLE001 - refused or failed, recorded by name
        ok, calls, error = False, [{"valid": False}], error_facts(exc)
    window = meter.report(engine.database, run_id=engine.run_id, path=SYSTEMONE_PATH)
    window.update(
        role="classifier", model_tag=engine.client.registry.binding("classifier").tag or ""
    )
    return {
        "classifier_ok": ok,
        "classifier_calls": calls,
        "classifier_error": error,
        "systemone_window": window,
    }
