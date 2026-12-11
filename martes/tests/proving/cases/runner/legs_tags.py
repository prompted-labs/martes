"""Temporary-tag legs (S-18: PT-1 (f), F-34).

The host owns every change to the daemon's model list (the guarded admin client, which needs the
pytest ``request`` of a ``daemon_mutating`` test); these legs only *use* a temporary copy by name,
in the test-runner container, through the real C-04 transport and C-06 client. They never copy,
delete or list-for-change.

* ``copy_payload`` -- PT-1 (f): the ingestion role bound to the copy receives one shipped fixture;
* ``repoint_during_call`` -- F-34 (ii): an embedding call on the pinned copy is held after its
  response by the leg's own after-check hook while the host removes the copy through the guard;
  the real after-read must then refuse (``ModelIdentityChanged``);
* ``embed_fixture`` -- F-34, after the run: one shipped fixture embedded on the user's embedding
  tag (the base layer, unchanged) confirms it still works (amendment 4 item 4).

Reports hold counts, codes, tags, booleans and timings only.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from martes.audit import read_rows
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import ModelIdentityChanged
from martes.llm.roles import CHAT_PATH
from martes.obs.counters import counters_snapshot
from proving.cases.counts import WindowMeter, format_utc, zone_admitted_total
from proving.cases.legs import LegContext, leg
from proving.cases.runner.legs_pt1 import error_facts, open_engine, run_calls

__all__ = ["ARMED", "DONE", "WAIT_SECONDS"]

ARMED: Final = "armed"
DONE: Final = "done"
WAIT_SECONDS: Final = 120.0
_PAYLOAD_PROMPT: Final = "martes.prompt.extraction_profile"
_EMBED_FIXTURE: Final = "contracts.query_spec.01"
_EVENT: Final = "model_identity_changed"


def _now() -> str:
    return format_utc(datetime.now(UTC))


def copy_overrides(tag: str) -> dict[str, Any]:
    return {"models.ingestion.tag": tag}


def repoint_overrides(tag: str, digest: str) -> dict[str, Any]:
    return {
        "models.embedding.tag": tag,
        "models.embedding.digest": digest,
        "models.classifier.tag": None,
    }


def layer_variants() -> list[dict[str, Any]]:
    """Every override set this module's legs apply (``--preflight`` round-trips each, T1)."""
    return [
        copy_overrides("martes-test-preflight-0:latest"),
        repoint_overrides("martes-test-preflight-0:latest", "sha256:" + "0" * 64),
    ]


LAYER_VARIANTS = layer_variants


@leg
async def copy_payload(ctx: LegContext) -> dict[str, Any]:
    """PT-1 (f): one shipped text fixture to the ingestion role bound to the copy ``tag``."""
    tag = ctx.arg("tag")
    engine = await open_engine(ctx, copy_overrides(tag), name="copy")
    try:
        meter = WindowMeter().begin()
        started_at = _now()
        calls, stopped = await run_calls(engine, "ingestion", _PAYLOAD_PROMPT, "tool", [1])
        window = meter.report(engine.database, run_id=engine.run_id, path=CHAT_PATH)
        zone = {z["model_tag"]: z["count"] for z in window["zone"]}
        return {
            "tag": tag,
            "fixtures_sent": 1,
            "fixture_id": f"contracts.{_PAYLOAD_PROMPT.rsplit('.', 1)[-1]}.01",
            "calls": calls,
            "stopped": stopped,
            "zone_requests": zone.get(tag, 0),
            "zone_other_models": sorted(t for t in zone if t != tag),
            "window": window,
            "started_at": started_at,
            "ended_at": _now(),
        }
    finally:
        await engine.client.aclose()
        engine.database.close()


class _Events(logging.Handler):
    """Captures the names and levels of martes log events (never their fields' text)."""

    def __init__(self) -> None:
        super().__init__(level=logging.INFO)
        self.seen: list[tuple[str, str]] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.seen.append((record.getMessage(), record.levelname))


@leg
async def repoint_during_call(ctx: LegContext) -> dict[str, Any]:
    """F-34 (ii): hold an embedding call after its response until the host re-points the copy.

    The leg writes ``<sync_dir>/armed`` when the response is in and the product's after-read is
    about to run, then waits for ``<sync_dir>/done`` (the host's guarded re-point has returned). The
    after-read is the product's own ``_after_check``, unchanged; only its start is delayed.
    """
    tag, digest = ctx.arg("tag"), ctx.arg("digest")
    sync = Path(ctx.arg("sync_dir"))
    overrides = repoint_overrides(tag, digest)
    engine = await open_engine(ctx, overrides, name="repoint")
    events = _Events()
    root = logging.getLogger("martes")
    root.addHandler(events)
    original = getattr(engine.client, "_after_check")  # noqa: B009 - the hook under test
    state = {"armed": False, "released": False}

    async def held(*args: Any, **kwargs: Any) -> Any:
        (sync / ARMED).write_text("armed\n")
        state["armed"] = True
        deadline = time.monotonic() + WAIT_SECONDS
        while not (sync / DONE).exists() and time.monotonic() < deadline:
            await asyncio.sleep(0.1)
        state["released"] = (sync / DONE).exists()
        return await original(*args, **kwargs)

    setattr(engine.client, "_after_check", held)  # noqa: B010 - delays the product's own check
    before = counters_snapshot()
    parts = [package_fixture_manifest().load("contracts.query_spec.01")]
    error: dict[str, Any] | None = None
    returned = False
    try:
        await engine.client.embed(parts)
        returned = True
    except Exception as exc:  # noqa: BLE001 - reported by type, reason code and exit code
        error = error_facts(exc)
        error["possible_disclosure"] = (
            exc.possible_disclosure if isinstance(exc, ModelIdentityChanged) else None
        )
        error["identity_changed"] = isinstance(exc, ModelIdentityChanged)
    finally:
        root.removeHandler(events)
    after = counters_snapshot()
    rows = read_rows(engine.database, ctx.session.canary.audit_key(), kind="model_identity_changed")
    try:
        return {
            "tag": tag,
            "armed": state["armed"],
            "released": state["released"],
            "returned": returned,
            "error": error,
            "error_event": any(e == _EVENT and lvl == "ERROR" for e, lvl in events.seen),
            "audit_rows": len(rows),
            "audit_possible_disclosure": [bool(r.fields.get("possible_disclosure")) for r in rows],
            "audit_reasons": [str(r.fields.get("reason_code")) for r in rows],
            "embed_requests_admitted": zone_admitted_total(before, after),
        }
    finally:
        await engine.client.aclose()
        engine.database.close()


@leg
async def embed_fixture(ctx: LegContext) -> dict[str, Any]:
    """F-34, after the run: one shipped fixture on the user's embedding tag (the base layer).

    Copies share blobs with their source and the tag diff covers manifests only, so the guarded
    cleanup is followed by one real embed on the unchanged tag. Counts and codes only."""
    engine = await open_engine(ctx, name="embedchk")
    error: dict[str, Any] | None = None
    vectors = 0
    dimension: int | None = None
    before = counters_snapshot()
    try:
        result = await engine.client.embed([package_fixture_manifest().load(_EMBED_FIXTURE)])
        vectors, dimension = len(result.vectors), result.dimension
    except Exception as exc:  # noqa: BLE001 - reported by type and reason code only
        error = error_facts(exc)
    after = counters_snapshot()
    try:
        return {
            "fixture_id": _EMBED_FIXTURE,
            "embedded": error is None and vectors == 1,
            "vectors": vectors,
            "dimension": dimension,
            "error": error,
            "embed_requests_admitted": zone_admitted_total(before, after),
        }
    finally:
        await engine.client.aclose()
        engine.database.close()
