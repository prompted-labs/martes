"""Embedding-role legs (S-21: PT-5 (a) to (e) and the PT-1 (c) window on ``/api/embed``).

Run in the test-runner container through the real C-04 transport and C-06 client. Payloads are
shipped fixtures only (S-08 text fixtures for the product client; an S-09 crop image for the
(d)/(e) raw-wire probes). Reports are counts, codes, dimensions, similarity figures, timings and
booleans: never a vector, a text, or an image.
"""

from __future__ import annotations

import base64
import json
import math
import platform
import resource
import time
from collections.abc import Sequence
from typing import Any, Final

from martes.fixtures.loader import ShippedFixture, package_fixture_manifest
from martes.llm.roles import EMBED_PATH, remote_name_form
from proving.cases.counts import WindowMeter
from proving.cases.legs import LegContext, leg
from proving.cases.runner.legs_pt1 import error_facts, open_engine, open_zone

_TEXT_PREFIX: Final = "contracts.query_spec."
_CROP_PREFIX: Final = "vision.crop."
_BATCH: Final = 5


def _texts(count: int, start: int = 1) -> list[ShippedFixture]:
    manifest = package_fixture_manifest()
    return [manifest.load(f"{_TEXT_PREFIX}{i:02d}") for i in range(start, start + count)]


def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    norm = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return dot / norm if norm else 0.0


@leg
async def embed_facts(ctx: LegContext) -> dict[str, Any]:
    """PT-5 (a): the pinned tag and digest, the entry's remote fields, the measured dimension."""
    engine = await open_engine(ctx, name="pt5a")
    try:
        meter = WindowMeter().begin()
        reports = await engine.client.role_report()
        role = next(r for r in reports if r.role == "embedding")
        binding = engine.client.registry.binding("embedding")
        result = await engine.client.embed(_texts(2))
        window = meter.report(engine.database, run_id=engine.run_id, path=EMBED_PATH)
        suffixes = engine.client.registry.remote_name_suffixes
        return {
            "tag": role.tag,
            "listed": role.listed,
            "digest_pin": binding.digest_pin,
            "digest_listed": role.digest,
            "remote_model_reported": bool(role.remote_model),
            "remote_host_reported": bool(role.remote_host),
            "name_has_cloud_form": remote_name_form(role.tag or "", suffixes),
            "dimension": result.dimension,
            "vectors": len(result.vectors),
            "result_digest": result.model_digest,
            "window": window,
        }
    finally:
        await engine.client.aclose()
        engine.database.close()


@leg
async def nan_and_dimension(ctx: LegContext) -> dict[str, Any]:
    """PT-5 (b): a batch of shipped fixtures (NaN behaviour as C-06 sees it), then a wrong
    expected dimension, which C-06 must reject."""
    count = int(ctx.arg("fixtures", "20"))
    engine = await open_engine(ctx, name="pt5b")
    try:
        meter = WindowMeter().begin()
        batch_error: dict[str, Any] | None = None
        dimension = 0
        vectors = 0
        try:
            result = await engine.client.embed(_texts(count))
            dimension, vectors = result.dimension, len(result.vectors)
        except Exception as exc:  # noqa: BLE001 - reported by type and reason code only
            batch_error = error_facts(exc)
        wrong_error: dict[str, Any] | None = None
        returned = False
        if dimension:
            try:
                await engine.client.embed(_texts(1), dimension=dimension + 1)
                returned = True
            except Exception as exc:  # noqa: BLE001
                wrong_error = error_facts(exc)
        window = meter.report(engine.database, run_id=engine.run_id, path=EMBED_PATH)
        return {
            "fixtures": count,
            "vectors": vectors,
            "dimension": dimension,
            "batch_error": batch_error,
            "wrong_dimension_returned": returned,
            "wrong_dimension_error": wrong_error,
            "wrong_dimension_asked": dimension + 1 if dimension else None,
            "window": window,
        }
    finally:
        await engine.client.aclose()
        engine.database.close()


@leg
async def throughput(ctx: LegContext) -> dict[str, Any]:
    """PT-5 (c): inputs per second and tokens per second over several batches, peak RSS of this
    process, and the container's profile. Daemon-side memory is not observable through an allowed
    path (``ollama ps`` is never run) and is recorded as unobserved."""
    batches = int(ctx.arg("batches", "4"))
    engine = await open_engine(ctx, name="pt5c")
    try:
        meter = WindowMeter().begin()
        timings: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        start = time.monotonic()
        for index in range(batches):
            began = time.monotonic()
            try:
                result = await engine.client.embed(_texts(_BATCH, start=1 + (index * _BATCH) % 15))
            except Exception as exc:  # noqa: BLE001
                errors.append(error_facts(exc))
                continue
            timings.append(
                {
                    "inputs": len(result.vectors),
                    "input_tokens": result.input_tokens,
                    "seconds": round(time.monotonic() - began, 4),
                    "client_duration_ms": round(result.duration_ms, 3),
                }
            )
        elapsed = time.monotonic() - start
        window = meter.report(engine.database, run_id=engine.run_id, path=EMBED_PATH)
        inputs = sum(t["inputs"] for t in timings)
        tokens = sum(t["input_tokens"] for t in timings)
        return {
            "batches": batches,
            "batches_ok": len(timings),
            "errors": errors,
            "inputs": inputs,
            "input_tokens": tokens,
            "elapsed_seconds": round(elapsed, 4),
            "inputs_per_second": round(inputs / elapsed, 3) if elapsed else None,
            "tokens_per_second": round(tokens / elapsed, 3) if elapsed else None,
            "timings": timings,
            "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "rss_unit_note": "kibibytes on Linux (the test-runner container)",
            "profile": engine.client.startup.profile,
            "deployment_profile": engine.config.profile,
            "container_machine": platform.machine(),
            "container_system": platform.system(),
            "daemon_memory": "unobserved: no allowed path reads it (ollama ps is never run)",
            "window": window,
        }
    finally:
        await engine.client.aclose()
        engine.database.close()


async def _embed_raw(zone: Any, tag: str, body: dict[str, Any]) -> dict[str, Any]:
    """One raw ``/api/embed`` request through the zone; vectors stay in this process."""
    from martes.egress import EgressRefused

    started = time.monotonic()
    try:
        response = await zone.http.post(
            EMBED_PATH,
            content=json.dumps({"model": tag, **body}, ensure_ascii=False).encode("utf-8"),
            headers={"content-type": "application/json"},
        )
    except EgressRefused as refusal:
        return {"refused": True, "reason_code": refusal.reason_code, "status": None}
    out: dict[str, Any] = {
        "refused": False,
        "reason_code": None,
        "status": response.status_code,
        "seconds": round(time.monotonic() - started, 4),
        "vectors": [],
    }
    try:
        document = json.loads(response.content)
        vectors = document.get("embeddings") if isinstance(document, dict) else None
        if isinstance(vectors, list):
            out["vectors"] = [v for v in vectors if isinstance(v, list)]
    except ValueError:
        pass
    return out


@leg
async def image_probe(ctx: LegContext) -> dict[str, Any]:
    """PT-5 (d): is there an image input path through ``/api/embed``?

    Raw requests through the product zone (never around it), shipped fixtures only: (1) the same
    shipped text twice, to learn whether the daemon's embedding is deterministic; (2) that text
    with a shipped crop image in an ``images`` field; (3) the same with a second, different crop.
    An image path *exists* only if the request is admitted and answered 200, the vectors differ
    from the text-only vector, and two different images give different vectors. Only status codes
    and similarity figures are reported.
    """
    manifest = package_fixture_manifest()
    crops = sorted(i for i in manifest.ids(_CROP_PREFIX))
    text = manifest.load(f"{_TEXT_PREFIX}01").text()
    images = [base64.b64encode(manifest.load(c).data).decode("ascii") for c in crops[:2]]
    zone = await open_zone(ctx, name="pt5d")
    try:
        tag = zone.registry.binding("embedding").tag or ""
        base_a = await _embed_raw(zone, tag, {"input": [text]})
        base_b = await _embed_raw(zone, tag, {"input": [text]})
        with_one = await _embed_raw(zone, tag, {"input": [text], "images": [images[0]]})
        with_two = await _embed_raw(zone, tag, {"input": [text], "images": [images[1]]})

        def first(reply: dict[str, Any]) -> list[float] | None:
            vectors = reply.get("vectors") or []
            return list(vectors[0]) if vectors else None

        a, b, c, d = first(base_a), first(base_b), first(with_one), first(with_two)

        def sim(x: list[float] | None, y: list[float] | None) -> float | None:
            if x is None or y is None or len(x) != len(y):
                return None
            return round(_cosine(x, y), 6)

        def slim(reply: dict[str, Any]) -> dict[str, Any]:
            return {k: v for k, v in reply.items() if k != "vectors"} | {
                "vector_count": len(reply.get("vectors") or [])
            }

        return {
            "tag": tag,
            "images_used": len(images),
            "baseline": slim(base_a),
            "baseline_repeat": slim(base_b),
            "with_image_a": slim(with_one),
            "with_image_b": slim(with_two),
            "baseline_repeat_similarity": sim(a, b),
            "image_a_vs_text_similarity": sim(a, c),
            "image_b_vs_text_similarity": sim(a, d),
            "image_a_vs_image_b_similarity": sim(c, d),
            "request_field": "images",
        }
    finally:
        await zone.aclose()
        zone.database.close()


@leg
async def crop_recall(ctx: LegContext) -> dict[str, Any]:
    """PT-5 (e): recall@1 of crop -> source-page text, over the shipped crops (run only if (d) is
    positive and at least 10 crop pairs exist). Text candidates are the shipped pages' text
    layers; the gold item of a crop is the page it was cut from. Only counts are reported."""
    manifest = package_fixture_manifest()
    truth = json.loads(manifest.load("vision.ground_truth.pt4").text())
    crops_truth = json.loads(manifest.load("vision.crops_truth").text())
    pages = {(p["source_stem"], p["page_number"]): p for p in truth["pages"]}
    ids = sorted(manifest.ids(_CROP_PREFIX))
    by_name = {i.removeprefix(_CROP_PREFIX): i for i in ids}
    pairs = []
    for crop in crops_truth["crops"]:
        name = str(crop["crop_id"]).removeprefix("crop-")
        page = pages.get((crop["source_stem"], crop["page_number"]))
        if name in by_name and page is not None:
            pairs.append((by_name[name], page["page_id"]))
    zone = await open_zone(ctx, name="pt5e")
    try:
        tag = zone.registry.binding("embedding").tag or ""
        page_ids = [p["page_id"] for p in truth["pages"]]
        reply = await _embed_raw(zone, tag, {"input": [p["text_layer"] for p in truth["pages"]]})
        candidates = reply.get("vectors") or []
        hits = 0
        asked = 0
        failures = 0
        for crop_id, gold_page in pairs:
            image = base64.b64encode(manifest.load(crop_id).data).decode("ascii")
            got = await _embed_raw(zone, tag, {"input": [""], "images": [image]})
            vectors = got.get("vectors") or []
            asked += 1
            if not vectors or len(candidates) != len(page_ids):
                failures += 1
                continue
            scores = [_cosine(vectors[0], c) for c in candidates]
            if page_ids[max(range(len(scores)), key=scores.__getitem__)] == gold_page:
                hits += 1
        return {
            "pairs": len(pairs),
            "asked": asked,
            "hits": hits,
            "failures": failures,
            "candidates": len(page_ids),
            "candidate_batch_status": reply.get("status"),
        }
    finally:
        await zone.aclose()
        zone.database.close()


@leg
async def embed_window(ctx: LegContext) -> dict[str, Any]:
    """The counted window for PT-1 (c) on ``/api/embed``: several batches of shipped text fixtures
    on the embedding role and nothing else on that path (terms 1 and 2; the host adds term 3)."""
    batches = int(ctx.arg("batches", "6"))
    engine = await open_engine(ctx, name="pt5win")
    try:
        meter = WindowMeter().begin()
        errors: list[dict[str, Any]] = []
        ok = 0
        for index in range(batches):
            try:
                await engine.client.embed(_texts(_BATCH, start=1 + (index * _BATCH) % 15))
                ok += 1
            except Exception as exc:  # noqa: BLE001
                errors.append(error_facts(exc))
        window = meter.report(engine.database, run_id=engine.run_id, path=EMBED_PATH)
        window.update(
            role="embedding",
            model_tag=engine.client.registry.binding("embedding").tag,
            batches=batches,
            batches_ok=ok,
            errors=errors,
        )
        return window
    finally:
        await engine.client.aclose()
        engine.database.close()
