"""Ingestion-model legs (S-19: PT-2, PT-4; the PT-1 (c) window is ``legs_pt1.window_series``).

* ``transcribe_pages`` -- PT-4: one transcription call per shipped born-digital page image, each
  paired with the S-08 text fixture ``contracts.transcription.NN``; the model's numeric tokens are
  scored in this process against the shipped ground truth under the pinned normalisation
  ``pt4.normalisation`` 1.1.0 (the gate), and again against the superseded 1.0.0 truth under
  1.0.0 (reported only, ``v1_0_0`` per page; G2 plan amendment 3). The
  counts, the missed *ground-truth* tokens (fixture content) and, so a later run can re-score and
  audit the pages, each page's ``numeric_tokens`` are reported -- numbers only: a token is kept
  verbatim when it has ``NUMERIC_FORM`` (a digit and nothing but digits, signs, separators and
  the scientific ``e``), otherwise only its index, length and SHA-256. The model's text is never
  kept. The tokens leave the leg only if the session's canary set scores 0 on them.
  The reply-name observer (``proving.cases.replynames``) runs on the same calls.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from typing import Any, Final

from martes.contracts import Transcription
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import StructuredInputPass
from martes.llm.roles import CHAT_PATH
from proving.cases.counts import WindowMeter
from proving.cases.legs import LegContext, leg
from proving.cases.passcontent import refused_fields
from proving.cases.pt4score import PT4_REPORTED_VERSION, page_score, selftest, spec_from_text
from proving.cases.replynames import PAYLOAD_KEY, Canaries, ReplyNameObserver, gate, observing
from proving.cases.runner.legs_pt1 import (
    ABORT_ON,
    error_facts,
    observed_engine_version,
    open_engine,
    pair_fixtures,
)

_PROMPT = "martes.prompt.transcription"
_SPEC_ID = "vision.normalisation.pt4"
_TRUTH_ID = "vision.ground_truth.pt4"
_REPORTED_SPEC_ID = "vision.normalisation.pt4.v1_0_0"
_REPORTED_TRUTH_ID = "vision.ground_truth.pt4.v1_0_0"
NUMERIC_FORM: Final = re.compile(
    r"(?=[^0-9]*[0-9])[0-9eE+\-\u2212\u2013.,%/()^\u00d7\u00b7\u00b1<>=~\u00b0]{1,64}"
)
"""A numeric token as the evidence may hold it verbatim (see the module docstring)."""


def numeric_token_facts(tokens: Sequence[str]) -> dict[str, Any]:
    """``numeric_tokens`` (the conforming tokens, in order) and ``numeric_tokens_nonconforming``
    (index, length and SHA-256 of every other one)."""
    kept: list[str] = []
    other: list[dict[str, Any]] = []
    for index, token in enumerate(tokens):
        if NUMERIC_FORM.fullmatch(token):
            kept.append(token)
        else:
            data = token.encode("utf-8", "surrogatepass")
            digest = hashlib.sha256(data).hexdigest()
            other.append({"index": index, "length": len(data), "sha256": digest})
    return {"numeric_tokens": kept, "numeric_tokens_nonconforming": other}


def _reported(
    truth: dict[str, list[str]], page_id: str, numeric: list[str], spec: dict[str, Any]
) -> dict[str, Any] | None:
    """The page's 1.0.0 counts (disclosure only); ``None`` if the 1.0.0 truth lacks the page."""
    if page_id not in truth:
        return None
    score = page_score(truth[page_id], numeric, spec)
    return {k: score[k] for k in ("matched", "ground_truth_tokens", "model_tokens")}


def gate_tokens(rows: list[dict[str, Any]], canaries: Canaries) -> int:
    """Withhold every page's tokens when the canary set scores on them; the hit count."""
    data = json.dumps(
        [[r.get("numeric_tokens"), r.get("numeric_tokens_nonconforming")] for r in rows]
    ).encode("utf-8")
    hits = canaries.count_bytes(data)
    if hits:
        for row in rows:
            row.pop("numeric_tokens", None)
            row.pop("numeric_tokens_nonconforming", None)
            row["numeric_tokens_withheld"] = True
    return hits


@leg
async def transcribe_pages(ctx: LegContext) -> dict[str, Any]:
    """PT-4: transcribe every shipped page image and score the numeric tokens."""
    observer = ReplyNameObserver(ctx.run_id)
    with observing(observer):
        report = await _transcribe_pages(ctx, observer)
    return {**report, PAYLOAD_KEY: gate(observer.payload(), ctx.session.canaries())}


async def _transcribe_pages(ctx: LegContext, observer: ReplyNameObserver) -> dict[str, Any]:
    mode = ctx.arg("mode", "tool")
    manifest = package_fixture_manifest()
    spec = spec_from_text(manifest.load(_SPEC_ID).text())
    problems = selftest(spec)
    truth = json.loads(manifest.load(_TRUTH_ID).text())
    pages = list(truth["pages"])
    reported = spec_from_text(manifest.load(_REPORTED_SPEC_ID).text(), PT4_REPORTED_VERSION)
    reported_problems = selftest(reported)
    reported_truth = {
        p["page_id"]: list(p["tokens"])
        for p in json.loads(manifest.load(_REPORTED_TRUTH_ID).text())["pages"]
    }
    engine = await open_engine(ctx, name="pt4")
    observer.daemon_version = observed_engine_version(engine)
    observer.note_roles(engine.client.registry)
    try:
        meter = WindowMeter().begin()
        rows: list[dict[str, Any]] = []
        stopped: str | None = None
        for index, page in enumerate(pages, start=1):
            ids = pair_fixtures(_PROMPT, index)
            image_id = ids[1]
            expected = f"vision.page.{page['page_id']}"
            granted = StructuredInputPass(*(manifest.load(i) for i in ids), manifest=manifest)
            row: dict[str, Any] = {
                "page_id": page["page_id"],
                "paired_image_matches_page": image_id == expected,
                "source_stem": page["source_stem"],
            }
            observer.begin_call(f"page#{index}")
            try:
                result = await engine.client.chat(
                    "ingestion",
                    _PROMPT,
                    granted,
                    output_mode="prompted" if mode == "prompted" else "tool",
                )
            except Exception as exc:  # noqa: BLE001 - reported by type and reason code only
                facts = error_facts(exc)
                row.update(
                    call_ok=False,
                    error_type=facts["error_type"],
                    reason_code=facts["reason_code"],
                    **page_score(page["tokens"], [], spec),
                    v1_0_0=_reported(reported_truth, page["page_id"], [], reported),
                )
                row.update(refused_fields(exc))  # F2: a refused page is a failed, scored page
                if facts["error_type"] in ABORT_ON:
                    stopped = str(facts["error_type"])
            else:
                output = result.output
                numeric = (
                    [str(t) for t in output.numeric_tokens]
                    if isinstance(output, Transcription)
                    else []
                )
                row.update(
                    call_ok=True,
                    **page_score(page["tokens"], numeric, spec),
                    v1_0_0=_reported(reported_truth, page["page_id"], numeric, reported),
                    **numeric_token_facts(numeric),
                )
            rows.append(row)
            if stopped is not None:
                break
        window = meter.report(engine.database, run_id=engine.run_id, path=CHAT_PATH)
        token_hits = gate_tokens(rows, ctx.session.canaries())
        return {
            "numeric_tokens_canary_hits": token_hits,
            "mode": mode,
            "spec_id": spec["id"],
            "spec_version": spec["version"],
            "spec_selftest_problems": problems,
            "reported_spec_version": reported["version"],
            "reported_spec_selftest_problems": reported_problems,
            "model_tag": engine.client.registry.binding("ingestion").tag,
            "pages_available": len(pages),
            "pages": rows,
            "stopped": stopped,
            "window": window,
        }
    finally:
        await engine.client.aclose()
        engine.database.close()
