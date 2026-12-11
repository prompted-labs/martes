"""The ingestion-model cases (S-19): PT-2, PT-4 and PT-1 (c) on glm-5.3-flash.

* **PT-2** -- the PT-1 (b) bar (``pt1.judge_typed_output``) for each of M0's six ingestion
  contracts (vision on ``Transcription``, ``CropCheck`` and ``Narration``, with the S-09 images
  paired by fixture id), 20 live calls each in tool mode, and the prompted series only for a
  contract that misses the bar. The six are named by identity (``M0_INGESTION_PROMPTS``), not
  derived from whichever prompts currently carry the role: a later milestone's prompt must not
  change what M0 is credited for measuring.
* **PT-4** -- numeric transcription of the 12 shipped born-digital pages (3 open-access papers, 278
  ground-truth numeric tokens: at least 10 pages, 3 papers and 200 tokens). Scored exactly as
  G2 plan amendment 3 pins it: normalisation ``pt4.normalisation`` **1.1.0** (268 ground-truth
  tokens), then multiset recall over all pages against 0.98; precision and per-page recall are
  reported, not gated. The superseded 1.0.0 score (278 tokens, its own truth) is reported on every
  run for disclosure and never gated; a run that does not report it fails
  (``reported_1_0_0_score_missing``). The call runs in
  the leg; only counts return. PT-4 transcribes in tool mode (a conservative reading: if PT-2
  records prompted mode for ``Transcription``, the run is repeated with ``mode=prompted``).
* **PT-1 (c) on glm-5.3-flash** -- the count equality over the S-19 window
  (``pt1.run_window_case``).

Every judge fails without a real call on record and names each falsifier.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Final

from martes.llm.roles import CHAT_PATH
from proving.cases.counts import LegCall, call_label, leg_failure
from proving.cases.outcome import CaseOutcome
from proving.cases.passcontent import refusal_tally, refused_code
from proving.cases.pt1 import (
    collect_typed_output,
    judge_typed_output,
    role_prompts,
    run_window_case,
)
from proving.cases.pt4score import (
    PT4_NORMALISATION_ID,
    PT4_NORMALISATION_VERSION,
    PT4_REPORTED_VERSION,
    meets_threshold,
)
from proving.sinks.daemon_log import DaemonLogObserver

__all__ = [
    "M0_INGESTION_PROMPTS",
    "MIN_PAGES",
    "MIN_PAPERS",
    "MIN_TOKENS",
    "NOT_RUN_NO_GLM",
    "judge_pt4",
    "run_pt1_c_glm",
    "run_pt2",
    "run_pt4",
]

MIN_PAGES: Final = 10
MIN_PAPERS: Final = 3
MIN_TOKENS: Final = 200
NOT_RUN_NO_GLM: Final = (
    "the glm-5.3-flash tag is not listed by the daemon: ingestion cases are not run"
)
M0_INGESTION_PROMPTS: Final = (
    "martes.prompt.claim_set",
    "martes.prompt.crop_check",
    "martes.prompt.extraction",
    "martes.prompt.extraction_profile",
    "martes.prompt.narration",
    "martes.prompt.transcription",
)
"""M0's six ingestion contracts, by identity (sorted as ``role_prompts`` orders them).

PT-2 is M0's case and its subject is these six. The case takes this tuple as its **input** so
that the measurement is the same no matter who else later registers a prompt under
``role: "ingestion"`` (M3's two ``claimify`` prompts did). It is not a narrowing of the bar: the
PT-1 (b) criteria still apply in full to each of the six, and a live run makes a real call per
contract. ``M0_INGESTION_PROMPTS ⊆ role_prompts("ingestion")`` is checked in the self-test as a
non-vacuity guard on this constant -- proof its ids still resolve to live prompts; the subset
relation is never what the case asserts."""


def _listed(facts: Mapping[str, Any]) -> bool:
    return any(r.get("role") == "ingestion" and r.get("listed") for r in facts.get("roles", []))


def ingestion_prompts() -> tuple[str, ...]:
    """Every prompt the package index currently binds to ``role: "ingestion"`` (the live set).

    Not PT-2's subject: the case measures ``M0_INGESTION_PROMPTS``. This remains the live
    enumeration the self-test reads to guard that the constant still resolves.
    """
    return role_prompts("ingestion")


def run_pt2(call: LegCall, prompts: Sequence[str] = M0_INGESTION_PROMPTS) -> CaseOutcome:
    """PT-2: the PT-1 (b) bar per M0 ingestion contract, named by identity."""
    facts = call("legs_pt1.facts", "pt20", {})
    problem = leg_failure(facts)
    if problem is not None or facts is None:
        return CaseOutcome.judged("PT-2", calls=(), failures=[problem or "leg_report_missing"])
    if not _listed(facts):
        return CaseOutcome.not_run("PT-2", NOT_RUN_NO_GLM)
    reports = collect_typed_output(call, "ingestion", prompts, label="pt2")
    outcome = judge_typed_output("PT-2", reports, prompts)
    vision = {p for p in prompts if p.endswith(("transcription", "crop_check", "narration"))}
    return CaseOutcome(
        outcome.case_id,
        outcome.status,
        calls=outcome.calls,
        failures=outcome.failures,
        measures={
            **outcome.measures,
            "vision_contracts": sorted(vision),
            "contracts_run": len(prompts),
        },
        reason=outcome.reason,
    )


def judge_pt4(report: Mapping[str, Any] | None) -> CaseOutcome:
    """PT-4: recall >= 0.98 over >= 10 pages from >= 3 papers with >= 200 truth tokens."""
    case_id = "PT-4"
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    failures: list[str] = []
    pages = list(report.get("pages", []))
    if report.get("spec_id") != PT4_NORMALISATION_ID or report.get("spec_version") != (
        PT4_NORMALISATION_VERSION
    ):
        failures.append("normalisation_not_the_pinned_rule")
    if report.get("spec_selftest_problems"):
        failures.append("normalisation_selftest_failed")
    reported = [p.get("v1_0_0") for p in pages]
    if report.get("reported_spec_version") != PT4_REPORTED_VERSION or not all(
        isinstance(r, Mapping) for r in reported
    ):
        failures.append("reported_1_0_0_score_missing")
        reported = []
    if report.get("reported_spec_selftest_problems"):
        failures.append("reported_normalisation_selftest_failed")
    reported_matched = sum(int(r["matched"]) for r in reported)
    reported_truth = sum(int(r["ground_truth_tokens"]) for r in reported)
    # F2: a refused page is a scored page with nothing matched (never dropped, never a match)
    matched = sum(0 if refused_code(p) else int(p["matched"]) for p in pages)
    truth = sum(int(p["ground_truth_tokens"]) for p in pages)
    model = sum(int(p["model_tokens"]) for p in pages)
    papers = {p.get("source_stem") for p in pages}
    if len(pages) < MIN_PAGES:
        failures.append("fewer_than_10_pages")
    if len(papers) < MIN_PAPERS:
        failures.append("fewer_than_3_papers")
    if truth < MIN_TOKENS:
        failures.append("fewer_than_200_numeric_tokens")
    if len(pages) < int(report.get("pages_available", len(pages))):
        failures.append("not_every_page_transcribed")
    if report.get("stopped"):
        failures.append(f"run_stopped_{str(report['stopped']).lower()}")
    if any(not p.get("paired_image_matches_page", False) for p in pages):
        failures.append("page_image_not_paired_with_its_page")
    if not meets_threshold(matched, truth):
        failures.append("recall_below_0_98")
    ok_calls = sum(1 for p in pages if p.get("call_ok") and refused_code(p) is None)
    tally = refusal_tally(pages)
    window = report.get("window", {})
    zone = sum(int(z["count"]) for z in window.get("zone", []))
    per_page = [
        {
            "page_id": p["page_id"],
            "matched": int(p["matched"]),
            "ground_truth_tokens": int(p["ground_truth_tokens"]),
            "model_tokens": int(p["model_tokens"]),
            "recall": round(int(p["matched"]) / int(p["ground_truth_tokens"]), 4)
            if int(p["ground_truth_tokens"])
            else None,
            "call_ok": bool(p.get("call_ok")),
            "missed_count": int(p.get("missed_count", 0)),
            "missed": list(p.get("missed", [])),
            # the model's numeric tokens (numbers only; FU: re-score and audit a later run)
            "numeric_tokens": list(p.get("numeric_tokens", [])),
            "numeric_tokens_nonconforming": list(p.get("numeric_tokens_nonconforming", [])),
        }
        for p in pages
    ]
    return CaseOutcome.judged(
        case_id,
        calls=[call_label(CHAT_PATH)] if zone > 0 else [],
        failures=failures,
        measures={
            "recall": round(matched / truth, 4) if truth else None,
            "precision": round(matched / model, 4) if model else None,
            "matched": matched,
            "ground_truth_tokens": truth,
            "model_tokens": model,
            "pages": len(pages),
            "papers": len(papers),
            "calls_ok": ok_calls,
            "pass_content_refused": tally["pass_content_refused"],
            "pass_content_codes": tally["pass_content_codes"],
            "normalisation": f"{report.get('spec_id')} {report.get('spec_version')}",
            "reported_1_0_0": {
                "normalisation": f"{PT4_NORMALISATION_ID} {PT4_REPORTED_VERSION}",
                "matched": reported_matched,
                "ground_truth_tokens": reported_truth,
                "recall": round(reported_matched / reported_truth, 4) if reported_truth else None,
                "gated": False,
            },
            "mode": report.get("mode"),
            "model_tag": report.get("model_tag"),
            "per_page": per_page,
            "gated": "recall only; precision and per-page recall are reported",
            "reply_names": report.get("reply_names_artifact"),
            "numeric_tokens_saved": sum(1 for r in pages if "numeric_tokens" in r),
            "numeric_tokens_canary_hits": report.get("numeric_tokens_canary_hits"),
        },
    )


def run_pt4(call: LegCall, *, mode: str = "tool") -> CaseOutcome:
    facts = call("legs_pt1.facts", "pt40", {})
    problem = leg_failure(facts)
    if problem is not None or facts is None:
        return CaseOutcome.judged("PT-4", calls=(), failures=[problem or "leg_report_missing"])
    if not _listed(facts):
        return CaseOutcome.not_run("PT-4", NOT_RUN_NO_GLM)
    return judge_pt4(call("legs_pt2_pt4.transcribe_pages", "pt4", {"mode": mode}))


def run_pt1_c_glm(
    call: LegCall, observer: DaemonLogObserver | None, *, step_id: str = "S-19", per_prompt: int = 3
) -> CaseOutcome:
    """PT-1 (c) for glm-5.3-flash in the S-19 window (three calls on each of M0's six prompts).

    The prompt set is M0's six by identity, as in PT-2: a prompt M3 registers under the role is
    neither counted in this window nor asked for a fixture. The equality is unchanged.
    """
    return run_window_case(
        call,
        observer,
        case_id="PT-1.c.glm",
        role="ingestion",
        step_id=step_id,
        per_prompt=per_prompt,
        not_run_reason=NOT_RUN_NO_GLM,
        prompts=M0_INGESTION_PROMPTS,
    )
