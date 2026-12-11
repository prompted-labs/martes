"""PT-8 (S-25): figures recorded from the earlier proving runs' records. No call is made here.

PT-8 is a record, not a measurement of its own: it reads the run records of S-18 (deepseek), S-19
(glm-5.3-flash) and S-22 (harness), keeps only **credited** results that ran on the **given pins
file** (CP-D1 item 10: a result on a superseded image digest does not count), and assembles the
figures the criterion names.

**Which records count.** A record's own ``credited`` flag says only that the result matched the
pin *of its own run*. PT-8 therefore also matches image ids against the pins file this session
runs on (``pins``: image kind to ``sha256:`` image id):

* a record counts only if it recorded at least one image and every image it recorded ran on the
  given pin for that kind; otherwise none of its results or observations is used, with the code
  ``record_images_unrecorded``, ``record_image_kind_not_pinned`` or
  ``record_image_not_on_given_pins``;
* a result of a counting record counts only if it is ``credited`` (else ``not_credited``) and its
  own ``image_id`` is the given pin for its ``image`` kind (else ``image_id_unrecorded``,
  ``image_kind_not_pinned`` or ``image_not_on_given_pins``).

Every skipped result is reported by run id, result name and code (``skipped_results``), never
silently dropped. A re-pin gives an image whose content did not change its previous image id
(``proving.runner.pins``), so results on unchanged content still match. Every
figure carries the run ids it came from, or is marked ``documented``, ``observed`` or ``unknown``:

* ``observed`` -- derived from credited results, with the run ids (and source cases);
* ``documented`` -- a statement from a named document the record cites (none is assembled here: a
  record observation named ``documented_<figure>`` carrying ``source`` and ``value``, in a
  counting source record, supplies one);
* ``unknown`` -- no credited result supports it, with the reason.

**Conservative readings.**

* *Cloud throughput* is requests per second over each count-equality window (PT-1 (c) on the
  deepseek tag, PT-1 (c) on glm), from the window's recorded calls and start and end times;
* *latency per stage type* is the per-call latency (mean, median, maximum, in ms) of each prompt
  contract in the recorded PT-1 (b) and PT-2 series, in the mode the case recorded for it;
* *Claimify calls per paper* is ``unknown`` unless a documented figure is supplied: at M0 there is
  no extraction pipeline to count calls in, and PT-2's extraction contract is measured per call;
* *the usage-limit signal* is ``observed`` only if a credited result stopped on the daemon's
  ``DependencyRateLimited`` (a series that stopped on it, or a failure label naming it); it is
  never provoked. Otherwise ``unknown`` ("not observed: never provoked");
* *account usage figures* are ``unknown`` unless a record observation ``account_usage`` supplies
  them: no allowed path reads them at M0.

The judge never reads a model output: records hold counts, codes and timings only.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from proving.cases.catalog import case
from proving.cases.counts import parse_utc
from proving.cases.outcome import CaseOutcome
from proving.runner.record import RUN_RECORD_SCHEMA

__all__ = [
    "CREDITED_ONLY",
    "FIGURES",
    "NOT_RUN_NO_PINS",
    "RECORDS_ENV",
    "SOURCE_STEPS",
    "build_figures",
    "judge_pt8",
    "load_records",
    "on_pins",
    "record_skip",
    "result_skip",
    "run_pt8",
    "usable_pins",
]

RECORDS_ENV: Final = "MARTES_PROVING_RECORDS"
SOURCE_STEPS: Final = frozenset({"S-18", "S-19", "S-22"})
FIGURES: Final = (
    "cloud_throughput",
    "latency_per_stage_type",
    "claimify_calls_per_paper",
    "usage_limit_signal",
    "account_usage_figures",
)
STATUSES: Final = ("observed", "documented", "unknown")
RATE_LIMITED: Final = "dependencyratelimited"
NOT_RUN_NO_RECORDS: Final = (
    "no credited S-18, S-19 or S-22 results on the given pins' image ids were found in the run "
    "records: nothing to record"
)
NOT_RUN_NO_PINS: Final = "no usable pins file was given: no record can be matched to an image"
CREDITED_ONLY: Final = (
    "only credited results whose image ids equal the given pins file's are used; the rest are "
    "listed in skipped_results with a code"
)
_IMAGE_ID: Final = re.compile(r"sha256:[0-9a-f]{64}")


def _name(case_id: str) -> str:
    return case(case_id).record_name


def load_records(directory: Path) -> tuple[list[dict[str, Any]], int]:
    """Every ``run_record.json`` under ``directory`` of the run-record schema, and how many files
    could not be read or were of another shape (reported, never silently dropped)."""
    records: list[dict[str, Any]] = []
    unreadable = 0
    if not directory.is_dir():
        return records, unreadable
    for path in sorted(directory.rglob("run_record.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            unreadable += 1
            continue
        if not isinstance(data, dict) or data.get("schema") != RUN_RECORD_SCHEMA:
            unreadable += 1
            continue
        records.append(data)
    return records, unreadable


def usable_pins(pins: Mapping[str, str] | None) -> dict[str, str]:
    """The well-formed ``kind -> sha256:<64 hex>`` entries of ``pins`` (none: nothing matches)."""
    if not isinstance(pins, Mapping):
        return {}
    return {
        str(k): v
        for k, v in pins.items()
        if isinstance(v, str) and _IMAGE_ID.fullmatch(v) is not None
    }


def record_skip(record: Mapping[str, Any], pins: Mapping[str, str]) -> str | None:
    """Why ``record`` did not run on ``pins`` (a code), or ``None`` when every image it recorded
    is the given pin for its kind."""
    images = record.get("images")
    if not isinstance(images, Mapping) or not images:
        return "record_images_unrecorded"
    for kind, image in images.items():
        observed = image.get("observed") if isinstance(image, Mapping) else None
        if kind not in pins:
            return "record_image_kind_not_pinned"
        if observed != pins[kind]:
            return "record_image_not_on_given_pins"
    return None


def result_skip(result: Mapping[str, Any], pins: Mapping[str, str]) -> str | None:
    """Why ``result`` does not count on ``pins`` (a code), or ``None``."""
    if not result.get("credited"):
        return "not_credited"
    image_id, kind = result.get("image_id"), result.get("image")
    if not isinstance(image_id, str) or _IMAGE_ID.fullmatch(image_id) is None:
        return "image_id_unrecorded"
    if kind not in pins:
        return "image_kind_not_pinned"
    if image_id != pins[str(kind)]:
        return "image_not_on_given_pins"
    return None


def on_pins(
    records: Iterable[Mapping[str, Any]], pins: Mapping[str, str]
) -> tuple[list[Mapping[str, Any]], list[dict[str, Any]]]:
    """The source-step records that ran on ``pins``, and every skipped result with its code."""
    kept: list[Mapping[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for record in records:
        if record.get("step_id") not in SOURCE_STEPS:
            continue
        code = record_skip(record, pins)
        if code is None:
            kept.append(record)
            continue
        for result in record.get("results", []):
            skipped.append(
                {"run_id": record.get("run_id"), "name": result.get("name"), "code": code}
            )
    return kept, skipped


def _credited(
    records: Iterable[Mapping[str, Any]],
    pins: Mapping[str, str],
    skipped: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """The counting results of the source steps on ``pins``, each with its run id, step and date;
    every result not counted is appended to ``skipped`` with its code."""
    out: list[dict[str, Any]] = []
    kept, dropped = on_pins(records, pins)
    if skipped is not None:
        skipped.extend(dropped)
    for record in kept:
        for result in record.get("results", []):
            code = result_skip(result, pins)
            if code is None and not isinstance(result.get("data"), Mapping):
                code = "result_data_unusable"
            if code is not None:
                if skipped is not None:
                    skipped.append(
                        {"run_id": record.get("run_id"), "name": result.get("name"), "code": code}
                    )
                continue
            out.append(
                {
                    "name": result.get("name"),
                    "run_id": record.get("run_id"),
                    "step_id": record.get("step_id"),
                    "date_utc": record.get("date_utc"),
                    "data": result["data"],
                }
            )
    return out


def _seconds(started: object, ended: object) -> float | None:
    try:
        start, end = parse_utc(str(started)), parse_utc(str(ended))
    except (ValueError, TypeError):
        return None
    value = (end - start).total_seconds()
    return value if value > 0 else None


def _usable(result: Mapping[str, Any]) -> bool:
    return result["data"].get("status") in ("holds", "recorded", "fails", "incomplete")


def _throughput(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for name in (_name("PT-1.c"), _name("PT-1.c.glm")):
        for result in (r for r in results if r["name"] == name and _usable(r)):
            measures = result["data"].get("measures", {})
            requests = measures.get("calls_made")
            seconds = _seconds(measures.get("window_started_at"), measures.get("window_ended_at"))
            if not isinstance(requests, int) or requests <= 0 or seconds is None:
                continue
            rows.append(
                {
                    "case": result["data"].get("case_id"),
                    "role": measures.get("role"),
                    "model_tag": measures.get("model_tag"),
                    "requests": requests,
                    "seconds": round(seconds, 3),
                    "requests_per_second": round(requests / seconds, 4),
                    "run_id": result["run_id"],
                }
            )
    if not rows:
        return _unknown(
            "cloud_throughput",
            "no credited PT-1 (c) window recorded calls with start and end times",
        )
    return _observed("cloud_throughput", rows, [r["run_id"] for r in rows], "pt-1.c windows")


def _latency(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for name in (_name("PT-1.b"), _name("PT-2")):
        for result in (r for r in results if r["name"] == name and _usable(r)):
            for contract in result["data"].get("measures", {}).get("contracts", []):
                mode = contract.get("mode_recorded") or (
                    "tool" if "tool_latency_ms" in contract else None
                )
                latency = contract.get(f"{mode}_latency_ms") if mode else None
                if not isinstance(latency, Mapping) or not latency.get("count"):
                    continue
                rows.append(
                    {
                        "case": result["data"].get("case_id"),
                        "stage": str(contract.get("prompt", "")).removeprefix("martes.prompt."),
                        "mode": mode,
                        "calls": latency.get("count"),
                        "mean_ms": latency.get("mean"),
                        "p50_ms": latency.get("p50"),
                        "max_ms": latency.get("max"),
                        "run_id": result["run_id"],
                    }
                )
    if not rows:
        return _unknown(
            "latency_per_stage_type", "no credited PT-1 (b) or PT-2 series recorded call durations"
        )
    return _observed(
        "latency_per_stage_type", rows, [r["run_id"] for r in rows], "pt-1.b and pt-2 series"
    )


def _rate_limited(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    hits: list[dict[str, Any]] = []
    for result in results:
        data = result["data"]
        measures = data.get("measures", {})
        stopped = str(measures.get("stopped") or "").lower()
        labels = [str(f).lower() for f in data.get("failures", [])]
        if stopped == RATE_LIMITED or any(RATE_LIMITED in label for label in labels):
            hits.append({"case": data.get("case_id"), "run_id": result["run_id"]})
    if not hits:
        return _unknown(
            "usage_limit_signal", "not observed: the limit is never provoked and no run reached it"
        )
    return _observed(
        "usage_limit_signal",
        {"signal": "DependencyRateLimited", "stopped_in": hits},
        [h["run_id"] for h in hits],
        "credited results that stopped on the daemon's limit signal",
    )


def _observed(name: str, value: Any, run_ids: Sequence[str], source: str) -> dict[str, Any]:
    return {
        "figure": name,
        "status": "observed",
        "value": value,
        "run_ids": sorted(dict.fromkeys(str(r) for r in run_ids)),
        "source": source,
        "reason": None,
    }


def _unknown(name: str, reason: str) -> dict[str, Any]:
    return {
        "figure": name,
        "status": "unknown",
        "value": None,
        "run_ids": [],
        "source": None,
        "reason": reason,
    }


def _supplied(name: str, records: Sequence[Mapping[str, Any]]) -> dict[str, Any] | None:
    """A figure a record supplies as ``documented_<name>`` (``source`` and ``value``)."""
    for record in records:
        supplied = record.get("observations", {}).get(f"documented_{name}")
        if isinstance(supplied, Mapping) and supplied.get("source") and "value" in supplied:
            return {
                "figure": name,
                "status": "documented",
                "value": supplied["value"],
                "run_ids": [str(record.get("run_id"))],
                "source": str(supplied["source"]),
                "reason": None,
            }
    return None


def build_figures(
    records: Sequence[Mapping[str, Any]], *, pins: Mapping[str, str]
) -> list[dict[str, Any]]:
    """The five figures of PT-8 from the counting source results on ``pins`` (see the module
    docstring). Record observations are read from the records that ran on ``pins`` only."""
    pins = usable_pins(pins)
    results = _credited(records, pins)
    records = on_pins(records, pins)[0]
    figures = [
        _throughput(results),
        _latency(results),
        _supplied("claimify_calls_per_paper", records)
        or _unknown(
            "claimify_calls_per_paper",
            "no extraction pipeline exists at M0; PT-2 measures the extraction contract per call",
        ),
        _rate_limited(results),
    ]
    usage: dict[str, Any] | None = None
    for record in records:
        supplied = record.get("observations", {}).get("account_usage")
        if isinstance(supplied, Mapping) and supplied:
            usage = _observed(
                "account_usage_figures",
                dict(supplied),
                [str(record.get("run_id"))],
                "record observation account_usage",
            )
            break
    figures.append(
        usage
        or _supplied("account_usage_figures", records)
        or _unknown(
            "account_usage_figures", "no allowed path exposes the account's usage figures at M0"
        )
    )
    return figures


def judge_pt8(
    records: Sequence[Mapping[str, Any]],
    unreadable: int = 0,
    *,
    pins: Mapping[str, str] | None,
) -> CaseOutcome:
    """PT-8: every figure carries run ids or a documented/observed/unknown mark; only results on
    the given ``pins`` are used."""
    case_id = "PT-8"
    given = usable_pins(pins)
    if not given:
        return CaseOutcome.not_run(case_id, NOT_RUN_NO_PINS)
    skipped: list[dict[str, Any]] = []
    results = _credited(records, given, skipped)
    if not results:
        return CaseOutcome.not_run(case_id, NOT_RUN_NO_RECORDS)
    figures = build_figures(records, pins=given)
    failures: list[str] = []
    for figure in figures:
        status = figure["status"]
        if status not in STATUSES:
            failures.append(f"{figure['figure']}_status_invalid")
        elif status == "observed" and not figure["run_ids"]:
            failures.append(f"{figure['figure']}_observed_without_run_ids")
        elif status == "documented" and not figure["source"]:
            failures.append(f"{figure['figure']}_documented_without_source")
        elif status == "unknown" and not figure["reason"]:
            failures.append(f"{figure['figure']}_unknown_without_reason")
    if {f["figure"] for f in figures} != set(FIGURES):
        failures.append("figure_missing")
    calls = sorted({c for r in results for c in r["data"].get("calls", [])})
    rate_limited = next(f for f in figures if f["figure"] == "usage_limit_signal")
    usage_limit_line = (
        "observed from the recorded runs; never provoked"
        if rate_limited["status"] == "observed"
        else "not observed: the limit is never provoked and no run reached it"
    )
    return CaseOutcome.recorded_only(
        case_id,
        calls=calls,
        failures=failures,
        measures={
            "figures": figures,
            "source_results": len(results),
            "source_runs": sorted({str(r["run_id"]) for r in results}),
            "source_cases": sorted({str(r["name"]) for r in results}),
            "unreadable_record_files": unreadable,
            "status_by_figure": {f["figure"]: f["status"] for f in figures},
            "credited_only": CREDITED_ONLY,
            "pins_image_ids": dict(sorted(given.items())),
            "skipped_results": skipped,
            "skipped_by_code": {
                c: sum(1 for s in skipped if s["code"] == c)
                for c in sorted({s["code"] for s in skipped})
            },
            "usage_limit": usage_limit_line,
        },
    )


def run_pt8(
    environ: Mapping[str, str] | None = None,
    *,
    default_root: Path | None = None,
    pins: Mapping[str, str] | None,
) -> CaseOutcome:
    """Read the records (``MARTES_PROVING_RECORDS`` or ``default_root``) and judge PT-8 against
    ``pins`` (the session's pins file, ``LiveHarness.pins.pins``).

    ``MARTES_PROVING_RECORDS`` reaches this process only if the runner passes it through; that
    passthrough belongs to the runner owner (S-12b), not to this case."""
    env = os.environ if environ is None else environ
    given = env.get(RECORDS_ENV)
    directory = Path(given) if given else default_root
    if directory is None:
        return CaseOutcome.not_run("PT-8", NOT_RUN_NO_RECORDS)
    records, unreadable = load_records(directory)
    return judge_pt8(records, unreadable, pins=pins)
