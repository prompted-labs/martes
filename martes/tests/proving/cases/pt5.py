"""The embedding-role cases (S-21): PT-5 (a) to (e) and PT-1 (c) on ``/api/embed``.

Pure judges over a leg's recorded-shape report plus the host runs that drive the legs
(``legs_pt5``). No judge holds without a real call on record (a zone counter delta on
``/api/embed``, a status code); every falsifier in the catalog text is a failure label.

**Conservative readings** (recorded in the live tests' docstrings and in the measures):

* (a) the dimension is the one ``DaemonClient.embed`` measures from live output; the pin is the
  site layer's, compared in normalised form with the digest the daemon lists and with the digest
  the client recorded on the result. The harness's base layer takes that pin from the daemon at
  session start, so drift since an earlier session would compare the daemon with itself: the
  digest is therefore also compared with the one recorded at an earlier credited run, read from
  ``<evidence>/embedding_pin.json`` (``{"run_id", "digest"}``, placed in the directory given to
  ``live --evidence``). A different digest fails (``embedding_digest_changed_since_<run>``); no
  stored record leaves the required limb ``digest_since_earlier_run`` ``not_run``;
* (b) C-06 rejects a NaN, an infinite value or a wrong-dimension vector. A real daemon is expected
  to return finite vectors, so the NaN limb is judged on what a live batch shows (finite: "none
  seen", with the offline unit coverage named as the proof of the rejection path, recorded as a
  weakening); the wrong-dimension rejection is demonstrated live by asking for ``dimension + 1``;
* (c) throughput is inputs and tokens per second over several batches of shipped text fixtures;
  memory is the leg process's peak RSS (daemon-side memory is not observable through an allowed
  path); hardware is the host's, read with ``platform`` and ``os.sysconf`` (no subprocess), and
  the chip by name: on macOS ``sysctlbyname("machdep.cpu.brand_string")`` through libc (the
  unprivileged read-only call ``sysctl -n machdep.cpu.brand_string`` makes; no subprocess, no
  serial, host name or address), on Linux ``/proc/cpuinfo``'s ``model name``. The profile is
  recorded by its actual names: the site layer's ``deployment.profile`` and the endpoint profile
  the client started with;
* (d) the image path is probed with raw ``/api/embed`` requests *through* the product zone
  (``images`` field, shipped crop fixtures); the path exists only if the request is answered 200,
  the vector differs from the text-only one, and two different images differ. A negative result is
  routed to the driver as Q-1 and is not a failure;
* (e) runs only if (d) is positive **and** at least 10 crop pairs exist. The shipped S-09 set has 9
  crops, so it can never reach the bar: that is ``not_run`` with the shortfall named, never a pass.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import json
import os
import platform
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from martes.fixtures.loader import package_fixture_manifest
from martes.llm.roles import EMBED_PATH
from proving.cases.counts import (
    LegCall,
    call_label,
    equality_from_report,
    judge_equality,
    leg_failure,
    normalise_digest_text,
)
from proving.cases.outcome import CaseOutcome, record_limb
from proving.sinks.daemon_log import DaemonLogObserver

__all__ = [
    "MIN_CROP_PAIRS",
    "NOT_RUN_NO_IMAGE_PATH",
    "SAME",
    "classify_image_path",
    "crop_pair_count",
    "EMBEDDING_PIN_FILE",
    "chip_name",
    "host_hardware",
    "stored_embedding_pin",
    "judge_pt5_a",
    "judge_pt5_b",
    "judge_pt5_c",
    "judge_pt5_d",
    "judge_pt5_e",
    "run_pt1_c_embedding",
    "run_pt5_a",
    "run_pt5_b",
    "run_pt5_c",
    "run_pt5_d",
    "run_pt5_e",
]

MIN_CROP_PAIRS: Final = 10
SAME: Final = 0.9999
NOT_RUN_NO_IMAGE_PATH: Final = (
    "PT-5 (d) is not positive: PT-5 (e) does not apply (Q-1 goes to the driver)"
)
NAN_NOT_SEEN: Final = "nan_not_seen_live_rejection_proved_offline_in_s06"
NAN_PROOF: Final = (
    "NaN rejection is proven offline only (the S-06 unit tests); the live daemon returned only "
    "finite vectors, so the live run did not reach the rejection path (a recorded weakening)"
)
EMBEDDING_PIN_FILE: Final = "embedding_pin.json"
_RUN_ID: Final = re.compile(r"^[a-z0-9]{1,40}$")


def _zone(window: Mapping[str, Any]) -> int:
    return sum(int(z["count"]) for z in window.get("zone", []))


def _digest(value: object) -> str | None:
    return normalise_digest_text(value) if isinstance(value, str) else None


def chip_name(system: str | None = None, *, cpuinfo: Path = Path("/proc/cpuinfo")) -> str | None:
    """The host's chip by name, read without privilege and without a subprocess (see the module
    docstring); ``None`` when it cannot be read."""
    system = system or platform.system()
    if system == "Darwin":
        try:
            libc = ctypes.CDLL(ctypes.util.find_library("c"))
            name = b"machdep.cpu.brand_string"
            size = ctypes.c_size_t(0)
            if libc.sysctlbyname(name, None, ctypes.byref(size), None, 0) != 0 or not size.value:
                return None
            buffer = ctypes.create_string_buffer(size.value)
            if libc.sysctlbyname(name, buffer, ctypes.byref(size), None, 0) != 0:
                return None
            text = buffer.value.decode("ascii", "replace").strip()
        except (OSError, AttributeError, TypeError):
            return None
        return text or None
    try:
        text = cpuinfo.read_text(encoding="ascii", errors="replace")
        for line in text.splitlines():
            key, sep, value = line.partition(":")
            if sep and key.strip() == "model name" and value.strip():
                return value.strip()
    except OSError:
        return None
    return None


def stored_embedding_pin(environ: Mapping[str, str]) -> Mapping[str, Any] | None:
    """The embedding digest recorded at an earlier credited run (``<evidence>/embedding_pin.json``
    in the directory ``MARTES_PROVING_EVIDENCE`` names), or ``None`` when there is none.
    A file that is present but malformed is ``{"unreadable": True}``, never ignored."""
    from proving.cases.harness import EVIDENCE_ENV

    directory = environ.get(EVIDENCE_ENV)
    if not directory:
        return None
    path = Path(directory) / EMBEDDING_PIN_FILE
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"unreadable": True}
    if not isinstance(data, dict):
        return {"unreadable": True}
    return data


def host_hardware() -> dict[str, Any]:
    """The host's hardware as ``platform`` and ``os.sysconf`` name it, and the chip by name
    (``chip_name``; no subprocess)."""
    memory: float | None = None
    try:
        memory = round(os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / 2**30, 2)
    except (ValueError, OSError, AttributeError):
        memory = None
    return {
        "machine": platform.machine(),
        "system": platform.system(),
        "release": platform.release(),
        "chip": chip_name(),
        "cpu_count": os.cpu_count(),
        "memory_gib": memory,
        "python": platform.python_version(),
    }


# ------------------------------------------------------------------ (a)


def _since_earlier_run(
    stored: Mapping[str, Any] | None, listed: str | None, measures: dict[str, Any]
) -> list[str]:
    """Limb ``digest_since_earlier_run``: the daemon's digest now against the one recorded at an
    earlier credited run (see the module docstring)."""
    if stored is None:
        record_limb(
            measures,
            "digest_since_earlier_run",
            "not_run",
            reason=f"no stored pin from an earlier credited run (<evidence>/{EMBEDDING_PIN_FILE})",
        )
        return []
    digest = _digest(stored.get("digest"))
    run = str(stored.get("run_id", ""))
    if stored.get("unreadable") or digest is None or _RUN_ID.fullmatch(run) is None:
        record_limb(
            measures,
            "digest_since_earlier_run",
            "not_run",
            reason=f"stored pin unreadable (<evidence>/{EMBEDDING_PIN_FILE})",
        )
        return []
    measures["earlier_run"] = run
    if listed != digest:
        record_limb(measures, "digest_since_earlier_run", "fails")
        return [f"embedding_digest_changed_since_{run}"]
    record_limb(measures, "digest_since_earlier_run", "holds")
    return []


def judge_pt5_a(
    report: Mapping[str, Any] | None, stored: Mapping[str, Any] | None = None
) -> CaseOutcome:
    """PT-5 (a): the tag and digest are pinned, the entry reports empty remote fields and a name
    not ending ``:cloud``/``-cloud``, the dimension is measured from live output, and the digest
    is the one recorded at an earlier credited run (``stored``; see the module docstring)."""
    case_id = "PT-5.a"
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    failures: list[str] = []
    pin = _digest(report.get("digest_pin"))
    listed = _digest(report.get("digest_listed"))
    if not report.get("listed"):
        failures.append("tag_not_listed")
    if pin is None:
        failures.append("digest_pin_missing")
    elif listed != pin:
        failures.append("listed_digest_is_not_the_pin")
    if pin is not None and _digest(report.get("result_digest")) != pin:
        failures.append("result_digest_is_not_the_pin")
    if report.get("remote_model_reported") or report.get("remote_host_reported"):
        failures.append("entry_reports_a_remote_field")
    if report.get("name_has_cloud_form"):
        failures.append("name_has_a_cloud_form")
    dimension = int(report.get("dimension", 0))
    if dimension <= 0 or int(report.get("vectors", 0)) < 1:
        failures.append("dimension_not_measured_from_live_output")
    window = report.get("window", {})
    measures: dict[str, Any] = {}
    failures += _since_earlier_run(stored, listed, measures)
    return CaseOutcome.judged(
        case_id,
        calls=[call_label(EMBED_PATH)] if _zone(window) > 0 else [],
        failures=failures,
        measures={
            **measures,
            "tag": report.get("tag"),
            "digest_pinned": pin is not None,
            "digest_matches_pin": pin is not None and listed == pin,
            "remote_fields_empty": not (
                report.get("remote_model_reported") or report.get("remote_host_reported")
            ),
            "name_has_cloud_form": bool(report.get("name_has_cloud_form")),
            "dimension": dimension,
            "dimension_source": "measured from live /api/embed output",
        },
    )


def run_pt5_a(call: LegCall, stored: Mapping[str, Any] | None = None) -> CaseOutcome:
    return judge_pt5_a(call("legs_pt5.embed_facts", "pt5a", {}), stored)


# ------------------------------------------------------------------ (b)


def judge_pt5_b(report: Mapping[str, Any] | None) -> CaseOutcome:
    """PT-5 (b): NaN behaviour observed; C-06 rejects NaN or wrong-dimension vectors."""
    case_id = "PT-5.b"
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    failures: list[str] = []
    weakening: list[str] = []
    batch_error = report.get("batch_error")
    nan_state = "none_seen"
    if batch_error:
        if (
            batch_error.get("error_type") == "ValidationFailed"
            and batch_error.get("reason_code") == "embedding_not_finite"
        ):
            nan_state = "observed_and_rejected_live"
        else:
            failures.append(f"batch_failed_{str(batch_error.get('error_type')).lower()}")
            nan_state = "not_observed"
    else:
        weakening.append(NAN_NOT_SEEN)
        if int(report.get("vectors", 0)) < int(report.get("fixtures", 1)):
            failures.append("batch_returned_too_few_vectors")
    wrong = report.get("wrong_dimension_error")
    if report.get("wrong_dimension_returned"):
        failures.append("wrong_dimension_not_rejected")
    elif wrong is None:
        if not batch_error:
            failures.append("wrong_dimension_not_asked")
    else:
        if wrong.get("error_type") != "ValidationFailed":
            failures.append("wrong_dimension_rejected_by_the_wrong_error")
        elif wrong.get("reason_code") != "embedding_dimension_mismatch":
            failures.append("wrong_dimension_wrong_reason")
        if wrong.get("exit_code") != 4:
            failures.append("wrong_dimension_exit_code_not_4")
    window = report.get("window", {})
    return CaseOutcome.judged(
        case_id,
        calls=[call_label(EMBED_PATH)] if _zone(window) > 0 else [],
        failures=failures,
        measures={
            "nan": nan_state,
            "nan_rejection": NAN_PROOF if nan_state == "none_seen" else nan_state,
            "fixtures_embedded": int(report.get("fixtures", 0)),
            "dimension": int(report.get("dimension", 0)),
            "wrong_dimension_asked": report.get("wrong_dimension_asked"),
            "wrong_dimension_reason": (wrong or {}).get("reason_code"),
            "weakening": weakening,
            "ledger_failed_rows": int(window.get("ledger_failed", 0)),
        },
    )


def run_pt5_b(call: LegCall) -> CaseOutcome:
    return judge_pt5_b(call("legs_pt5.nan_and_dimension", "pt5b", {"fixtures": "20"}))


# ------------------------------------------------------------------ (c)


def judge_pt5_c(
    report: Mapping[str, Any] | None, hardware: Mapping[str, Any] | None = None
) -> CaseOutcome:
    """PT-5 (c): throughput and memory recorded on named hardware and profile (fixtures only)."""
    case_id = "PT-5.c"
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    failures: list[str] = []
    if int(report.get("batches_ok", 0)) < 1:
        failures.append("no_batch_embedded")
    if report.get("errors"):
        failures.append("embed_batch_failed")
    if not report.get("profile") or not report.get("deployment_profile"):
        failures.append("profile_not_named")
    host = dict(hardware or host_hardware())
    if not host.get("machine"):
        failures.append("hardware_not_named")
    if not host.get("chip"):
        failures.append("chip_not_named")
    window = report.get("window", {})
    return CaseOutcome.recorded_only(
        case_id,
        calls=[call_label(EMBED_PATH)] if _zone(window) > 0 else [],
        failures=failures,
        measures={
            "inputs_per_second": report.get("inputs_per_second"),
            "tokens_per_second": report.get("tokens_per_second"),
            "inputs": report.get("inputs"),
            "input_tokens": report.get("input_tokens"),
            "elapsed_seconds": report.get("elapsed_seconds"),
            "batches": report.get("batches_ok"),
            "peak_rss_kib": report.get("peak_rss_kib"),
            "rss_scope": "the test-runner leg process; daemon-side memory is unobserved",
            "daemon_memory": report.get("daemon_memory"),
            "profile": report.get("profile"),
            "endpoint_profile": report.get("profile"),
            "deployment_profile": report.get("deployment_profile"),
            "chip": host.get("chip"),
            "host_hardware": host,
            "container": f"{report.get('container_system')} {report.get('container_machine')}",
            "payloads": "shipped fixtures only",
        },
    )


def run_pt5_c(call: LegCall) -> CaseOutcome:
    return judge_pt5_c(call("legs_pt5.throughput", "pt5c", {"batches": "4"}), host_hardware())


# ------------------------------------------------------------------ (d)


def classify_image_path(report: Mapping[str, Any]) -> tuple[str, list[str]]:
    """``positive``, ``refused_by_zone``, ``rejected_by_daemon``, ``ignored`` or ``inconclusive``,
    and the observation failures that make the probe itself unusable."""
    base = report.get("baseline", {})
    if base.get("refused") or base.get("status") != 200:
        return "inconclusive", ["baseline_probe_failed"]
    with_a, with_b = report.get("with_image_a", {}), report.get("with_image_b", {})
    if with_a.get("refused") or with_b.get("refused"):
        return "refused_by_zone", []
    if with_a.get("status") != 200 or with_b.get("status") != 200:
        return "rejected_by_daemon", []
    repeat = report.get("baseline_repeat_similarity")
    vs_text = report.get("image_a_vs_text_similarity")
    ab = report.get("image_a_vs_image_b_similarity")
    if vs_text is None or ab is None:
        return "inconclusive", []
    if repeat is None or repeat < SAME:
        return "inconclusive", []
    if vs_text >= SAME and ab >= SAME:
        return "ignored", []
    if vs_text < SAME and ab < SAME:
        return "positive", []
    return "inconclusive", []


def judge_pt5_d(report: Mapping[str, Any] | None) -> CaseOutcome:
    """PT-5 (d): whether an image input path exists through ``/api/embed``. A negative result is
    Q-1 for the driver, not an M0 failure."""
    case_id = "PT-5.d"
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    classification, failures = classify_image_path(report)
    admitted = [
        r
        for r in (
            report.get(k, {})
            for k in ("baseline", "baseline_repeat", "with_image_a", "with_image_b")
        )
        if not r.get("refused")
    ]
    statuses = [r.get("status") for r in admitted]
    return CaseOutcome.recorded_only(
        case_id,
        calls=[call_label(EMBED_PATH)] if statuses else [],
        failures=failures,
        measures={
            "image_input_path": classification,
            "positive": classification == "positive",
            "routing": "Q-1 to the driver" if classification != "positive" else "none",
            "request_field": report.get("request_field"),
            "baseline_status": report.get("baseline", {}).get("status"),
            "image_status": report.get("with_image_a", {}).get("status"),
            "refusal_reason": report.get("with_image_a", {}).get("reason_code"),
            "baseline_repeat_similarity": report.get("baseline_repeat_similarity"),
            "image_a_vs_text_similarity": report.get("image_a_vs_text_similarity"),
            "image_a_vs_image_b_similarity": report.get("image_a_vs_image_b_similarity"),
            "images_used": report.get("images_used"),
            "through": "the product zone (C-04); shipped crop fixtures only",
        },
    )


def run_pt5_d(call: LegCall) -> CaseOutcome:
    return judge_pt5_d(call("legs_pt5.image_probe", "pt5d", {}))


# ------------------------------------------------------------------ (e)


def crop_pair_count() -> int:
    """How many shipped crops map to a shipped page's text (the pairs PT-5 (e) can use)."""
    manifest = package_fixture_manifest()
    truth = json.loads(manifest.load("vision.ground_truth.pt4").text())
    crops = json.loads(manifest.load("vision.crops_truth").text())
    pages = {(p["source_stem"], p["page_number"]) for p in truth["pages"]}
    names = {i.removeprefix("vision.crop.") for i in manifest.ids("vision.crop.")}
    return sum(
        1
        for c in crops["crops"]
        if str(c["crop_id"]).removeprefix("crop-") in names
        and (c["source_stem"], c["page_number"]) in pages
    )


def judge_pt5_e(
    image_path: str, pairs: int, report: Mapping[str, Any] | None = None
) -> CaseOutcome:
    """PT-5 (e): recall@1 >= 0.8 over >= 10 crop pairs, only if (d) is positive."""
    case_id = "PT-5.e"
    if image_path != "positive":
        return CaseOutcome.not_run(case_id, NOT_RUN_NO_IMAGE_PATH)
    if pairs < MIN_CROP_PAIRS:
        return CaseOutcome.not_run(
            case_id,
            f"only {pairs} shipped crop pairs exist; PT-5 (e) needs at least {MIN_CROP_PAIRS}",
        )
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    asked, hits = int(report.get("asked", 0)), int(report.get("hits", 0))
    failures: list[str] = []
    if asked < MIN_CROP_PAIRS:
        failures.append("fewer_than_10_crop_pairs_asked")
    if int(report.get("failures", 0)):
        failures.append("crop_embedding_failed")
    if asked and hits * 5 < asked * 4:
        failures.append("recall_at_1_below_0_8")
    return CaseOutcome.judged(
        case_id,
        calls=[call_label(EMBED_PATH)] if asked else [],
        failures=failures,
        measures={
            "recall_at_1": round(hits / asked, 4) if asked else None,
            "pairs": asked,
            "hits": hits,
            "candidates": report.get("candidates"),
        },
    )


def run_pt5_e(call: LegCall) -> CaseOutcome:
    probe = call("legs_pt5.image_probe", "pt5e0", {})
    if leg_failure(probe) is not None or probe is None:
        return CaseOutcome.judged("PT-5.e", calls=(), failures=["image_probe_leg_failed"])
    classification, _ = classify_image_path(probe)
    pairs = crop_pair_count()
    if classification != "positive" or pairs < MIN_CROP_PAIRS:
        return judge_pt5_e(classification, pairs)
    return judge_pt5_e(classification, pairs, call("legs_pt5.crop_recall", "pt5e", {}))


# ------------------------------------------------------------------ PT-1 (c) on /api/embed


def run_pt1_c_embedding(
    call: LegCall, observer: DaemonLogObserver | None, *, step_id: str = "S-21", batches: int = 6
) -> CaseOutcome:
    """The count equality for the embedding role over the S-21 window (CP-D1 item 3, DoD 3)."""
    case_id = "PT-1.c.embedding"
    report = call("legs_pt5.embed_window", "pt1cemb", {"batches": str(batches)})
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    equality, observation = equality_from_report(step_id, report, observer=observer)
    return judge_equality(
        case_id,
        equality,
        report,
        models=(str(report["model_tag"]),),
        extra={
            "batches": report.get("batches"),
            "batches_ok": report.get("batches_ok"),
            "model_field_in_access_lines": observation.model_field_present,
            "access_lines_note": "where observable (the access-line term may be unobservable)",
        },
    )
