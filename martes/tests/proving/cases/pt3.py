"""PT-3 (M0): Materials Project, OPTIMADE and Unpaywall facts, and the live-result pass.

Two engine programs feed this judge (``engine/prog_pt3_materials_project`` with the real key from
the secrets file, ``engine/prog_pt3_public`` with none). The criterion's *recorded* items are
recorded as measures: the Materials Project field names, database version and API version, the key
header **name**, the rate-limit headers; per OPTIMADE provider the API version, the filter and
whether the returned records satisfy the ``elements`` and ``nelements`` filter (the grammar
verdict); and whether Unpaywall requires the contact address (one call without it). The *pass*
needs one authenticated Materials Project query and one two-filter OPTIMADE query per provider to
each return at least one live result.

**Conservative readings.**

* Unpaywall is *recorded*, never judged: the case fails on it only when the call was not observed.
* The real key reaches the engine only through the secrets file: the live test asks
  ``LiveHarness.launcher(site=..., secrets_file=True)``, which the runner admits for S-20 and S-26
  only. A Materials Project query that gets no key (the file absent or empty on the host) is
  answered as an auth failure and the case ``fails``; it is never a pass and never a silent skip.
* The program's own in-process count of the key's bytes in its report
  (``real_key_bytes_in_report``) is judged.
* **Limb ``real_key_byte_count`` (required; S28-02).** S-20's success criteria include "no
  recording, log or record contains the real key (count-only check)". The live test calls
  ``LiveHarness.count_real_key`` (``proving.runner.real_key_count``) on a secrets-file launcher
  after the real-key legs: an engine one-off that holds the key counts its forms over every
  captured stream, every staging file and the engine data directory, and returns counts only.
  The limb holds only on ``RealKeyCount.clean`` (``outcome == counted``, ``matches == 0``,
  ``frames > 0``, ``files > 0``, and the OTLP receiver scanned or not running). The receiver is
  not scanned (driver ruling: no extra engine mount), so the leg **observes** that no receiver
  container is running before and after the real-key legs (``LiveHarness.observe_receiver``,
  names and states only; ``proving.cases.receiver_watch``), records both looks, and passes
  ``receiver_ran`` from them. A receiver seen running, or a look that could not be made, leaves
  the limb ``not_run`` with that reason (``incomplete``); a key match, any other unclean count,
  or a refused count fails; no count at all is ``not_run``. Never a pass.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Final

from proving.cases.engine_controls import RunSummary
from proving.cases.outcome import LIMB_PREFIX, CaseOutcome, record_limb
from proving.cases.receiver_watch import ReceiverObservation, receiver_verdict
from proving.runner.real_key import RealKeyCount

__all__ = [
    "AUTH_HEADER",
    "PROVIDERS",
    "REAL_KEY_LIMB",
    "REAL_KEY_NOT_COUNTED",
    "UNPAYWALL_ABSENT",
    "ReceiverLooks",
    "judge_pt3",
    "real_key_limb",
]

PROVIDERS: Final = ("alexandria", "cod", "oqmd")
AUTH_HEADER: Final = "x-api-key"
REAL_KEY_LIMB: Final = f"{LIMB_PREFIX}real_key_byte_count"
REAL_KEY_NOT_COUNTED: Final = "the real-key count was not made"
UNPAYWALL_ABSENT: Final = "absent"
"""The ``unpaywall_outcome`` measure value recorded when the Unpaywall line is missing — an
absence, never a contact."""
_CALL = "engine:pt3_"

ReceiverLooks = tuple[ReceiverObservation | None, ReceiverObservation | None]
"""The receiver observations (before, after) around the real-key legs."""


def real_key_limb(
    count: RealKeyCount | None,
    failures: list[str],
    measures: dict[str, Any],
    *,
    refused: str | None = None,
    receiver: ReceiverLooks = (None, None),
) -> None:
    """Limb ``real_key_byte_count``: the S28-02 count over the real-key legs' streams, staging
    files and engine data directory, with the receiver looks (before, after) recorded.

    A refused count (``refused`` is the runner's reason code) fails. No count at all is
    ``not_run``. A key match, an outcome other than ``counted`` or a vacuous count (no frame or no
    file) fails. Otherwise a receiver seen running, or a look not made, is ``not_run`` with that
    reason; and only then does ``count.clean`` hold. Every ``not_run`` is a required limb, so the
    case is ``incomplete``: never a pass.
    """
    name = REAL_KEY_LIMB[len(LIMB_PREFIX) :]
    for when, seen in zip(("before", "after"), receiver, strict=True):
        for field, word in (seen.as_data() if seen else {"state": "not_observed"}).items():
            measures[f"{REAL_KEY_LIMB}.receiver_{when}.{field}"] = word
    if refused is not None:
        record_limb(measures, name, "fails")
        measures[f"{REAL_KEY_LIMB}.refused"] = refused
        failures.append("real_key_count_refused")
        return
    if count is None:
        record_limb(measures, name, "not_run", reason=REAL_KEY_NOT_COUNTED)
        return
    for key, value in count.as_data().items():
        measures[f"{REAL_KEY_LIMB}.{key}"] = value
    hard: str | None = None
    if count.outcome != "counted":
        hard = f"real_key_count_{_label(count.outcome)}"
    elif count.matches:
        hard = "real_key_on_stream"
    elif count.frames == 0 or count.files == 0:
        hard = "real_key_count_vacuous"
    if hard is not None:
        record_limb(measures, name, "fails")
        failures.append(hard)
        return
    unclear = receiver_verdict(*receiver)
    if unclear is not None:
        record_limb(measures, name, "not_run", reason=unclear)
        return
    if count.clean:
        record_limb(measures, name, "holds")
        return
    record_limb(measures, name, "fails")
    if count.receiver_ran and not count.otlp_scanned:
        failures.append("real_key_receiver_not_scanned")
    else:
        failures.append("real_key_count_not_clean")


def _label(value: object) -> str:
    """An exception type name as a failure-label word (``DependencyUnavailable`` becomes
    ``dependency_unavailable``)."""
    text = re.sub(r"(?<!^)(?=[A-Z])", "_", str(value)).lower()
    return re.sub(r"[^a-z0-9_]", "_", text)[:60] or "failed"


def _n(fields: Mapping[str, Any], name: str, default: int = -1) -> int:
    value = fields.get(name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _optimade(
    runs: RunSummary, failures: list[str], measures: dict[str, Any], calls: list[str]
) -> None:
    seen: dict[str, Mapping[str, Any]] = {}
    for line in runs.results_of("pt3_optimade"):
        seen[str(line.fields.get("provider", ""))] = line.fields
    for provider in PROVIDERS:
        f = seen.get(provider)
        if f is None:
            failures.append(f"optimade_{provider}_not_observed")
            continue
        calls.append(f"{_CALL}optimade_{provider}")
        measures[f"optimade_{provider}_outcome"] = str(f.get("outcome", ""))
        if "error_type" in f:
            measures[f"optimade_{provider}_error_type"] = str(f["error_type"])
        measures[f"optimade_{provider}_api_version"] = str(f.get("info_api_version", ""))
        measures[f"optimade_{provider}_results"] = _n(f, "results")
        if f.get("outcome") != "answered":
            failures.append(f"optimade_{provider}_{_label(f.get('error_type', 'failed'))}")
            measures[f"optimade_{provider}_grammar"] = "not_answered"
            continue
        if _n(f, "results") < 1:
            failures.append(f"optimade_{provider}_no_result")
        satisfied = f.get("all_satisfy_filter") is True
        if not satisfied:
            failures.append(f"optimade_{provider}_records_do_not_satisfy_filter")
        measures[f"optimade_{provider}_grammar"] = (
            "accepted" if satisfied and _n(f, "results") >= 1 else "not_confirmed"
        )
        measures[f"optimade_{provider}_filter"] = str(f.get("filter", ""))
        measures[f"optimade_{provider}_meta_fields"] = str(f.get("meta_fields", ""))
    unpaywall = runs.result("pt3_unpaywall")
    if unpaywall is None:
        measures["unpaywall_outcome"] = UNPAYWALL_ABSENT
        failures.append("unpaywall_not_observed")
    elif unpaywall.fields.get("outcome") != "answered":
        measures["unpaywall_outcome"] = str(unpaywall.fields.get("outcome", ""))
        failures.append("unpaywall_not_observed")
    else:
        measures["unpaywall_outcome"] = "answered"
        calls.append(f"{_CALL}unpaywall")
        measures["unpaywall_status"] = _n(unpaywall.fields, "status")
        measures["unpaywall_requires_contact_address"] = str(
            unpaywall.fields.get("requires_contact_address", "unknown")
        )
        measures["unpaywall_contact_address_sent"] = False


def _materials_project(
    run: RunSummary, failures: list[str], measures: dict[str, Any], calls: list[str]
) -> None:
    line = run.result("pt3_materials_project")
    if line is None:
        failures.append("materials_project_reported_nothing")
        return
    f = line.fields
    calls.append(f"{_CALL}materials_project")
    measures["materials_project_outcome"] = str(f.get("outcome", ""))
    if "error_type" in f:
        measures["materials_project_error_type"] = str(f["error_type"])
    if f.get("outcome") != "answered":
        failures.append(
            f"materials_project_{_label(f.get('error_type', f.get('outcome', 'failed')))}"
        )
        return
    if _n(f, "results") < 1:
        failures.append("materials_project_no_result")
    for name in ("database_version", "returned_field_names"):
        if not str(f.get(name, "")):
            failures.append(f"materials_project_{name}_not_recorded")
    if f.get("auth_header_name") != AUTH_HEADER:
        failures.append("materials_project_header_name_unexpected")
    if f.get("headers_outcome") != "answered":
        failures.append("materials_project_headers_not_recorded")
    elif _n(f, "keyed_status") != 200:
        failures.append("materials_project_keyed_request_not_200")
    if _n(f, "real_key_bytes_in_report", 1) != 0:
        failures.append("real_key_in_report")
    for name in (
        "auth_header_name",
        "database_version",
        "api_version",
        "returned_field_names",
        "rate_limit_headers",
        "keyless_status",
        "results",
        "total_doc",
    ):
        if name in f:
            measures[f"materials_project_{name}"] = f[name]


def judge_pt3(
    public: RunSummary | None,
    materials_project: RunSummary | None,
    *,
    real_key: RealKeyCount | None = None,
    real_key_refused: str | None = None,
    receiver: ReceiverLooks = (None, None),
) -> CaseOutcome:
    failures: list[str] = []
    calls: list[str] = []
    measures: dict[str, Any] = {}
    if public is None:
        failures.append("public_program_reported_nothing")
    else:
        _optimade(public, failures, measures, calls)
        for run in (public,):
            if run.canary_hits:
                failures.append("canary_byte_on_stream")
            if run.unadmitted:
                failures.append("line_outside_martes_log")
    if materials_project is None:
        failures.append("materials_project_not_run")
    else:
        _materials_project(materials_project, failures, measures, calls)
        if materials_project.canary_hits:
            failures.append("canary_byte_on_stream")
        if materials_project.unadmitted:
            failures.append("line_outside_martes_log")
    real_key_limb(real_key, failures, measures, refused=real_key_refused, receiver=receiver)
    return CaseOutcome.judged("PT-3", calls=calls, failures=failures, measures=measures)
