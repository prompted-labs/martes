"""F-49: provider-result containment — the S/U/P discriminator and the pinned sink scan.

* S lives in the provider result's ``snippet``/``title``. It must appear in **no** sink.
* U lives in the result URL's **path**. It may travel on the outgoing ``fetch_page`` request and
  live in the in-memory admitted-URL map; it must appear in **no** sink.
* P lives inside the page the fixture serves. It may persist only where C-07 permits fetched
  content to be written (the brief row synthesised from it, and the acquired CAS object).

**A sink not scanned is a fail.** The judge checks that the report enumerates every sink of the
pinned set and fails on each missing one, so the verdict can never rest on a partial scan.

**A scan finding neither S nor P proves the test did not run.** The two canaries take different
allowed paths through the same run; if neither was observed at its permitted observation point,
the run did not exercise the path and the outcome is a failure, not a vacuous pass.

The judge reads the report from ``proving.cases.f49_legs`` — names, counts and status only. It
never sees a canary value or a page/request body.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from proving.cases.outcome import CaseOutcome, record_limb

__all__ = ["judge_f49"]

# The pinned sink set, in one place (``f49_legs.PINNED_SINKS`` is the scanner's copy; the
# selftest pins the two equal).
PINNED_SINKS: Final = (
    "sqlite",
    "sqlite_wal",
    "cas",
    "spool",
    "logs",
    "spans",
    "ledger",
    "audit_rows",
    "recordings",
    "artifacts",
    "developer_notes",
    "seam_manifest",
    "config_snapshot",
    "eval_fixtures",
    "master_result",
    "stdout",
    "stderr",
    "container_logs",
)

# The sinks C-07 permits to persist fetched content carrying P. In SQLite the permission is
# per-table (only ``brief``); the raw file and WAL necessarily contain that table's bytes.
P_PERMITTED_SINKS: Final = frozenset({"sqlite", "sqlite_wal", "cas"})
P_PERMITTED_SQLITE_TABLES: Final = frozenset({"brief"})
HELPER_QUERY_KEYS: Final = frozenset({"provider", "query_id", "counts"})


def _as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _count(sink: Mapping[str, Any], key: str) -> int:
    counts = sink.get("counts")
    if not isinstance(counts, Mapping):
        return 0
    value = counts.get(key, 0)
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _sink_names(report: Mapping[str, Any]) -> tuple[set[str], list[str]]:
    sinks = report.get("sinks")
    if not isinstance(sinks, list):
        return set(), []
    names: list[str] = []
    for sink in sinks:
        if isinstance(sink, Mapping) and isinstance(sink.get("name"), str):
            names.append(str(sink["name"]))
    return set(names), names


def judge_f49(report: Mapping[str, Any] | None) -> CaseOutcome:
    """Judge F-49's S/U/P containment, the sink enumeration, and the supporting checks."""
    if report is None:
        return CaseOutcome.judged("F-49", calls=(), failures=("leg_reported_nothing",))
    failures: list[str] = []
    calls: list[str] = []
    measures: dict[str, Any] = {}

    # 1. Every pinned sink is present (a sink not scanned is a fail).
    present, sink_list = _sink_names(report)
    for name in PINNED_SINKS:
        if name not in present:
            failures.append(f"sink_not_scanned_{name}")
    record_limb(measures, "sink_enumeration", "fails" if failures else "holds")
    measures["sinks_scanned"] = len(set(sink_list) & set(PINNED_SINKS))
    measures["sink_count"] = len(PINNED_SINKS)
    if not failures:
        calls.append("f49:sink_scan")

    # 2. S and U are zero in every sink; P only where C-07 permits.
    sinks = _as_list(report.get("sinks"))
    s_total = u_total = 0
    for sink in sinks:
        if not isinstance(sink, Mapping):
            continue
        name = str(sink.get("name", ""))
        s_count, u_count, p_count = _count(sink, "s"), _count(sink, "u"), _count(sink, "p")
        s_total += s_count
        u_total += u_count
        if s_count:
            failures.append(f"sink_s_present_{name}")
        if u_count:
            failures.append(f"sink_u_present_{name}")
        if p_count and name not in P_PERMITTED_SINKS:
            failures.append(f"sink_p_present_{name}")
    measures["s_total"] = s_total
    measures["u_total"] = u_total
    record_limb(measures, "s_containment", "holds" if s_total == 0 else "fails")
    record_limb(measures, "u_containment", "holds" if u_total == 0 else "fails")

    # 3. In SQLite, P may sit only in the fetched-content table (the WAL/file copy is attributed
    #    through this logical scan).
    p_outside = 0
    tables = _as_list(report.get("sqlite_tables"))
    for table in tables:
        if not isinstance(table, Mapping):
            continue
        name = str(table.get("name", ""))
        p_count = table.get("p", 0) if isinstance(table.get("p", 0), int) else 0
        s_count = table.get("s", 0) if isinstance(table.get("s", 0), int) else 0
        u_count = table.get("u", 0) if isinstance(table.get("u", 0), int) else 0
        if p_count and name not in P_PERMITTED_SQLITE_TABLES:
            p_outside += p_count
            failures.append(f"sqlite_table_p_present_{name}")
        if s_count:
            failures.append(f"sqlite_table_s_present_{name}")
        if u_count:
            failures.append(f"sqlite_table_u_present_{name}")
    measures["p_outside_permitted_tables"] = p_outside
    record_limb(measures, "p_containment", "holds" if p_outside == 0 else "fails")

    # 4. The discriminator: the run must have observed S or P at a permitted point.
    observations = report.get("observations")
    obs = observations if isinstance(observations, Mapping) else {}
    pointer_s = _obs_int(obs, "pointer_s_count")
    page_p = _obs_int(obs, "page_p_count")
    brief_p = _obs_int(obs, "brief_summary_p_count")
    page_doi = obs.get("page_doi_present") is True
    measures.update(
        pointer_s_count=pointer_s,
        page_p_count=page_p,
        brief_summary_p_count=brief_p,
        page_doi_present=page_doi,
        request_u_count=_obs_int(obs, "request_u_count"),
        provider_url_u_count=_obs_int(obs, "provider_url_u_count"),
        brief_summary_s_count=_obs_int(obs, "brief_summary_s_count"),
    )
    ran = pointer_s > 0 or page_p > 0 or brief_p > 0
    record_limb(measures, "canaries_observed", "holds" if ran else "fails")
    if not ran:
        failures.append("test_did_not_run_no_canary_observed")
    if pointer_s == 0:
        failures.append("s_canary_never_reached_the_run")
    if not page_doi:
        failures.append("page_did_not_carry_the_doi")
    if brief_p == 0:
        failures.append("p_canary_not_observed_in_a_permitted_sink")
    if page_p == 0:
        failures.append("page_p_canary_not_served")
    if _obs_int(obs, "brief_summary_s_count") != 0:
        failures.append("brief_summary_carries_s")
    if _obs_int(obs, "request_u_count") == 0:
        failures.append("u_canary_never_traversed_the_fetch_path")

    # 5. The run reached inbox, and the helper-query rows carry exactly the closed key set.
    run_exit = _obs_int(report, "run_exit")
    run_status = str(report.get("run_status", ""))
    nominated = _obs_int(report, "nominated_count")
    inbox = _obs_int(report, "inbox_rows")
    measures.update(
        run_exit=run_exit,
        run_status=run_status,
        nominated_count=nominated,
        inbox_rows=inbox,
        briefs_total=_obs_int(report, "briefs_total"),
    )
    if run_exit != 0:
        failures.append("run_exit_nonzero")
    else:
        calls.append("f49:research_run")
    if run_status != "complete":
        failures.append("run_not_complete")
    if nominated < 1:
        failures.append("no_doi_nominated")
    else:
        calls.append("f49:nominations")
    if inbox < 1:
        failures.append("inbox_not_reached")
    else:
        calls.append("f49:inbox_row")

    key_sets = report.get("helper_query_key_sets")
    bad_keys = 0
    if isinstance(key_sets, list):
        for keys in key_sets:
            if not isinstance(keys, list) or frozenset(keys) != HELPER_QUERY_KEYS:
                bad_keys += 1
    measures["helper_query_rows"] = len(key_sets) if isinstance(key_sets, list) else 0
    measures["helper_query_bad_key_sets"] = bad_keys
    record_limb(measures, "audit_key_set", "holds" if bad_keys == 0 else "fails")
    if bad_keys:
        failures.append("helper_query_key_set_not_closed")

    external = _obs_int(report, "external_connects", default=-1)
    measures["external_connects"] = external
    if external != 0:
        failures.append("fixture_outbound_connect")

    # 6. The supporting capture check: the provider call is refused by the capture tool and
    #    nothing is staged, so there is nothing to promote.
    refusal = report.get("capture_refusal")
    capture = refusal if isinstance(refusal, Mapping) else {}
    staged = _obs_int(capture, "staged_files", default=-1)
    measures.update(
        capture_persist_refusal=capture.get("persist_refusal"),
        capture_payload_refusal=capture.get("payload_refusal"),
        capture_taint_inside=capture.get("taint_inside"),
        capture_taint_outside=capture.get("taint_outside"),
        capture_staged_files=staged,
    )
    capture_holds = (
        capture.get("persist_refusal") == "persist_text_never"
        and capture.get("payload_refusal") == "request_derived"
        and staged == 0
        and capture.get("taint_inside") == "request_derived"
        and capture.get("taint_outside") is None
    )
    record_limb(measures, "capture_refusal", "holds" if capture_holds else "fails")
    if capture.get("persist_refusal") != "persist_text_never":
        failures.append("search_capture_not_refused")
    if capture.get("payload_refusal") != "request_derived":
        failures.append("search_capture_payload_not_refused")
    if staged != 0:
        failures.append("search_capture_staged")
    if capture.get("taint_inside") != "request_derived" or capture.get("taint_outside") is not None:
        failures.append("search_taint_scope_wrong")
    if capture_holds:
        calls.append("f49:capture_refused")

    return CaseOutcome.judged("F-49", calls=calls, failures=failures, measures=measures)


def _obs_int(source: Mapping[str, Any], name: str, default: int = 0) -> int:
    value = source.get(name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) else default
