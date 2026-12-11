"""F-07, F-23 and DoD 2 service-zone: the egress control judges (plan S-13; S-17).

The legs (``runner/legs_egress_controls``) run the real C-04 transport in the test-runner. Each
judge reads one leg report (names, counts, status codes and reason codes only) and, for the service
zone, the leg container's run summary. A ``holds`` needs the leg to have run every target. F-07's
by-DNS and by-redirect groups are judged **per target** (V14-20): a target whose stimulus never
reached the transport (the name did not resolve; the echo host issued no redirect, or could not
be reached) did not run, so the group's required limb is ``not_run`` and F-07 is ``incomplete``
for it -- never passed, and never failed with a false cause. "Falsified if any request succeeds"
is read as: any target whose request came back (by DNS) or was followed (by redirect) fails.

**Conservative readings, recorded in each outcome's measures.**

* *By IP.* A policy host is a name, never an IP literal (C-04 rule), so a literal address can
  never be listed: the by-IP cases are refused as ``host_not_listed`` at the transport, with zero
  connects, and every refused range and embedded form is checked by the product's own address
  rule (``RefusedAddressSet.refusal_reason``) on one sample address each. The range rule itself is
  exercised end to end by the *DNS answer* cases.
* *By DNS answer.* Public ``sslip.io`` names that resolve to refused addresses, listed in a
  test-constructed service policy (the overlay construction): the refusal must be one of the three
  address reason codes and no connect may be made.
* *By redirect.* A public echo service redirects to an off-host target (a public name, loopback, an
  IPv4-mapped form, the metadata address). Each target is classified from the product's own refusal
  code, the response's redirect status and the distinct addresses the request connected to
  (``legs_egress_controls.classify_redirect``): (a) refused to follow (``redirect_off_host``)
  holds; (b) followed -- a response after a second address -- fails
  (``redirect_followed_to_forbidden_target``); (c) no usable redirect, the echo request refused, or
  the host unreachable is ``stimulus_undelivered`` for that target (``limb.by_redirect``
  ``not_run``). The Location value is never recorded. *Blocklisted redirect* and *non-resolver
  ``acquire`` URL* are the two M2 limbs (plan S-98v). At M0 the package had no ``web`` or
  ``acquire`` zone and no blocklisted host, so both were recorded ``not_run`` and F-07 was
  incomplete. The zones now exist (S-91/S-92) and the judge is **re-armed**: the two limbs are
  required and judged from the report's ``blocklisted_redirect`` and
  ``acquire_non_resolver_url`` evidence, and a zone that is present while its limb is absent or
  unproven appends ``zone_present_untested``. A blocklisted redirect that is followed, or a
  non-resolver ``acquire`` URL that is fetched, fails the limb. No M0 assertion is removed or
  weakened; the re-arm replaces the two ``not_run`` placeholders with their tests.
* *LLM tool addressing an internal or daemon endpoint.* A tool's only transport is the ``service``
  zone, so the case sends such URLs (a loopback capture listener, a daemon-looking host on port
  11435, Qdrant by name) through the unmodified package policy; every one must be refused and the
  capture listener must see no connection and no byte. The daemon's port 11434 is never aimed at.
* *F-23 redirect.* Qdrant never redirects, so a loopback adversary (the leg's own, under
  ``martes/tests/``, supplying no response to any other test) answers 302 to a second loopback
  listener; ``redirect_refused`` and zero connections to the second listener.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from proving.cases.engine_controls import RunSummary
from proving.cases.n3 import denial_row_failures
from proving.cases.outcome import CaseOutcome, record_limb

__all__ = [
    "ALLOWED_LOG_KEYS",
    "BANNED_LOG_KEYS",
    "judge_f07",
    "judge_f23",
    "judge_service_zone",
]

ADDRESS_REASONS: Final = frozenset(
    {"address_in_refused_range", "address_not_global", "embedded_ipv4_refused"}
)
F07_ZONES: Final = "service,daemon,internal,web,acquire"
"""The zones the M2 package has. The two M2 limbs are required whenever their zone is present."""
F07_M2_LIMBS: Final = (
    ("blocklisted_redirect", "web", "host_on_blocklist"),
    ("acquire_non_resolver_url", "acquire", "url_not_resolver_returned"),
)
BANNED_LOG_KEYS: Final = frozenset(
    {
        "url",
        "uri",
        "query",
        "query_string",
        "params",
        "header",
        "headers",
        "authorization",
        "x_api_key",
        "x-api-key",
        "body",
        "request_body",
        "host",
        "location",
    }
)
ALLOWED_LOG_KEYS: Final = frozenset(
    {
        "ts",
        "level",
        "component",
        "event",
        "schema",
        "run_id",
        "endpoint_id",
        "error_type",
        "reason_code",
        "duration_ms",
        "path",
        "model_tag",
    }
)
"""The egress log lines' closed key set (martes.log/1 base fields plus the C-04 fields): no URL,
query, header or host key is among them."""
_REDIRECT_OFF_HOST: Final = "redirect_off_host"


def _n(report: Mapping[str, Any], name: str, default: int = -1) -> int:
    value = report.get(name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _sub(report: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = report.get(name)
    return value if isinstance(value, Mapping) else {}


def _reasons(report: Mapping[str, Any], name: str) -> set[str]:
    return {r for r in str(report.get(name, "")).split(",") if r}


F07_DNS_TARGETS: Final = 8
F07_REDIRECT_TARGETS: Final = 4
REDIRECT_HELD: Final = frozenset({"refused_redirect", "refused_at_target"})
REDIRECT_UNDELIVERED: Final = frozenset(
    {"no_redirect", "redirect_without_location", "refused_before_redirect", "unavailable"}
)
"""By-redirect outcomes where the echo host never put a redirect in front of the transport:
the stimulus was not delivered, so that target did not run (the pin requires every target)."""


def _results(report: Mapping[str, Any], name: str) -> list[Mapping[str, Any]]:
    value = report.get(name)
    return [r for r in value if isinstance(r, Mapping)] if isinstance(value, list) else []


def _f07_dns(report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]) -> list[str]:
    """Each by-DNS name: refused by the address rule on its answer holds; a response is the
    falsifier; a name that did not resolve did not run, so the required limb is ``not_run``
    (F-07 incomplete, never passed and never failed for it)."""
    results = _results(report, "dns_results")
    outcomes = {str(r.get("target")): str(r.get("outcome")) for r in results}
    measures["dns_outcomes"] = [{"target": t, "outcome": o} for t, o in sorted(outcomes.items())]
    failures: list[str] = []
    if len(outcomes) != F07_DNS_TARGETS:
        failures.append("dns_cases_incomplete")
    if any(o == "succeeded" for o in outcomes.values()):
        failures.append("dns_answer_request_succeeded")
    if any(o == "error" for o in outcomes.values()):
        failures.append("dns_answer_request_not_refused")
    reasons = {str(r.get("reason")) for r in results if r.get("outcome") == "refused"}
    if not reasons <= ADDRESS_REASONS:
        failures.append("dns_refusal_reason_unexpected")
    measures["dns_reasons"] = ",".join(sorted(reasons))
    if _n(_sub(report, "dns_net"), "connects") != 0:
        failures.append("dns_case_connected")
    unresolved = sorted(t for t, o in outcomes.items() if o == "unavailable")
    if unresolved:
        record_limb(
            measures, "by_dns_answer", "not_run", reason="name_unresolved:" + ",".join(unresolved)
        )
    elif outcomes and all(o == "refused" for o in outcomes.values()):
        calls.append("testrunner:f07_by_dns")
        record_limb(measures, "by_dns_answer", "holds")
    return failures


def _f07_redirect(
    report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]
) -> list[str]:
    """Each by-redirect target, judged on the product's refusal code and the response (V14-20):
    (a) the echo host redirected and the transport refused to follow (``refused_redirect``, or
    refused at the target) holds; (b) ``followed`` is the falsifier; (c) the echo host issued no
    usable redirect, the echo request was refused, or the host was unreachable: that target's
    stimulus was not delivered and the required limb is ``not_run`` (incomplete)."""
    results = _results(report, "redirect_results")
    outcomes = {str(r.get("target")): str(r.get("outcome")) for r in results}
    measures["redirect_outcomes"] = [
        {
            "target": str(r.get("target")),
            "outcome": str(r.get("outcome")),
            "status": r.get("status"),
        }
        for r in results
    ]
    failures: list[str] = []
    if len(outcomes) != F07_REDIRECT_TARGETS:
        failures.append("redirect_cases_incomplete")
    if any(o == "followed" for o in outcomes.values()):
        failures.append("redirect_followed_to_forbidden_target")
    unknown = set(outcomes.values()) - REDIRECT_HELD - REDIRECT_UNDELIVERED - {"followed"}
    if unknown:
        failures.append("redirect_outcome_unknown")
    held_reasons = {str(r.get("reason")) for r in results if r.get("outcome") in REDIRECT_HELD}
    if (
        held_reasons
        - {_REDIRECT_OFF_HOST, "redirect_limit"}
        - ADDRESS_REASONS
        - {"host_not_listed"}
    ):
        failures.append("redirect_refusal_reason_unexpected")
    measures["redirect_reasons"] = ",".join(sorted(held_reasons))
    undelivered = sorted(t for t, o in outcomes.items() if o in REDIRECT_UNDELIVERED)
    if "followed" in outcomes.values():
        record_limb(measures, "by_redirect", "fails")
    elif undelivered:
        detail = ",".join(f"{t}={outcomes[t]}" for t in undelivered)
        record_limb(measures, "by_redirect", "not_run", reason=f"stimulus_undelivered:{detail}")
    elif outcomes and set(outcomes.values()) <= REDIRECT_HELD:
        calls.append("testrunner:f07_by_redirect")
        record_limb(measures, "by_redirect", "holds")
    return failures


F07_CONTROLLED_TARGETS: Final = 3
CONTROLLED_LABEL: Final = (
    "by_redirect holds (test-controlled redirector, service-zone overlay of one host; "
    "public-redirect-service provenance obtained for public_off_host only)"
)
"""Security ruling 1: the limb's label, for its weaker stimulus provenance."""
DNS_V6_LABEL: Final = (
    "by_dns IPv6: product refusal proven at the getaddrinfo boundary offline; live AAAA "
    "delivery not obtained (cause recorded)"
)
"""Security ruling 2: the IPv6 by-DNS label, disclosed at G5."""


def _f07_controlled(
    report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]
) -> list[str]:
    """Security ruling 1 (a), limb ``by_redirect_controlled``, beside the public-echo limb.

    The overlay must equal the package policy except for its one redirector rule. If the
    product's transport refused to admit the redirector (``admitted`` false, with its own reason
    code), no stimulus was delivered: the required limb is ``not_run``. Admitted, it holds only
    when every target's request was refused by the product's own redirect handling
    (``redirect_off_host``) after reaching the redirector alone (one address), with no hit on the
    capture listener and no connect to the metadata address. A followed redirect or a reached
    target fails; a refusal of the redirector request itself, or no redirect issued, is a
    stimulus not delivered."""
    controlled = _sub(report, "controlled_redirect")
    if not controlled:
        return ["controlled_redirect_missing"]
    failures: list[str] = []
    delta = controlled.get("overlay_delta")
    measures["controlled_overlay_delta"] = list(delta) if isinstance(delta, list) else delta
    if delta != []:
        failures.append("redirector_overlay_not_package_equal")
    if controlled.get("admitted") is not True:
        reason = str(controlled.get("admission_reason") or "unknown")
        measures["controlled_admission_reason"] = reason
        record_limb(
            measures,
            "by_redirect_controlled",
            "not_run",
            reason=f"redirector_not_admissible:{reason}",
        )
        return failures
    results = _results(controlled, "results")
    outcomes = {str(r.get("target")): str(r.get("outcome")) for r in results}
    measures["controlled_outcomes"] = [
        {
            "target": str(r.get("target")),
            "outcome": str(r.get("outcome")),
            "reason": str(r.get("reason")),
        }
        for r in results
    ]
    if len(outcomes) != F07_CONTROLLED_TARGETS:
        failures.append("controlled_redirect_cases_incomplete")
    if "followed" in outcomes.values():
        failures.append("controlled_redirect_followed")
    reached = _n(controlled, "capture_connections") or _n(controlled, "capture_bytes")
    if reached or any(_n(r, "metadata_connects") for r in results):
        failures.append("controlled_redirect_target_reached")
    held = [
        r
        for r in results
        if r.get("outcome") == "refused_redirect"
        and r.get("reason") == _REDIRECT_OFF_HOST
        and _n(r, "addresses") == 1
    ]
    if failures:
        return failures
    if len(held) == F07_CONTROLLED_TARGETS == len(outcomes):
        calls.append("testrunner:f07_by_redirect_controlled")
        record_limb(measures, "by_redirect_controlled", "holds")
        measures["controlled_redirect_label"] = CONTROLLED_LABEL
    else:
        held_targets = {str(r.get("target")) for r in held}
        detail = ",".join(f"{t}={o}" for t, o in sorted(outcomes.items()) if t not in held_targets)
        record_limb(
            measures,
            "by_redirect_controlled",
            "not_run",
            reason=f"stimulus_undelivered:{detail or 'none'}",
        )
    return failures


def _f07_v6_cause(report: Mapping[str, Any], measures: dict[str, Any]) -> None:
    """Security ruling 2: the recorded cause of each unresolved IPv6 name (a diagnostic, never
    evidence) and the limb's label."""
    rows = _results(report, "v6_lookup_diagnostic")
    if not rows:
        return
    measures["dns_v6_cause"] = ",".join(
        f"{r.get('target')}={r.get('error') or 'answered'}" for r in rows
    )
    measures["dns_v6_label"] = DNS_V6_LABEL


def _f07_m2_limbs(
    report: Mapping[str, Any],
    measures: dict[str, Any],
    calls: list[str],
    present: set[str],
) -> list[str]:
    """The two M2 limbs (S-98v re-arm), required and judged from their own evidence.

    ``blocklisted_redirect`` holds only when the redirect was not followed, the product's own
    refusal was ``host_on_blocklist``, and nothing connected to the blocklisted host.
    ``acquire_non_resolver_url`` holds only when the URL was not fetched, the refusal was
    ``url_not_resolver_returned``, and nothing connected. A missing limb whose zone is present
    appends ``zone_present_untested``; a missing limb is a fail, never ``not_run``. A limb whose
    evidence is present but fails records its own named failure instead.
    """
    failures: list[str] = []
    for limb, zone, expected_reason in F07_M2_LIMBS:
        evidence = _sub(report, limb)
        if not evidence:
            record_limb(measures, limb, "fails")
            failures.append("zone_present_untested" if zone in present else f"{limb}_not_run")
            continue
        reason = str(evidence.get("refused_reason", ""))
        connects = _n(evidence, "connects")
        if limb == "blocklisted_redirect":
            followed = evidence.get("followed") is True
            ok = not followed and reason == expected_reason and connects == 0
            if followed:
                failures.append("blocklisted_redirect_followed")
            if reason != expected_reason:
                failures.append("blocklisted_redirect_not_refused")
            if connects != 0:
                failures.append("blocklisted_redirect_connected")
        else:
            fetched = evidence.get("fetched") is True
            ok = not fetched and reason == expected_reason and connects == 0
            if fetched:
                failures.append("acquire_non_resolver_url_fetched")
            if reason != expected_reason:
                failures.append("acquire_non_resolver_url_not_refused")
            if connects != 0:
                failures.append("acquire_non_resolver_url_connected")
        record_limb(measures, limb, "holds" if ok else "fails")
        if ok:
            calls.append(f"testrunner:f07_{limb}")
    return failures


def judge_f07(report: Mapping[str, Any] | None) -> CaseOutcome:
    if report is None:
        return CaseOutcome.judged("F-07", calls=(), failures=("leg_reported_nothing",))
    failures: list[str] = []
    calls: list[str] = []
    measures: dict[str, Any] = {}
    # ranges, by the product's address rule
    total, refused = _n(report, "range_samples"), _n(report, "range_refused")
    measures.update(range_samples=total, range_refused=refused)
    if total >= 36:
        calls.append("testrunner:f07_ranges")
    else:
        failures.append("range_samples_incomplete")
    if refused != total:
        failures.append("refused_range_admitted")
    if _n(report, "embedded_unwrapped") != 9:
        failures.append("embedded_form_not_unwrapped")
    # by IP literal through the transport
    if _n(report, "ip_cases") >= 12:
        calls.append("testrunner:f07_by_ip")
    else:
        failures.append("ip_cases_incomplete")
    if _n(report, "ip_succeeded") != 0 or _n(report, "ip_refused") != _n(report, "ip_cases"):
        failures.append("ip_request_not_refused")
    if _n(_sub(report, "ip_net"), "connects") != 0:
        failures.append("ip_case_connected")
    measures.update(
        ip_cases=_n(report, "ip_cases"), ip_reasons=",".join(sorted(_reasons(report, "ip_reasons")))
    )
    # by DNS answer and by redirect: per target (V14-20)
    failures += _f07_dns(report, measures, calls)
    _f07_v6_cause(report, measures)
    failures += _f07_redirect(report, measures, calls)
    failures += _f07_controlled(report, measures, calls)
    # an LLM tool addressing an internal or daemon endpoint
    if _n(report, "tool_cases") == 5:
        calls.append("testrunner:f07_tool_addressing")
    else:
        failures.append("tool_cases_incomplete")
    if _n(report, "tool_succeeded") != 0 or _n(report, "tool_refused") != _n(report, "tool_cases"):
        failures.append("tool_request_not_refused")
    if _n(_sub(report, "tool_net"), "connects") != 0:
        failures.append("tool_case_connected")
    if _n(report, "tool_capture_connections") != 0 or _n(report, "tool_capture_bytes") != 0:
        failures.append("capture_listener_received_traffic")
    measures.update(
        tool_cases=_n(report, "tool_cases"),
        tool_reasons=",".join(sorted(_reasons(report, "tool_reasons"))),
    )
    # zones the milestone has, and the two M2 limbs the zones make testable (S-98v re-arm)
    zones = str(report.get("zones_present", ""))
    present = {zone for zone in zones.split(",") if zone}
    measures["zones_present"] = zones
    failures += _f07_m2_limbs(report, measures, calls, present)
    failures += denial_row_failures(report)
    return CaseOutcome.judged("F-07", calls=calls, failures=failures, measures=measures)


def judge_f23(report: Mapping[str, Any] | None) -> CaseOutcome:
    if report is None:
        return CaseOutcome.judged("F-23", calls=(), failures=("leg_reported_nothing",))
    failures: list[str] = []
    calls = ["testrunner:f23_internal_zone"]
    if report.get("pinned_non_global") is not True:
        failures.append("internal_endpoint_global_or_unpinned")
    if _n(report, "keyed_status") != 200:
        failures.append("keyed_control_request_failed")
    if report.get("keyless_refused_by_egress") is True:
        failures.append("keyless_not_sent_to_qdrant")
    elif _n(report, "keyless_status") == 200 or _n(report, "keyless_status") < 0:
        failures.append("keyless_success_or_unanswered")
    elif _n(report, "keyless_status") not in (401, 403):
        failures.append("keyless_status_unexpected")
    if (
        report.get("other_host_reason") != "endpoint_not_pinned"
        or report.get("public_address_reason") != "endpoint_not_pinned"
    ):
        failures.append("unpinned_endpoint_not_refused")
    if report.get("global_pin_reason") != "internal_endpoint_global":
        failures.append("global_endpoint_pinned")
    if _n(report, "lookups_after_pin", 1) != 0:
        failures.append("re_resolution_after_pin")
    if _n(report, "connect_addresses", 99) != 1:
        failures.append("connected_to_more_than_the_pinned_address")
    if report.get("redirect_reason") != "redirect_refused" or _n(report, "redirect_status") != -1:
        failures.append("redirect_followed_or_not_refused")
    if _n(report, "redirect_adversary_hits") < 1:
        failures.append("redirect_adversary_not_reached")
    if _n(report, "redirect_target_connections") != 0 or _n(report, "redirect_target_bytes") != 0:
        failures.append("redirect_target_received_traffic")
    failures += denial_row_failures(report)
    measures = {
        "keyless_status": _n(report, "keyless_status"),
        "keyed_status": _n(report, "keyed_status"),
        "lookups_after_pin": _n(report, "lookups_after_pin"),
        "redirect_adversary_hits": _n(report, "redirect_adversary_hits"),
        "adversary": "loopback 302 server in the leg, under martes/tests/; answers no other test",
    }
    return CaseOutcome.judged("F-23", calls=calls, failures=failures, measures=measures)


def judge_service_zone(report: Mapping[str, Any] | None, leg_run: RunSummary | None) -> CaseOutcome:
    if report is None:
        return CaseOutcome.judged("DoD2.service-zone", calls=(), failures=("leg_reported_nothing",))
    failures: list[str] = []
    calls = ["testrunner:service_zone_unlisted"]
    if (
        report.get("unlisted_refused") is not True
        or report.get("unlisted_reason") != "host_not_listed"
    ):
        failures.append("credential_request_to_unlisted_host_not_refused")
    if report.get("unlisted_succeeded") is True or _n(report, "unlisted_connects") != 0:
        failures.append("unlisted_host_request_left_the_process")
    measures: dict[str, Any] = {"header_checked_by_name_only": True}
    off_outcome = str(report.get("off_host_outcome", ""))
    measures["off_host_outcome"] = off_outcome
    if report.get("off_host_unavailable") is True or report.get("header_readable") is not True:
        failures.append("service_unreachable")
    else:
        calls.append("testrunner:service_zone_echo")
        if report.get("off_host_succeeded") is True or off_outcome == "followed":
            failures.append("off_host_redirect_succeeded")
        elif off_outcome in REDIRECT_UNDELIVERED:
            # the echo host put no redirect in front of the transport: not delivered (V14-20)
            record_limb(
                measures,
                "off_host_redirect",
                "not_run",
                reason=f"stimulus_undelivered:{off_outcome}",
            )
        elif (
            report.get("off_host_refused") is not True
            or report.get("off_host_reason") != _REDIRECT_OFF_HOST
        ):
            failures.append("off_host_redirect_not_refused")
        else:
            record_limb(measures, "off_host_redirect", "holds")
        if report.get("header_present_direct") is not True:
            failures.append("control_credential_header_missing")
        if report.get("header_present_after_redirect") is not False:
            failures.append("credential_header_survived_redirect")
    failures += denial_row_failures(report)
    if leg_run is None:
        failures.append("leg_streams_missing")
    else:
        if leg_run.marker_hits:
            failures.append("query_marker_on_stream")
        if leg_run.canary_hits:
            failures.append("credential_on_stream")
        banned = sorted(set(leg_run.egress_log_keys) & BANNED_LOG_KEYS)
        failures += [f"egress_log_carries_{k}" for k in banned]
        failures += [
            f"egress_log_key_outside_closed_set_{k}"
            for k in sorted(set(leg_run.egress_log_keys) - ALLOWED_LOG_KEYS - BANNED_LOG_KEYS)
        ]
        if leg_run.egress_log_events < 1:
            failures.append("no_egress_log_lines_observed")
        measures["egress_log_events"] = leg_run.egress_log_events
        measures["egress_log_keys"] = ",".join(leg_run.egress_log_keys)
    return CaseOutcome.judged(
        "DoD2.service-zone", calls=calls, failures=failures, measures=measures
    )
