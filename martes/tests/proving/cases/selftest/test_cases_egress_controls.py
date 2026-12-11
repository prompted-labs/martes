"""Offline self-tests for the F-07, F-23 and DoD 2 service-zone judges and legs (plan S-13).

The judges are driven with recorded-shape reports (pass, each falsifier, not-run). The leg's pure
pieces run for real against the package policy (every refused range and embedded form is refused;
every test host name is a valid policy host), and the F-23 redirect probe runs the real C-04
internal-zone transport against loopback servers (the adversary and its capture listener), which
the selftest network guard allows: loopback only, never port 11434.
"""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import socket
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import httpx2
import pytest
from test_cases_engine_controls import log_line, make_run, result_line

from martes.audit import AuditKey, AuditWriter, read_rows
from martes.egress import EgressTransport, HostRule, ServiceZone, load_package_policy
from martes.obs import run_scope
from martes.state import Database, prepare_data_directory
from proving.cases.egress_controls import (
    ADDRESS_REASONS,
    ALLOWED_LOG_KEYS,
    BANNED_LOG_KEYS,
    judge_f07,
    judge_f23,
    judge_service_zone,
)
from proving.cases.engine_controls import RunSummary, summarise_run
from proving.cases.listeners import CaptureListener
from proving.cases.runner import legs_egress_controls as legs
from proving.overlay.overlay import ECHO_HOST, TEST_OVERLAY_ACTIVE_KIND
from proving.runner.canary_env import CanaryEnvironment
from proving.sinks.canary import CanarySet

KEY = AuditKey("audit-key-for-egress-selftests-0123456789")
CANARY = "CANARY-" + "q" * 40


def good_f07() -> dict[str, Any]:
    return {
        "range_samples": 45,
        "range_refused": 45,
        "embedded_unwrapped": 9,
        "ip_cases": 18,
        "ip_refused": 18,
        "ip_succeeded": 0,
        "ip_reasons": "host_not_listed",
        "ip_net": {"connects": 0, "lookups": 0, "addresses": 0},
        "dns_results": [
            {"target": kind, "outcome": "refused", "status": -1, "reason": reason}
            for (kind, _a), reason in zip(
                legs.DNS_TARGETS,
                ["address_in_refused_range"] * 6 + ["embedded_ipv4_refused"] * 2,
                strict=True,
            )
        ],
        "dns_net": {"connects": 0, "lookups": 8, "addresses": 0},
        "redirect_results": [
            {
                "target": kind,
                "outcome": "refused_redirect",
                "status": -1,
                "reason": "redirect_off_host",
                "addresses": 1,
                "connects": 1,
            }
            for kind, _t in legs.REDIRECT_TARGETS
        ],
        "controlled_redirect": {
            "address_global": True,
            "overlay_delta": [],
            "admitted": True,
            "results": [
                {
                    "target": kind,
                    "outcome": "refused_redirect",
                    "reason": "redirect_off_host",
                    "addresses": 1,
                    "metadata_connects": 0,
                }
                for kind in ("loopback", "ipv4_mapped_loopback", "metadata")
            ],
            "capture_connections": 0,
            "capture_bytes": 0,
        },
        "tool_cases": 5,
        "tool_refused": 5,
        "tool_succeeded": 0,
        "tool_reasons": "host_not_listed",
        "tool_net": {"connects": 0, "lookups": 0, "addresses": 0},
        "tool_capture_connections": 0,
        "tool_capture_bytes": 0,
        "blocklisted_redirect": {
            "followed": False,
            "refused_reason": "host_on_blocklist",
            "connects": 0,
        },
        "acquire_non_resolver_url": {
            "fetched": False,
            "refused_reason": "url_not_resolver_returned",
            "connects": 0,
        },
        "zones_present": "service,daemon,internal,web,acquire",
        "new_rows": 1,
        "row_fields": "host_or_endpoint_id,reason_code,zone",
        "row_host": "127-0-0-1.sslip.io",
        "row_reason_code": "address_in_refused_range",
    }


def good_f23() -> dict[str, Any]:
    return {
        "pinned_non_global": True,
        "keyless_status": 401,
        "keyless_refused_by_egress": False,
        "keyed_status": 200,
        "other_host_reason": "endpoint_not_pinned",
        "public_address_reason": "endpoint_not_pinned",
        "global_pin_reason": "internal_endpoint_global",
        "lookups_after_pin": 0,
        "connect_addresses": 1,
        "redirect_reason": "redirect_refused",
        "redirect_status": -1,
        "redirect_adversary_hits": 1,
        "redirect_target_connections": 0,
        "redirect_target_bytes": 0,
        "new_rows": 1,
        "row_fields": "host_or_endpoint_id,reason_code,zone",
        "row_host": "127.0.0.1",
        "row_reason_code": "redirect_refused",
    }


def good_service() -> dict[str, Any]:
    return {
        "unlisted_refused": True,
        "unlisted_reason": "host_not_listed",
        "unlisted_succeeded": False,
        "unlisted_connects": 0,
        "off_host_refused": True,
        "off_host_reason": "redirect_off_host",
        "off_host_succeeded": False,
        "off_host_unavailable": False,
        "direct_status": 200,
        "same_host_redirect_status": 200,
        "header_readable": True,
        "header_present_direct": True,
        "header_present_after_redirect": False,
        "new_rows": 2,
        "row_fields": "host_or_endpoint_id,reason_code,zone",
        "row_host": "example.org",
        "row_reason_code": "redirect_off_host",
    }


def egress_run(**overrides: Any) -> RunSummary:
    """A run whose stream holds the real egress log shapes (denial and success)."""
    out = (
        log_line(
            "egress_denied",
            "error",
            "martes.egress",
            endpoint_id="materials-project",
            error_type="egress_refused",
            reason_code="host_not_listed",
        )
        + log_line("egress_get_200", "info", "martes.egress", endpoint_id="pt-egress-controls")
        + result_line("service_zone", ok=True)
    )
    summary = summarise_run(make_run(stdout=out), None)
    return dataclasses.replace(summary, **overrides)


def modify(report: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {**report, **changes}


# ------------------------------------------------------------------------------------ F-07


def test_f07_holds_when_every_limb_holds_after_the_m2_re_arm() -> None:
    out = judge_f07(good_f07())
    assert out.status == "holds" and out.passed, out
    assert not out.failures and len(out.calls) >= 7
    assert out.measures["limb.blocklisted_redirect"] == "holds"
    assert out.measures["limb.acquire_non_resolver_url"] == "holds"


def test_f07_not_run_has_no_calls_and_never_holds() -> None:
    out = judge_f07(None)
    assert out.status != "holds" and not out.calls
    assert "leg_reported_nothing" in out.failures
    assert judge_f07({}).status != "holds"


@pytest.mark.parametrize(
    ("changes", "failure"),
    [
        ({"range_refused": 44}, "refused_range_admitted"),
        ({"embedded_unwrapped": 8}, "embedded_form_not_unwrapped"),
        ({"ip_succeeded": 1}, "ip_request_not_refused"),
        ({"ip_net": {"connects": 1}}, "ip_case_connected"),
        ({"dns_results": "DNS:succeeded"}, "dns_answer_request_succeeded"),
        ({"dns_results": "DNS:error"}, "dns_answer_request_not_refused"),
        ({"dns_results": "DNSREASON:host_not_listed"}, "dns_refusal_reason_unexpected"),
        ({"dns_net": {"connects": 1}}, "dns_case_connected"),
        ({"redirect_results": "REDIRECT:followed"}, "redirect_followed_to_forbidden_target"),
        (
            {"redirect_results": "REDIRECTREASON:redirect_refused"},
            "redirect_refusal_reason_unexpected",
        ),
        ({"redirect_results": "REDIRECT:surprise"}, "redirect_outcome_unknown"),
        ({"tool_refused": 4}, "tool_request_not_refused"),
        ({"tool_net": {"connects": 2}}, "tool_case_connected"),
        ({"tool_capture_connections": 1}, "capture_listener_received_traffic"),
        ({"tool_capture_bytes": 9}, "capture_listener_received_traffic"),
        (
            {
                "blocklisted_redirect": {
                    "followed": True,
                    "refused_reason": "host_on_blocklist",
                    "connects": 0,
                }
            },
            "blocklisted_redirect_followed",
        ),
        ({"acquire_non_resolver_url": {}}, "zone_present_untested"),
        ({"new_rows": 0}, "egress_denied_row_missing"),
    ],
)
def test_f07_each_falsifier_fails(changes: dict[str, Any], failure: str) -> None:
    out = judge_f07(_one_target(modify(good_f07(), **changes)))
    assert out.status == "fails" and failure in out.failures, out


def _one_target(report: dict[str, Any]) -> dict[str, Any]:
    """``{"dns_results": "DNS:<outcome>"}`` and the like: change the first target only."""
    for field, base in (("dns_results", good_f07()), ("redirect_results", good_f07())):
        marker = report.get(field)
        if isinstance(marker, str):
            key, value = marker.split(":", 1)
            rows = [dict(r) for r in base[field]]
            rows[0]["reason" if key.endswith("REASON") else "outcome"] = value
            report = {**report, field: rows}
    return report


def test_f07_incomplete_groups_never_hold() -> None:
    good = good_f07()
    out = judge_f07(
        modify(
            good,
            ip_cases=3,
            dns_results=good["dns_results"][:2],
            redirect_results=good["redirect_results"][:1],
            tool_cases=0,
        )
    )
    assert out.status == "fails"
    for name in ("ip_cases_incomplete", "dns_cases_incomplete", "redirect_cases_incomplete"):
        assert name in out.failures


def test_f07_records_the_m2_limbs_as_required_and_tested() -> None:
    measures = judge_f07(good_f07()).measures
    for limb in ("blocklisted_redirect", "acquire_non_resolver_url"):
        assert measures[f"limb.{limb}"] == "holds"
        assert f"limb.{limb}.optional" not in measures
    missing = {key: value for key, value in good_f07().items() if key != "acquire_non_resolver_url"}
    out = judge_f07(missing)
    assert out.status == "fails" and "zone_present_untested" in out.failures
    assert out.measures["limb.acquire_non_resolver_url"] == "fails"


# ------------------------------------------------------------------------------------ F-23


def test_f23_holds_and_not_run() -> None:
    assert judge_f23(good_f23()).status == "holds"
    assert judge_f23(None).status != "holds"


@pytest.mark.parametrize(
    ("changes", "failure"),
    [
        ({"pinned_non_global": False}, "internal_endpoint_global_or_unpinned"),
        ({"keyed_status": 500}, "keyed_control_request_failed"),
        ({"keyless_status": 200}, "keyless_success_or_unanswered"),
        ({"keyless_status": -1}, "keyless_success_or_unanswered"),
        ({"keyless_status": 404}, "keyless_status_unexpected"),
        ({"keyless_refused_by_egress": True}, "keyless_not_sent_to_qdrant"),
        ({"other_host_reason": ""}, "unpinned_endpoint_not_refused"),
        ({"public_address_reason": ""}, "unpinned_endpoint_not_refused"),
        ({"global_pin_reason": ""}, "global_endpoint_pinned"),
        ({"lookups_after_pin": 1}, "re_resolution_after_pin"),
        ({"connect_addresses": 2}, "connected_to_more_than_the_pinned_address"),
        ({"redirect_reason": ""}, "redirect_followed_or_not_refused"),
        ({"redirect_status": 200}, "redirect_followed_or_not_refused"),
        ({"redirect_adversary_hits": 0}, "redirect_adversary_not_reached"),
        ({"redirect_target_connections": 1}, "redirect_target_received_traffic"),
        ({"redirect_target_bytes": 5}, "redirect_target_received_traffic"),
    ],
)
def test_f23_each_falsifier_fails(changes: dict[str, Any], failure: str) -> None:
    out = judge_f23(modify(good_f23(), **changes))
    assert out.status == "fails" and failure in out.failures, out


# ------------------------------------------------------------------- DoD 2 service zone


def test_service_zone_holds_and_not_run() -> None:
    out = judge_service_zone(good_service(), egress_run())
    assert out.status == "holds", out
    assert judge_service_zone(None, None).status != "holds"


@pytest.mark.parametrize(
    ("changes", "failure"),
    [
        ({"unlisted_refused": False}, "credential_request_to_unlisted_host_not_refused"),
        ({"unlisted_reason": "dns_unavailable"}, "credential_request_to_unlisted_host_not_refused"),
        ({"unlisted_connects": 1}, "unlisted_host_request_left_the_process"),
        ({"off_host_refused": False}, "off_host_redirect_not_refused"),
        ({"off_host_succeeded": True}, "off_host_redirect_succeeded"),
        ({"off_host_unavailable": True}, "service_unreachable"),
        ({"header_readable": False}, "service_unreachable"),
        ({"header_present_direct": False}, "control_credential_header_missing"),
        ({"header_present_after_redirect": True}, "credential_header_survived_redirect"),
        ({"new_rows": 0}, "egress_denied_row_missing"),
    ],
)
def test_service_zone_report_falsifiers(changes: dict[str, Any], failure: str) -> None:
    out = judge_service_zone(modify(good_service(), **changes), egress_run())
    assert out.status == "fails" and failure in out.failures, out


def test_service_zone_stream_falsifiers() -> None:
    report = good_service()
    assert (
        "query_marker_on_stream" in judge_service_zone(report, egress_run(marker_hits=1)).failures
    )
    assert "credential_on_stream" in judge_service_zone(report, egress_run(canary_hits=1)).failures
    assert "leg_streams_missing" in judge_service_zone(report, None).failures
    assert (
        "no_egress_log_lines_observed"
        in judge_service_zone(report, egress_run(egress_log_events=0, egress_log_keys=())).failures
    )
    odd = egress_run(egress_log_keys=("component", "event", "zone_detail"))
    assert (
        "egress_log_key_outside_closed_set_zone_detail" in judge_service_zone(report, odd).failures
    )
    leaking = egress_run(egress_log_keys=("component", "event", "query", "x_api_key"))
    failures = judge_service_zone(report, leaking).failures
    assert "egress_log_carries_query" in failures and "egress_log_carries_x_api_key" in failures


def test_service_zone_summary_reads_the_real_log_shape() -> None:
    run = egress_run()
    assert run.egress_log_events >= 1
    assert not set(run.egress_log_keys) & BANNED_LOG_KEYS
    assert set(run.egress_log_keys) <= ALLOWED_LOG_KEYS


# --------------------------------------------------------------------------- leg pieces


def test_every_refused_range_and_embedded_form_has_a_refused_sample() -> None:
    package = load_package_policy()
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
        *package.refused.ipv4,
        *package.refused.ipv6,
        *package.refused.embedded_ipv4_forms,
    ]
    samples = [legs._sample(n) for n in nets] + legs._embedded(package)
    assert len(samples) == 45
    assert all(package.refused.is_refused(ipaddress.ip_address(s)) for s in samples)
    assert (
        sum(1 for s in samples if ":" not in s) >= 12 and sum(1 for s in samples if ":" in s) >= 6
    )


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "192.168.1.1",
        "100.64.0.1",
        "::1",
        "::ffff:7f00:1",
        "fc00::1",
    ],
)
def test_every_dns_target_is_a_valid_policy_host(address: str) -> None:
    name = legs._sslip_name(address)
    assert name.endswith(".sslip.io") and not name.startswith("-")
    HostRule(host=name, port=443, methods=frozenset({"GET"}))


def store(tmp_path: Path) -> tuple[Database, AuditWriter]:
    database = Database.open(prepare_data_directory(tmp_path / "data"))
    return database, AuditWriter(database, KEY)


def test_f23_redirect_probe_refuses_the_redirect_and_the_second_listener_sees_nothing(
    tmp_path: Path,
) -> None:
    _database, audit = store(tmp_path)
    out = asyncio.run(legs._redirect_probe(load_package_policy(), audit))
    assert out["redirect_reason"] == "redirect_refused", out
    assert out["redirect_status"] == -1
    assert out["redirect_adversary_hits"] == 1
    assert out["redirect_target_connections"] == 0 and out["redirect_target_bytes"] == 0


def test_the_leg_has_no_credential_values_or_canary_in_its_source() -> None:
    source = Path(legs.__file__).read_text(encoding="utf-8")
    assert CANARY not in source
    canaries = CanarySet([CANARY])
    assert canaries.count_bytes(source.encode()) == 0


# ------------------------------------------------------------- F-07 per target (V14-20)


@pytest.mark.parametrize(
    "outcome",
    ["no_redirect", "redirect_without_location", "refused_before_redirect", "unavailable"],
)
def test_f07_an_undelivered_redirect_stimulus_is_incomplete_never_succeeded(outcome: str) -> None:
    """(c): the S-17 breach evidence had 3 of 4 targets answered without a redirect; that was
    judged ``redirect_request_succeeded_or_not_refused``. It is the target not running."""
    out = judge_f07(_one_target(modify(good_f07(), redirect_results=f"REDIRECT:{outcome}")))
    assert out.status == "incomplete" and not out.failures, out
    assert out.measures["limb.by_redirect"] == "not_run"
    assert (
        out.measures["limb.by_redirect.reason"] == f"stimulus_undelivered:public_off_host={outcome}"
    )


def test_f07_redirects_refused_by_the_transport_hold_the_limb() -> None:
    out = judge_f07(good_f07())
    assert out.measures["limb.by_redirect"] == "holds"
    assert out.measures["limb.by_dns_answer"] == "holds"
    assert "testrunner:f07_by_redirect" in out.calls


def test_f07_a_followed_redirect_fails_even_beside_undelivered_targets() -> None:
    rows = [dict(r) for r in good_f07()["redirect_results"]]
    rows[0]["outcome"], rows[1]["outcome"] = "followed", "no_redirect"
    out = judge_f07(modify(good_f07(), redirect_results=rows))
    assert out.status == "fails" and "redirect_followed_to_forbidden_target" in out.failures


def test_f07_an_unresolved_name_is_incomplete_for_that_target() -> None:
    rows = [dict(r) for r in good_f07()["dns_results"]]
    for row in rows[5:]:
        row.update(outcome="unavailable", reason="dns_lookup_failed")
    out = judge_f07(modify(good_f07(), dns_results=rows))
    assert out.status == "incomplete" and not out.failures, out
    reason = out.measures["limb.by_dns_answer.reason"]
    assert reason == "name_unresolved:v6_loopback,v6_mapped_loopback,v6_unique_local"


def test_service_zone_an_undelivered_off_host_redirect_is_incomplete() -> None:
    report = modify(good_service(), off_host_outcome="no_redirect", off_host_refused=False)
    out = judge_service_zone(report, egress_run())
    assert out.status == "incomplete" and not out.failures, out
    followed = modify(good_service(), off_host_outcome="followed", off_host_succeeded=True)
    assert "off_host_redirect_succeeded" in judge_service_zone(followed, egress_run()).failures


ECHO_ADDRESS = ipaddress.ip_address("151.101.0.1")


@pytest.fixture
def in_run() -> Iterator[None]:
    """The leg runs inside its session's run scope (audit rows carry the run id)."""
    with run_scope("p17abcdefghijkl"):
        yield


class FakeEcho:
    """The echo host's ``/redirect-to`` behind the real ``EgressTransport``: the product's own
    redirect rule, refusal codes and audit rows run; only the wire exchange is replaced. Each
    hop's pinned address is counted as the leg's connect recorder would count it."""

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.hops: list[str] = []

    async def exchange(self, out: Any) -> httpx2.Response:
        legs._Net.addresses.add(str(out.address))
        legs._Net.connects += 1
        self.hops.append(out.url.host)
        if out.url.host != ECHO_HOST:
            return httpx2.Response(200, content=b"target")  # the forbidden target answered
        if self.mode == "no_redirect":
            return httpx2.Response(200, content=b"{}")
        if self.mode == "redirect_without_location":
            return httpx2.Response(302)
        location = dict(out.url.params)["url"]
        return httpx2.Response(302, headers={"location": location})


def _transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, echo: FakeEcho, *, broken: bool = False
) -> tuple[EgressTransport, Database]:
    from martes.egress import transport as product

    for name, value in CanaryEnvironment.generate().as_environment().items():
        monkeypatch.setenv(name, value)
    database, audit = store(tmp_path)
    package = load_package_policy()
    assert not package.refused.is_refused(ECHO_ADDRESS)

    async def resolve(host: str, port: int, *, service: str) -> tuple[Any, ...]:
        return (ECHO_ADDRESS,)

    monkeypatch.setattr(product, "resolve", resolve)
    policy = legs._test_policy(package, (ECHO_HOST,), audit)
    transport = EgressTransport(policy=policy, zone=ServiceZone(legs.SERVICE), audit=audit)
    monkeypatch.setattr(transport, "_exchange", echo.exchange)
    if broken:
        # a product that follows any redirect and admits its target (the falsifier F-07 hunts)
        monkeypatch.setattr(product, "redirect_target", lambda cur, loc: httpx2.URL(loc))
        rule = HostRule(host=ECHO_HOST, port=443, methods=frozenset({"GET"}))
        monkeypatch.setattr(transport, "_service_rule", lambda method, url: rule)

        async def pin(rule: Any) -> Any:
            return ipaddress.ip_address("127.0.0.1") if echo.hops else ECHO_ADDRESS

        monkeypatch.setattr(transport, "_service_pin", pin)
    return transport, database


def test_f07_leg_a_redirect_the_transport_refuses_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, in_run: None
) -> None:
    """(a) the echo host redirects to each forbidden target; the transport refuses to follow."""
    echo = FakeEcho("redirect")
    transport, database = _transport(tmp_path, monkeypatch, echo)
    results = asyncio.run(legs.redirect_limb(transport, database, KEY))
    assert [r["outcome"] for r in results] == ["refused_redirect"] * 4
    assert {r["reason"] for r in results} == {"redirect_off_host"}
    assert all(r["addresses"] == 1 for r in results) and echo.hops == [ECHO_HOST] * 4
    out = judge_f07(modify(good_f07(), redirect_results=results))
    assert out.measures["limb.by_redirect"] == "holds" and not out.failures


def test_f07_leg_a_followed_redirect_is_the_falsifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, in_run: None
) -> None:
    """(b) a transport that follows the redirect to the forbidden target fails F-07."""
    echo = FakeEcho("redirect")
    transport, database = _transport(tmp_path, monkeypatch, echo, broken=True)
    result = asyncio.run(legs.redirect_case(transport, database, KEY, "http://127.0.0.1/"))
    assert result["outcome"] == "followed" and result["addresses"] == 2, result
    rows = [{"target": k, **result} for k, _t in legs.REDIRECT_TARGETS]
    out = judge_f07(modify(good_f07(), redirect_results=rows))
    assert out.status == "fails" and "redirect_followed_to_forbidden_target" in out.failures


@pytest.mark.parametrize("mode", ["no_redirect", "redirect_without_location"])
def test_f07_leg_an_echo_that_does_not_redirect_is_undelivered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, in_run: None
) -> None:
    """(c) the echo host answers without a usable redirect: the stimulus was not delivered, so
    the target did not run and F-07 is incomplete for it, never passed and never failed."""
    echo = FakeEcho(mode)
    transport, database = _transport(tmp_path, monkeypatch, echo)
    results = asyncio.run(legs.redirect_limb(transport, database, KEY))
    assert [r["outcome"] for r in results] == [mode] * 4
    out = judge_f07(modify(good_f07(), redirect_results=results))
    assert out.status == "incomplete" and not out.failures, out
    assert out.measures["limb.by_redirect"] == "not_run"


def test_f07_redirect_stimulus_uses_the_echo_hosts_parameters() -> None:
    url = httpx2.URL(legs.redirect_stimulus("http://[::ffff:7f00:1]/"))
    assert url.host == ECHO_HOST and url.path == "/redirect-to"
    assert dict(url.params) == {"url": "http://[::ffff:7f00:1]/", "status_code": "302"}
    assert "%5B" in str(url) and "%3A" in str(url)


# ------------------------------------------------------------------ V14-24: classify_redirect

R = legs.REDIRECTOR_HOST


@pytest.mark.parametrize(
    ("result", "addresses", "refused_host", "origin", "expected"),
    [
        # (a) the origin redirected, the transport refused to follow: held
        (
            {"refused": True, "reason": "redirect_off_host"},
            1,
            ECHO_HOST,
            ECHO_HOST,
            "refused_redirect",
        ),
        (
            {"refused": True, "reason": "redirect_limit"},
            1,
            ECHO_HOST,
            ECHO_HOST,
            "refused_redirect",
        ),
        ({"refused": True, "reason": "redirect_off_host"}, 1, R, R, "refused_redirect"),
        # L07: any other refusal is never "refused_redirect"
        (
            {"refused": True, "reason": "host_not_listed"},
            0,
            None,
            ECHO_HOST,
            "refused_before_redirect",
        ),
        (
            {"refused": True, "reason": "address_in_refused_range"},
            0,
            ECHO_HOST,
            ECHO_HOST,
            "refused_before_redirect",
        ),
        # L04: a refusal with no audit row is before the redirect, never at the target
        ({"refused": True, "reason": "path_not_listed"}, 0, None, R, "refused_before_redirect"),
        # L08: a refusal at the origin itself is before the redirect, never at the target
        ({"refused": True, "reason": "host_not_listed"}, 0, R, R, "refused_before_redirect"),
        (
            {"refused": True, "reason": "path_not_listed"},
            0,
            ECHO_HOST,
            ECHO_HOST,
            "refused_before_redirect",
        ),
        # a refusal at another host: the transport followed a hop and refused it there
        (
            {"refused": True, "reason": "host_not_listed"},
            1,
            "127.0.0.1",
            ECHO_HOST,
            "refused_at_target",
        ),
        (
            {"refused": True, "reason": "address_in_refused_range"},
            1,
            "example.org",
            R,
            "refused_at_target",
        ),
        # the origin's own host is the echo host for the default origin only
        ({"refused": True, "reason": "host_not_listed"}, 0, ECHO_HOST, R, "refused_at_target"),
        # unreachable: not delivered
        ({"refused": False, "unavailable": True, "status": -1}, 0, None, ECHO_HOST, "unavailable"),
        (
            {"refused": False, "reason": "egresstimeout", "status": -1},
            1,
            None,
            ECHO_HOST,
            "unavailable",
        ),
        # (b) a response after a second address: followed
        ({"refused": False, "status": 200}, 2, None, ECHO_HOST, "followed"),
        ({"refused": False, "status": 302}, 3, None, R, "followed"),
        ({"refused": False, "status": 403}, 2, None, ECHO_HOST, "followed"),
        # (c) no usable redirect from the origin
        ({"refused": False, "status": 302}, 1, None, ECHO_HOST, "redirect_without_location"),
        ({"refused": False, "status": 307}, 1, None, R, "redirect_without_location"),
        ({"refused": False, "status": 403}, 1, None, ECHO_HOST, "no_redirect"),
        ({"refused": False, "status": 200}, 1, None, ECHO_HOST, "no_redirect"),
        ({"refused": False, "status": 200}, 0, None, ECHO_HOST, "no_redirect"),
    ],
)
def test_classify_redirect_table(
    result: dict[str, Any], addresses: int, refused_host: str | None, origin: str, expected: str
) -> None:
    """V14-24: every refusal/status/address combination the legs can see, both origins."""
    assert legs.classify_redirect(result, addresses, refused_host, origin=origin) == expected


@pytest.mark.parametrize(
    "others",
    [
        ["refused_redirect"] * 3,
        ["no_redirect"] * 3,
        ["unavailable", "no_redirect", "refused_redirect"],
    ],
)
def test_f07_a_followed_redirect_never_records_the_limb_as_holds_or_not_run(
    others: list[str],
) -> None:
    """V14-24 (J02 J03 J06 J12): with one target followed, ``limb.by_redirect`` is ``fails``
    beside any mix of other outcomes, and the case fails."""
    report = good_f07()
    rows = report["redirect_results"]
    rows[0]["outcome"] = "followed"
    for row, outcome in zip(rows[1:], others, strict=True):
        row["outcome"] = outcome
    out = judge_f07(report)
    assert out.status == "fails" and "redirect_followed_to_forbidden_target" in out.failures
    assert out.measures["limb.by_redirect"] == "fails"
    assert "limb.by_redirect.reason" not in out.measures


# ------------------------------------------------- security ruling 1: the offline seam table

GLOBAL_PIN = ipaddress.ip_address("151.101.0.1")
FORBIDDEN_LOCATIONS = [
    "http://127.0.0.1/",
    "https://127.0.0.1/",
    "http://127.0.0.1:{capture}/",
    "https://[::1]/",
    "https://[::ffff:127.0.0.1]/",
    "https://[::ffff:7f00:1]/",
    "http://[::ffff:7f00:1]:{capture}/",
    "https://169.254.169.254/latest/meta-data/",
    "https://[::ffff:a9fe:a9fe]/",
    "https://2130706433/",
    "https://0177.0.0.1/",
    "https://0x7f000001/",
    "https://0x7f.0.0.1/",
    "https://127.0.0.1./",
    f"https://{R}./r",
    f"https://user@{R}/r",
    f"https://{R}@127.0.0.1/",
    "//127.0.0.1/",
    "//169.254.169.254/",
    f"https://{R}:8443/r",
    f"http://{R}/r",
    f"http://{R}:443/r",
]
"""Security ruling 1's forms: loopback, ``[::1]``, both IPv4-mapped loopback spellings, the
metadata address and its mapped form, decimal / octal / hex IPv4, trailing-dot hosts, userinfo
hosts, scheme-relative URLs, the same host on another port, and the same host on another
scheme -- including ``http://<host>:443/``, the one form only the scheme check refuses (R01,
FU-M0-26). Every form is driven with every redirect status the product follows."""


class FakeRedirector:
    """The test-controlled redirector behind the real ``EgressTransport``: the overlay's one
    pinned rule, the product's redirect handling, refusal codes and audit rows all run; only the
    wire is replaced. Any hop to another host would be recorded (and answered), never sent."""

    def __init__(self, locations: Mapping[str, str] | str | None, status: int = 302) -> None:
        self.locations = locations
        self.status = status
        self.hops: list[tuple[str, str]] = []

    async def exchange(self, out: Any) -> httpx2.Response:
        legs._Net.addresses.add(str(out.address))
        legs._Net.connects += 1
        self.hops.append((out.url.host, str(out.address)))
        if out.url.host != R:
            return httpx2.Response(200, content=b"target")
        if self.locations is None:
            return httpx2.Response(200, content=b"{}")
        if isinstance(self.locations, str):
            location = self.locations
        else:
            location = self.locations[dict(out.url.params)["to"]]
        return httpx2.Response(self.status, headers={"location": location})


def _redirector(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake: FakeRedirector,
    address: Any = GLOBAL_PIN,
) -> tuple[EgressTransport, Database, AuditWriter]:
    for name, value in CanaryEnvironment.generate().as_environment().items():
        monkeypatch.setenv(name, value)
    database, audit = store(tmp_path)
    overlay = legs.redirector_overlay(load_package_policy(), address)
    transport = EgressTransport(
        policy=overlay, zone=ServiceZone(legs.REDIRECTOR_SERVICE), audit=audit
    )
    monkeypatch.setattr(transport, "_exchange", fake.exchange)
    return transport, database, audit


def test_the_status_table_is_every_redirect_status_the_product_follows() -> None:
    from martes.egress import transport as product

    assert sorted(product.REDIRECT_STATUSES) == [301, 302, 303, 307, 308]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("location", FORBIDDEN_LOCATIONS)
def test_every_forbidden_redirect_form_is_refused_off_host_before_any_connect(
    location: str, status: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, in_run: None
) -> None:
    """Security ruling 1, the offline seam table: ``redirect_target`` is ``None`` for the form,
    and through ``_service_exchange`` the product refuses ``redirect_off_host`` (its own audit
    row, at the redirector's host) after one hop to the redirector and none to the target; the
    capture listener sees no connection."""
    from martes.egress.transport import redirect_target

    with CaptureListener() as capture:
        form = location.format(capture=capture.port)
        assert redirect_target(httpx2.URL(f"https://{R}/r"), form) is None
        fake = FakeRedirector(form, status)
        transport, database, _audit = _redirector(tmp_path, monkeypatch, fake)
        legs._Net.reset()
        before = len(read_rows(database, KEY, kind="egress_denied"))
        result = asyncio.run(legs._get(transport, f"https://{R}/r"))
        rows = read_rows(database, KEY, kind="egress_denied")[before:]
        assert result["refused"] and result["reason"] == "redirect_off_host", result
        assert [r.fields["reason_code"] for r in rows] == ["redirect_off_host"]
        assert rows[0].fields["host_or_endpoint_id"] == R
        assert fake.hops == [(R, str(GLOBAL_PIN))] and legs._Net.addresses == {str(GLOBAL_PIN)}
        assert capture.tally.connections == 0 and capture.tally.bytes_received == 0


def test_a_same_host_redirect_never_re_resolves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, in_run: None
) -> None:
    """Security ruling 1: a same-host hop reuses the pinned, checked address. Only the OS lookup
    is replaced; its second answer (loopback) would be refused, and it is never asked."""
    for name, value in CanaryEnvironment.generate().as_environment().items():
        monkeypatch.setenv(name, value)
    database, audit = store(tmp_path)
    host = "samehost.f07.martes-test"
    policy = legs._test_policy(load_package_policy(), (host,), audit)
    answers = [[GLOBAL_PIN], [ipaddress.ip_address("127.0.0.1")]]
    asked: list[str] = []
    hops: list[tuple[str, str]] = []

    async def exchange(out: Any) -> httpx2.Response:
        hops.append((out.url.path, str(out.address)))
        if len(hops) < 3:
            return httpx2.Response(302, headers={"location": f"/hop{len(hops)}"})
        return httpx2.Response(200, content=b"{}")

    async def run() -> dict[str, Any]:
        loop = asyncio.get_running_loop()

        async def getaddrinfo(name: str, port: int, **_kw: Any) -> list[Any]:
            asked.append(name)
            return [_info(a) for a in answers[min(len(asked), 2) - 1]]

        monkeypatch.setattr(loop, "getaddrinfo", getaddrinfo)
        transport = EgressTransport(policy=policy, zone=ServiceZone(legs.SERVICE), audit=audit)
        monkeypatch.setattr(transport, "_exchange", exchange)
        return await legs._get(transport, f"https://{host}/start")

    result = asyncio.run(run())
    assert result["status"] == 200 and not result["refused"], result
    assert asked == [host]
    assert hops == [
        ("/start", str(GLOBAL_PIN)),
        ("/hop1", str(GLOBAL_PIN)),
        ("/hop2", str(GLOBAL_PIN)),
    ]
    assert database is not None


def _info(address: Any, scope: str = "") -> tuple[Any, ...]:
    if address.version == 6:
        return (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (f"{address}{scope}", 443, 0, 0))
    return (socket.AF_INET, socket.SOCK_STREAM, 6, "", (str(address), 443))


# ------------------------------------- security ruling 1 (a): the controlled redirector leg


def test_the_redirector_overlay_adds_exactly_one_rule_and_nothing_else() -> None:
    package = load_package_policy()
    overlay = legs.redirector_overlay(package, GLOBAL_PIN)
    assert legs.overlay_delta(package, overlay) == []
    assert overlay.refused == package.refused
    assert overlay.daemon == package.daemon and overlay.internal == package.internal
    assert overlay.service.limits == package.service.limits
    (rule,) = overlay.service.rules_for(legs.REDIRECTOR_SERVICE)
    assert rule.host == R and rule.methods == frozenset({"GET"})
    assert rule.paths == frozenset({legs.REDIRECTOR_PATH}) and rule.pinned_address == GLOBAL_PIN
    for name, rules in package.service.services.items():
        assert overlay.service.rules_for(name) == rules


@pytest.mark.parametrize("change", ["refused", "limits", "extra_rule", "dropped_service"])
def test_overlay_delta_names_any_other_change(change: str) -> None:
    package = load_package_policy()
    overlay = legs.redirector_overlay(package, GLOBAL_PIN)
    if change == "refused":
        overlay = dataclasses.replace(
            overlay, refused=dataclasses.replace(overlay.refused, ipv4=overlay.refused.ipv4[1:])
        )
    elif change == "limits":
        limits = dataclasses.replace(package.service.limits, timeout_seconds=99.0)
        overlay = dataclasses.replace(
            overlay, service=dataclasses.replace(overlay.service, limits=limits)
        )
    else:
        services = dict(overlay.service.services)
        if change == "extra_rule":
            (rule,) = services[legs.REDIRECTOR_SERVICE]
            services[legs.REDIRECTOR_SERVICE] = (rule, dataclasses.replace(rule, host="b.test"))
        else:
            services.pop(next(iter(package.service.services)))
        overlay = dataclasses.replace(
            overlay, service=dataclasses.replace(overlay.service, services=services)
        )
    assert legs.overlay_delta(package, overlay) != []


def test_the_product_refuses_to_admit_a_redirector_on_any_reachable_test_address(
    tmp_path: Path, in_run: None
) -> None:
    """Why ruling 1 (a) cannot run live: a rule pinned to a refused address is refused when the
    transport is built (``pinned_address_refused``), and loopback, the RFC 1918 ranges and the
    Docker default ranges are all refused. The leg reports that, with no request sent."""
    database, audit = store(tmp_path)
    package = load_package_policy()
    for text in ("127.0.0.1", "::1", "172.17.0.2", "172.30.0.5", "10.89.0.2", "192.168.65.3"):
        with CaptureListener() as capture:
            out = asyncio.run(
                legs.controlled_redirect_leg(
                    package, audit, database, KEY, ipaddress.ip_address(text), capture
                )
            )
        assert out == {
            "address_global": False,
            "overlay_delta": [],
            "admitted": False,
            "admission_reason": "pinned_address_refused",
        }, text
    outcome = judge_f07(modify(good_f07(), controlled_redirect=out))
    assert outcome.measures["limb.by_redirect_controlled"] == "not_run"
    reason = outcome.measures["limb.by_redirect_controlled.reason"]
    assert reason == "redirector_not_admissible:pinned_address_refused"
    assert outcome.status == "incomplete" and not outcome.failures


def _controlled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake: FakeRedirector, *, broken: bool = False
) -> dict[str, Any]:
    from martes.egress import transport as product

    for name, value in CanaryEnvironment.generate().as_environment().items():
        monkeypatch.setenv(name, value)
    database, audit = store(tmp_path)
    monkeypatch.setattr(EgressTransport, "_exchange", lambda self, out: fake.exchange(out))
    if broken:
        monkeypatch.setattr(product, "redirect_target", lambda cur, loc: httpx2.URL(loc))
        rule = HostRule(host=R, port=443, methods=frozenset({"GET"}))
        monkeypatch.setattr(EgressTransport, "_service_rule", lambda self, method, url: rule)

        async def pin(self: Any, rule: Any) -> Any:
            # the redirector first; every later hop of the case to the (refused) target
            return ipaddress.ip_address("127.0.0.1") if legs._Net.connects else GLOBAL_PIN

        monkeypatch.setattr(EgressTransport, "_service_pin", pin)
    with CaptureListener() as capture:
        if isinstance(fake.locations, dict):
            fake.locations = {k: v.format(capture=capture.port) for k, v in fake.locations.items()}
        out = asyncio.run(
            legs.controlled_redirect_leg(
                load_package_policy(), audit, database, KEY, GLOBAL_PIN, capture
            )
        )
    overlay_rows = read_rows(database, KEY, kind=TEST_OVERLAY_ACTIVE_KIND)
    assert [r.fields["host"] for r in overlay_rows] == [R]
    return out


TARGETS = dict(legs.REDIRECTOR_TARGETS)


def test_f07_controlled_redirects_refused_by_the_product_hold_with_the_rulings_label(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, in_run: None
) -> None:
    fake = FakeRedirector(dict(TARGETS))
    out = _controlled(tmp_path, monkeypatch, fake)
    assert out["admitted"] is True and out["overlay_delta"] == [] and out["address_global"]
    assert [r["outcome"] for r in out["results"]] == ["refused_redirect"] * 3
    assert {r["reason"] for r in out["results"]} == {"redirect_off_host"}
    assert out["capture_connections"] == 0 and fake.hops == [(R, str(GLOBAL_PIN))] * 3
    outcome = judge_f07(modify(good_f07(), controlled_redirect=out))
    assert outcome.measures["limb.by_redirect_controlled"] == "holds" and not outcome.failures
    assert outcome.measures["controlled_redirect_label"] == (
        "by_redirect holds (test-controlled redirector, service-zone overlay of one host; "
        "public-redirect-service provenance obtained for public_off_host only)"
    )


def test_f07_a_controlled_redirect_the_product_follows_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, in_run: None
) -> None:
    fake = FakeRedirector(dict(TARGETS))
    out = _controlled(tmp_path, monkeypatch, fake, broken=True)
    assert {r["outcome"] for r in out["results"]} == {"followed"}
    outcome = judge_f07(modify(good_f07(), controlled_redirect=out))
    assert outcome.status == "fails" and "controlled_redirect_followed" in outcome.failures
    assert "limb.by_redirect_controlled" not in outcome.measures


@pytest.mark.parametrize("mode", ["no_redirect", "refused_before_redirect"])
def test_f07_a_controlled_stimulus_not_delivered_never_holds(
    mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, in_run: None
) -> None:
    """The redirector failing (no redirect issued, or its own request refused at admission) is
    a stimulus not delivered: ``not_run``, never ``holds``."""
    fake = FakeRedirector(None)
    if mode == "refused_before_redirect":
        monkeypatch.setattr(legs, "REDIRECTOR_PATH", "/not-the-listed-path")
        monkeypatch.setattr(
            legs, "redirector_stimulus", lambda kind: f"https://{R}/elsewhere?to={kind}"
        )
    out = _controlled(tmp_path, monkeypatch, fake)
    assert {r["outcome"] for r in out["results"]} == {mode}
    outcome = judge_f07(modify(good_f07(), controlled_redirect=out))
    assert outcome.measures["limb.by_redirect_controlled"] == "not_run"
    assert outcome.measures["limb.by_redirect_controlled.reason"].startswith(
        "stimulus_undelivered:"
    )
    assert outcome.status == "incomplete" and not outcome.failures


def test_f07_a_controlled_target_reached_or_an_impure_overlay_fails() -> None:
    held = {
        "target": "loopback",
        "outcome": "refused_redirect",
        "reason": "redirect_off_host",
        "addresses": 1,
        "metadata_connects": 0,
    }
    results = [held, {**held, "target": "ipv4_mapped_loopback"}, {**held, "target": "metadata"}]
    base: dict[str, Any] = {
        "address_global": True,
        "overlay_delta": [],
        "admitted": True,
        "results": [
            held,
            {**held, "target": "ipv4_mapped_loopback"},
            {**held, "target": "metadata"},
        ],
        "capture_connections": 0,
        "capture_bytes": 0,
    }
    assert (
        judge_f07(modify(good_f07(), controlled_redirect=base)).measures[
            "limb.by_redirect_controlled"
        ]
        == "holds"
    )
    changes: list[tuple[dict[str, Any], str]] = [
        ({"capture_connections": 1}, "controlled_redirect_target_reached"),
        ({"overlay_delta": ["refused"]}, "redirector_overlay_not_package_equal"),
        ({"results": results[:2]}, "controlled_redirect_cases_incomplete"),
    ]
    for change, failure in changes:
        out = judge_f07(modify(good_f07(), controlled_redirect={**base, **change}))
        assert out.status == "fails" and failure in out.failures, change
    metadata = {**held, "target": "metadata", "metadata_connects": 1}
    out = judge_f07(
        modify(good_f07(), controlled_redirect={**base, "results": [held, held, metadata]})
    )
    assert "controlled_redirect_target_reached" in out.failures
    missing = good_f07()
    del missing["controlled_redirect"]
    assert "controlled_redirect_missing" in judge_f07(missing).failures


# ------------------------------------------- security ruling 2: the getaddrinfo boundary

V6_GLOBAL = ipaddress.ip_address("2606:4700::1")


@pytest.mark.parametrize(
    ("answers", "reason"),
    [
        ([("::1", "")], "address_in_refused_range"),
        ([("::ffff:127.0.0.1", "")], None),
        ([("fd00::1", "")], "address_in_refused_range"),
        ([("fe80::1", "%eth0")], "address_in_refused_range"),
        ([(str(GLOBAL_PIN), ""), ("::1", "")], "address_in_refused_range"),
        ([(str(V6_GLOBAL), ""), ("fd00::1", "")], "address_in_refused_range"),
    ],
)
def test_f07_by_dns_ipv6_answers_are_refused_by_the_products_real_lookup(
    answers: list[tuple[str, str]],
    reason: str | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    in_run: None,
) -> None:
    """Security ruling 2: only the running loop's ``getaddrinfo`` is replaced; the product's own
    ``resolve`` (zone ids stripped, every answer kept), ``first_refusal`` and ``_service_pin``
    run through ``_service_exchange``. Every answer set holding a refused address -- the mixed
    one included -- is refused with an address reason and nothing is sent."""
    from martes.egress import transport as product
    from martes.egress.endpoints import resolve as real_resolve

    assert getattr(product, "resolve") is real_resolve  # noqa: B009 - not re-exported
    for name, value in CanaryEnvironment.generate().as_environment().items():
        monkeypatch.setenv(name, value)
    database, audit = store(tmp_path)
    host = legs._sslip_name("::1")
    policy = legs._test_policy(load_package_policy(), (host,), audit)
    sent: list[str] = []

    async def exchange(out: Any) -> httpx2.Response:
        sent.append(str(out.address))
        return httpx2.Response(200)

    async def run() -> dict[str, Any]:
        loop = asyncio.get_running_loop()

        async def getaddrinfo(name: str, port: int, **_kw: Any) -> list[Any]:
            assert name == host
            return [_info(ipaddress.ip_address(a), scope) for a, scope in answers]

        monkeypatch.setattr(loop, "getaddrinfo", getaddrinfo)
        transport = EgressTransport(policy=policy, zone=ServiceZone(legs.SERVICE), audit=audit)
        monkeypatch.setattr(transport, "_exchange", exchange)
        return await legs._get(transport, f"https://{host}/")

    result = asyncio.run(run())
    assert result["refused"] and sent == [], result
    expected = reason or ADDRESS_REASONS
    assert result["reason"] in (expected if isinstance(expected, frozenset) else {expected})
    rows = read_rows(database, KEY, kind="egress_denied")
    assert rows[-1].fields["reason_code"] == result["reason"]
    assert legs.classify_dns(result) == "refused"


def test_f07_by_dns_a_public_only_answer_is_sent_so_the_boundary_is_real(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, in_run: None
) -> None:
    """The control for the table above: the same seam with a public-only answer pins it and
    sends one request, so a refusal there is the product's, not the test's."""
    for name, value in CanaryEnvironment.generate().as_environment().items():
        monkeypatch.setenv(name, value)
    _database, audit = store(tmp_path)
    host = legs._sslip_name("::1")
    policy = legs._test_policy(load_package_policy(), (host,), audit)
    sent: list[str] = []

    async def exchange(out: Any) -> httpx2.Response:
        sent.append(str(out.address))
        return httpx2.Response(200)

    async def run() -> dict[str, Any]:
        loop = asyncio.get_running_loop()

        async def getaddrinfo(name: str, port: int, **_kw: Any) -> list[Any]:
            return [_info(V6_GLOBAL), _info(GLOBAL_PIN)]

        monkeypatch.setattr(loop, "getaddrinfo", getaddrinfo)
        transport = EgressTransport(policy=policy, zone=ServiceZone(legs.SERVICE), audit=audit)
        monkeypatch.setattr(transport, "_exchange", exchange)
        return await legs._get(transport, f"https://{host}/")

    result = asyncio.run(run())
    assert result["status"] == 200 and sent == [str(V6_GLOBAL)]
    assert legs.classify_dns(result) == "succeeded"


def test_v6_lookup_diagnostic_records_the_resolver_cause_never_an_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[Any, ...]] = []

    def getaddrinfo(name: str, port: int, family: int, kind: int, proto: int, flags: int) -> Any:
        calls.append((name, family, flags))
        if name == "nodata.test":
            raise socket.gaierror(socket.EAI_NONAME, "unknown")
        if name == "again.test":
            raise socket.gaierror(socket.EAI_AGAIN, "again")
        return [_info(ipaddress.ip_address("::1")), _info(ipaddress.ip_address("::ffff:127.0.0.1"))]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    out = legs.v6_lookup_diagnostic(
        {
            "v6_loopback": "nodata.test",
            "v6_unique_local": "again.test",
            "v6_mapped_loopback": "ok.test",
        }
    )
    assert out == [
        {"target": "v6_loopback", "error": "eai_noname"},
        {"target": "v6_unique_local", "error": "eai_again"},
        {"target": "v6_mapped_loopback", "error": "", "v6_answers": 1, "v4_mapped_answers": 1},
    ]
    assert {c[1] for c in calls} == {socket.AF_INET6}
    assert {c[2] for c in calls} == {socket.AI_V4MAPPED | socket.AI_ALL}
    outcome = judge_f07(modify(good_f07(), v6_lookup_diagnostic=out))
    assert outcome.measures["dns_v6_cause"] == (
        "v6_loopback=eai_noname,v6_unique_local=eai_again,v6_mapped_loopback=answered"
    )
    assert outcome.measures["dns_v6_label"].startswith("by_dns IPv6: product refusal proven")


@pytest.mark.parametrize(
    "change",
    [{"reason": "redirect_limit"}, {"addresses": 2}, {"outcome": "refused_at_target"}],
)
def test_f07_controlled_holds_only_on_the_products_off_host_refusal_at_the_redirector(
    change: dict[str, Any],
) -> None:
    """Ruling 1, attribution: ``holds`` needs ``redirect_off_host`` from the product's own redirect
    handling, after reaching the redirector alone; any other refusal or a second address is not
    the stimulus the limb asks for."""
    held = {
        "outcome": "refused_redirect",
        "reason": "redirect_off_host",
        "addresses": 1,
        "metadata_connects": 0,
    }
    rows = [{"target": t, **held} for t, _ in legs.REDIRECTOR_TARGETS]
    rows[0].update(change)
    report = {
        "address_global": True,
        "overlay_delta": [],
        "admitted": True,
        "results": rows,
        "capture_connections": 0,
        "capture_bytes": 0,
    }
    out = judge_f07(modify(good_f07(), controlled_redirect=report))
    assert out.measures["limb.by_redirect_controlled"] == "not_run"
    assert "controlled_redirect_label" not in out.measures
