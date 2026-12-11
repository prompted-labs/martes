"""Per-host rate limits, and C-04's log lines (``martes.log/1``; no query, no header)."""

from __future__ import annotations

import asyncio
import json
import logging

import pytest
from egress_support import CaptureListener

from martes.audit import AuditWriter
from martes.egress import (
    DaemonZone,
    DependencyRateLimited,
    DependencyUnavailable,
    EgressPolicy,
    EgressRefused,
    EgressTransport,
    ServiceZone,
    egress_client,
    pin_daemon_endpoint,
)
from martes.egress.ratelimit import HostRateLimiter
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import validate_log_record


class ManualClock:
    """A clock the test advances by hand; ``sleep`` advances it instead of waiting."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def test_the_window_admits_per_minute_then_waits_for_the_oldest_slot() -> None:
    clock = ManualClock()
    limiter = HostRateLimiter(
        3, service="s", max_wait_seconds=120.0, clock=clock, sleep=clock.sleep
    )

    async def main() -> None:
        for _ in range(3):
            await limiter.acquire("a.example.org")
            clock.now += 1.0
        await limiter.acquire("b.example.org")  # other hosts have their own window
        assert clock.slept == []
        await limiter.acquire("a.example.org")
        assert clock.slept == [pytest.approx(57.0)]

    asyncio.run(main())


def test_a_wait_past_the_time_cap_is_refused_rather_than_slept() -> None:
    clock = ManualClock()
    limiter = HostRateLimiter(1, service="s", max_wait_seconds=5.0, clock=clock, sleep=clock.sleep)

    async def main() -> None:
        await limiter.acquire("a.example.org")
        with pytest.raises(DependencyRateLimited) as caught:
            await limiter.acquire("a.example.org")
        assert caught.value.service == "s"
        assert clock.slept == []

    asyncio.run(main())


def _lines(caplog: pytest.LogCaptureFixture) -> list[dict[str, object]]:
    out = []
    for record in caplog.records:
        if not record.name.startswith("martes.egress"):
            continue
        line = MartesFormatter().format(record)
        parsed = json.loads(line)
        assert validate_log_record(parsed) == [], parsed
        assert parsed["event"] == record.getMessage(), "replaced by the fallback line"
        assert "?" not in line and "secret-query" not in line
        assert "authorization" not in line.lower() and "k1" not in line
        out.append(parsed)
    return out


def test_log_lines_validate_and_carry_no_query_or_header(
    policy: EgressPolicy,
    audit: AuditWriter,
    run: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def main() -> None:
        async with CaptureListener() as listener:
            endpoint = await pin_daemon_endpoint(
                f"http://127.0.0.1:{listener.port}", profile="bare_host", refused=policy.refused
            )
            daemon = EgressTransport(policy=policy, zone=DaemonZone(endpoint, {}), audit=audit)
            service = EgressTransport(
                policy=policy, zone=ServiceZone("materials-project"), audit=audit
            )
            headers = {"Authorization": "Bearer k1"}
            async with egress_client(daemon) as client:
                with pytest.raises(EgressRefused):
                    await client.get(endpoint.origin + "/api/tags?q=secret-query", headers=headers)
                with pytest.raises(EgressRefused):
                    await client.post(endpoint.origin + "/api/pull", headers=headers)
                with pytest.raises(DependencyUnavailable):
                    await client.get(endpoint.origin + "/api/tags", headers=headers)
            async with egress_client(service) as client:
                with pytest.raises(EgressRefused):
                    await client.get(
                        "http://api.materialsproject.org/x?q=secret-query",
                        headers={"x-api-key": "k1"},
                    )

    with caplog.at_level(logging.DEBUG, logger="martes.egress"):
        asyncio.run(main())
    lines = _lines(caplog)
    denied = [line for line in lines if line["event"] == "egress_denied"]
    assert [d["reason_code"] for d in denied] == [
        "query_not_allowed",
        "path_not_bound",
        "scheme_not_allowed",
    ]
    assert all(d["level"] == "error" and d["error_type"] for d in denied)
    assert denied[0]["path"] == "/api/tags" and denied[1]["path"] == "/api/pull"
    assert "path" not in denied[2]  # service-zone lines carry the endpoint id, not the path
    assert denied[0]["endpoint_id"] == "daemon"
    assert denied[2]["endpoint_id"] == "materials-project"
    assert all(line["run_id"] == run for line in lines)
    unavailable = [line for line in lines if line["event"] == "egress_dependency_unavailable"]
    assert unavailable and unavailable[0]["reason_code"] == "egress_transport_error"


def test_the_exchange_event_name_fits_the_event_shape_for_every_method_and_status() -> None:
    # A completed exchange logs ``egress_<method>_<status>`` (martes.log/1 has no method or
    # status field). Offline tests receive no response, so the name's shape is checked here
    # over every method the zones admit and the whole status range.
    import re

    from martes.egress.rules import HTTP_METHODS

    for method in HTTP_METHODS:
        for status in range(100, 600):
            event = f"egress_{method.lower()}_{status}"
            assert re.fullmatch(r"[a-z][a-z0-9]*(_[a-z0-9]+)*", event) and len(event) <= 96
