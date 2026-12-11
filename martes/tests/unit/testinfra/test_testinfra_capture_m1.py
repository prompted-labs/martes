"""S-52b offline tests: the M1 capture rules (A21, MF-14; FU-M0-59, FU-M0-60).

* a hop sent inside a ``martes.evidence.fetch_scope`` (a ``QuerySpec``-derived fetch body) is
  refused, and nothing is staged (the S-43 hand-off: ``fetch_taint_refusal`` read per hop);
* capture is off in the triage and eval lanes, by the in-process switch or the environment, and
  an unknown lane fails closed;
* the ``origin`` field of a JSON response body is redacted at staging (FU-M0-59);
* the name-based ``*_KEY=`` argv flag names the word without its value (FU-M0-60).

Calls go through the real C-04 transport; the wire hop is answered in process. No live call.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
from pathlib import Path

import httpx2
import pytest
from testinfra_helpers import PUBLIC_IP, WireLog, install_wire

from capture import (
    LANE_ENV,
    CaptureRefused,
    Provenance,
    capture_calls,
    capture_lane,
    capture_lane_refusal,
    key_named_flag,
    key_named_hits,
    parse_recording,
    promote,
    redact_origin,
    utc_stamp,
)
from martes.audit import AuditWriter
from martes.egress import EgressTransport, IPAddress, egress_client
from martes.evidence import FetchBody, fetch_scope, fetch_taint_refusal
from proving.overlay import ECHO_HOST, ServiceOverlay
from proving.runner import CanaryEnvironment

STEP = "S-52"
CALLER_IP = "8.8.4.4"  # a global address standing for the host's public IPv4 in an echo body
TERMS = ("elements", "Li,Fe")  # a stand-in QuerySpec-derived term; never checked for content


async def _resolver(host: str, port: int) -> tuple[IPAddress, ...]:
    return (ipaddress.ip_address(PUBLIC_IP),)


def provenance(run: str) -> Provenance:
    on, at = utc_stamp()
    return Provenance(
        service="pt0-echo",
        zone="service",
        step_id=STEP,
        run_id=run,
        captured_on=on,
        captured_at=at,
        version="httpbin-0.9.2",
    )


def plain(_r: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(200, json={"ok": True})


def echo_with_origin(_r: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(
        200,
        content=json.dumps({"origin": CALLER_IP, "url": "https://x/anything"}).encode(),
        headers={"content-type": "application/json"},
    )


@pytest.fixture
def transport(audit: AuditWriter, canary_env: CanaryEnvironment, run: str) -> EgressTransport:
    overlay = asyncio.run(ServiceOverlay.pin(audit=audit, resolver=_resolver))
    return overlay.transport(audit)


def send(transport: EgressTransport, *, body: bytes | None = None) -> None:
    async def main() -> None:
        async with egress_client(transport) as client:
            if body is None:
                await client.get(f"https://{ECHO_HOST}/anything")
            else:
                await client.post(f"https://{ECHO_HOST}/anything", content=body)

    asyncio.run(main())


# -- a QuerySpec-derived fetch body is tainted (S-43 hand-off; A21, MF-14) ----------------------


def test_capture_refuses_a_queryspec_derived_body(
    transport: EgressTransport,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wire = WireLog(plain)
    install_wire(monkeypatch, transport, wire)
    body = FetchBody(service="materials_project", params=(TERMS,))
    assert fetch_taint_refusal() is None
    with pytest.raises(CaptureRefused) as caught:
        with capture_calls(
            transport,
            name="fetch",
            provenance=provenance(run),
            persist_text="allowed",
            payload_class="fixture",
            staging_root=tmp_path / "staging",
        ):
            with fetch_scope(body):
                assert fetch_taint_refusal() == "request_derived"
                send(transport, body=b'{"elements":"Li,Fe"}')
    assert caught.value.reason_code == "request_derived"
    assert not (tmp_path / "staging").exists()
    assert "_exchange" not in vars(transport)
    assert fetch_taint_refusal() is None


def test_a_hop_outside_a_fetch_scope_is_still_captured(
    transport: EgressTransport,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_wire(monkeypatch, transport, WireLog(plain))
    with capture_calls(
        transport,
        name="fixture-get",
        provenance=provenance(run),
        persist_text="allowed",
        payload_class="fixture",
        staging_root=tmp_path / "staging",
    ) as session:
        with fetch_scope(FetchBody(service="optimade", params=(TERMS,))):
            pass  # a scope that ends before the hop taints nothing
        send(transport)
    assert session.staged is not None and session.staged.exists()


# -- capture is off in the triage and eval lanes (MF-14) ---------------------------------------


@pytest.mark.parametrize("lane", ["triage", "eval"])
def test_capture_is_off_in_the_in_process_lane(
    lane: str,
    transport: EgressTransport,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wire = WireLog(plain)
    install_wire(monkeypatch, transport, wire)
    with capture_lane(lane), pytest.raises(CaptureRefused) as caught:
        with capture_calls(
            transport,
            name="lane",
            provenance=provenance(run),
            persist_text="allowed",
            payload_class="fixture",
            staging_root=tmp_path / "staging",
        ):
            send(transport)  # pragma: no cover - refused before the block runs
    assert caught.value.reason_code == "capture_off_lane"
    assert wire.requests == [] and not (tmp_path / "staging").exists()


@pytest.mark.parametrize("lane", ["triage", "eval"])
def test_capture_is_off_in_the_environment_lane(
    lane: str,
    transport: EgressTransport,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_wire(monkeypatch, transport, WireLog(plain))
    monkeypatch.setenv(LANE_ENV, lane)
    assert capture_lane_refusal() == "capture_off_lane"
    with pytest.raises(CaptureRefused) as caught:
        with capture_calls(
            transport,
            name="lane",
            provenance=provenance(run),
            persist_text="allowed",
            payload_class="fixture",
            staging_root=tmp_path / "staging",
        ):
            send(transport)  # pragma: no cover
    assert caught.value.reason_code == "capture_off_lane"


def test_a_lane_switched_on_mid_block_refuses_the_hop_and_writes_nothing(
    transport: EgressTransport,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_wire(monkeypatch, transport, WireLog(plain))
    with pytest.raises(CaptureRefused) as caught:
        with capture_calls(
            transport,
            name="late",
            provenance=provenance(run),
            persist_text="allowed",
            payload_class="fixture",
            staging_root=tmp_path / "staging",
        ):
            with capture_lane("eval"):
                send(transport)
    assert caught.value.reason_code == "capture_off_lane"
    assert not (tmp_path / "staging").exists()


def test_an_unknown_lane_fails_closed_and_the_fixture_lane_is_allowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert capture_lane_refusal({}) is None
    assert capture_lane_refusal({LANE_ENV: ""}) is None
    assert capture_lane_refusal({LANE_ENV: "fixture"}) is None
    assert capture_lane_refusal({LANE_ENV: "triage"}) == "capture_off_lane"
    assert capture_lane_refusal({LANE_ENV: "Triage"}) == "capture_lane_unknown"
    assert capture_lane_refusal({LANE_ENV: "live"}) == "capture_lane_unknown"
    with capture_lane("eval"):  # the environment cannot switch an off lane back on
        assert capture_lane_refusal({LANE_ENV: "fixture"}) == "capture_off_lane"
    monkeypatch.delenv(LANE_ENV, raising=False)
    assert capture_lane_refusal() is None


# -- the echo origin is redacted at staging (FU-M0-59) -----------------------------------------


def test_the_echo_origin_is_redacted_in_the_staged_recording_and_it_promotes(
    transport: EgressTransport,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_wire(monkeypatch, transport, WireLog(echo_with_origin))
    with capture_calls(
        transport,
        name="echo-origin",
        provenance=provenance(run),
        persist_text="allowed",
        payload_class="fixture",
        staging_root=tmp_path / "staging",
    ) as session:
        send(transport)
    assert session.staged is not None
    data = session.staged.read_bytes()
    assert CALLER_IP.encode() not in data
    (hop,) = parse_recording(data).hops
    assert json.loads(hop.response_body.data) == {
        "origin": "<redacted>",
        "url": "https://x/anything",
    }
    assert hop.address == PUBLIC_IP  # the pinned service address is provenance, not the caller's
    promote(session.staged, recordings_root=tmp_path / "recordings")


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (b'{"origin": "93.184.215.14"}', b'{"origin": "<redacted>"}'),
        (b'{"origin":"1.2.3.4, 5.6.7.8","k":1}', b'{"origin":"<redacted>","k":1}'),
        (
            b'{"a": {"origin": "9.9.9.9"}, "origin": "8.8.8.8"}',
            b'{"a": {"origin": "<redacted>"}, "origin": "<redacted>"}',
        ),
        (b'{"o\\u0072igin": "7.7.7.7"}', None),  # an escaped key: re-serialised, never passed
    ],
)
def test_redact_origin_edits_in_place_and_never_passes_a_value_through(
    body: bytes, expected: bytes | None
) -> None:
    out = redact_origin(body)
    if expected is not None:
        assert out == expected
    assert b"7.7.7.7" not in out and b"8.8.8.8" not in out and b"1.2.3.4" not in out
    assert json.loads(out)["origin"] == "<redacted>"


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[1,2]",
        b'{"x": "origin"}',
        b'{"origin": 5}',
        b'{"origin": null}',
        b"",
        b"\xff",
    ],
)
def test_redact_origin_leaves_other_bodies_alone(body: bytes) -> None:
    assert redact_origin(body) == body


# -- the name-based *_KEY= argv flag (FU-M0-60) ------------------------------------------------


@pytest.mark.parametrize(
    ("word", "name"),
    [
        ("MARTES_MP_KEY=abc", "MARTES_MP_KEY"),
        ("--MY_API_KEY=abc", "MY_API_KEY"),
        ("-SOME_KEY=abc", "SOME_KEY"),
        ("anything_key=short", "anything_key"),
        ("X_KEY=a=b", "X_KEY"),
    ],
)
def test_a_key_named_argv_word_is_flagged_by_name_only(word: str, name: str) -> None:
    assert key_named_flag(word) == name


@pytest.mark.parametrize(
    "word",
    [
        "MARTES_MP_KEY=",
        "MARTES_MP_KEY",
        "KEY=abc",
        "_KEY=abc",
        "MY_KEYS=abc",
        "PATH=/bin",
        "--flag",
    ],
)
def test_other_argv_words_are_not_flagged(word: str) -> None:
    assert key_named_flag(word) is None


def test_the_hits_name_each_flagged_word_and_never_a_value() -> None:
    argv = ["docker", "run", "-e", "A_KEY=secretvalue1", "--B_KEY=secretvalue2", "img", "x=y"]
    hits = key_named_hits(argv)
    assert hits == ["A_KEY", "B_KEY"]
    assert not any("secretvalue" in h for h in hits)
