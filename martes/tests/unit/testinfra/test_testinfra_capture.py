"""S-12b offline tests: capture, scrub, in-memory promotion check and replay (T-5; C5).

Calls go through the real C-04 transport; the wire hop is answered in process. The echo-style
responder returns the request's headers in its body, as the PT-0 echo host does, so the
promotion check is exercised on a credential that survives header scrubbing.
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
    CaptureRefused,
    PromotionRefused,
    Provenance,
    RecordingInvalid,
    ReplayMiss,
    ReplayTransport,
    capture_calls,
    install_replay,
    load_recordings,
    parse_recording,
    promote,
    utc_stamp,
)
from martes.audit import AuditWriter
from martes.egress import (
    EgressTransport,
    IPAddress,
    ServiceZone,
    egress_client,
    load_package_policy,
    pass_scope,
)
from proving.overlay import ECHO_HOST, ServiceOverlay
from proving.runner import CanaryEnvironment, ProvingSession, request_text_canary

STEP = "S-15"


async def _resolver(host: str, port: int) -> tuple[IPAddress, ...]:
    return (ipaddress.ip_address(PUBLIC_IP),)


def provenance(run: str, *, zone: str = "service") -> Provenance:
    on, at = utc_stamp()
    return Provenance(
        service="pt0-echo",
        zone=zone,  # type: ignore[arg-type]
        step_id=STEP,
        run_id=run,
        captured_on=on,
        captured_at=at,
        version="httpbin-0.9.2",
    )


def plain(_r: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(
        200, headers={"set-cookie": "s=1", "content-type": "application/json"}, json={"ok": True}
    )


def echo(request: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(200, json={"headers": dict(request.headers)})


@pytest.fixture
def transport(audit: AuditWriter, canary_env: CanaryEnvironment, run: str) -> EgressTransport:
    overlay = asyncio.run(ServiceOverlay.pin(audit=audit, resolver=_resolver))
    return overlay.transport(audit)


def call(transport: EgressTransport, canary: CanaryEnvironment, *, query: str = "") -> None:
    async def main() -> None:
        async with egress_client(transport) as client:
            await client.get(
                f"https://{ECHO_HOST}/anything{query}",
                headers={
                    "x-api-key": canary.value("MARTES_MP_KEY"),
                    "authorization": "Bearer " + canary.value("LOGFIRE_TOKEN"),
                    "user-agent": "martes (mailto:" + canary.value("MARTES_CONTACT_ADDRESS") + ")",
                    "accept": "application/json",
                },
            )

    asyncio.run(main())


def test_capture_drops_auth_headers_and_contact_then_promotes(
    transport: EgressTransport,
    canary_env: CanaryEnvironment,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_wire(monkeypatch, transport, WireLog(plain))
    contact = canary_env.value("MARTES_CONTACT_ADDRESS")
    with capture_calls(
        transport,
        name="echo-get",
        provenance=provenance(run),
        persist_text="allowed",
        payload_class="fixture",
        staging_root=tmp_path / "staging",
    ) as session:
        call(transport, canary_env, query=f"?mailto={contact}&q=1")
    assert session.staged == tmp_path / "staging" / STEP / run / "recordings" / "echo-get.json"
    assert "_exchange" not in vars(transport)
    data = session.staged.read_bytes()
    recording = parse_recording(data)
    (hop,) = recording.hops
    assert hop.request_headers == (("accept", "application/json"),)
    assert hop.query == (("q", "1"),)
    assert hop.response_headers == (("content-type", "application/json"),)
    assert hop.address == PUBLIC_IP and hop.host == ECHO_HOST
    for _name, value in canary_env.items():
        assert value.encode() not in data
    promoted = promote(session.staged, recordings_root=tmp_path / "recordings")
    assert promoted == tmp_path / "recordings" / STEP / "echo-get.json"
    assert promoted.read_bytes() == data
    with pytest.raises(PromotionRefused) as again:
        promote(session.staged, recordings_root=tmp_path / "recordings")
    assert again.value.reason_code == "recording_exists"


def test_promotion_refuses_a_credential_echoed_in_the_body(
    transport: EgressTransport,
    canary_env: CanaryEnvironment,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_wire(monkeypatch, transport, WireLog(echo))
    with capture_calls(
        transport,
        name="echo-leak",
        provenance=provenance(run),
        persist_text="allowed",
        payload_class="fixture",
        staging_root=tmp_path,
    ) as session:
        call(transport, canary_env)
    assert session.staged is not None
    with pytest.raises(PromotionRefused) as caught:
        promote(session.staged, recordings_root=tmp_path / "recordings")
    assert caught.value.reason_code == "credential_value_present"
    assert caught.value.name in {"MARTES_MP_KEY", "LOGFIRE_TOKEN", "MARTES_CONTACT_ADDRESS"}
    assert canary_env.value("MARTES_MP_KEY") not in str(caught.value)
    assert not (tmp_path / "recordings").exists()


def test_persist_text_never_call_is_never_captured(
    transport: EgressTransport,
    canary_env: CanaryEnvironment,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_wire(monkeypatch, transport, WireLog(plain))
    with pytest.raises(CaptureRefused) as caught:
        with capture_calls(
            transport,
            name="never",
            provenance=provenance(run),
            persist_text="allowed",
            payload_class="fixture",
            staging_root=tmp_path,
        ):
            with pass_scope(ProvingSession.fixture_pass("canary.request_text")):
                call(transport, canary_env)
    assert caught.value.reason_code == "persist_text_never"
    assert not any(tmp_path.rglob("*.json"))
    assert "_exchange" not in vars(transport)


@pytest.mark.parametrize(
    ("persist", "payload", "reason"),
    [
        ("never", "fixture", "persist_text_never"),
        ("allowed", "request_derived", "request_derived"),
        ("sometimes", "fixture", "persist_text_undeclared"),
    ],
)
def test_declared_refusals(
    transport: EgressTransport, run: str, tmp_path: Path, persist: str, payload: str, reason: str
) -> None:
    with pytest.raises(CaptureRefused) as caught:
        with capture_calls(
            transport,
            name="x",
            provenance=provenance(run),
            persist_text=persist,  # type: ignore[arg-type]
            payload_class=payload,  # type: ignore[arg-type]
            staging_root=tmp_path,
        ):
            pass
    assert caught.value.reason_code == reason


def test_zone_mismatch_and_empty_block_refused(
    transport: EgressTransport, run: str, tmp_path: Path
) -> None:
    with pytest.raises(CaptureRefused) as zone:
        with capture_calls(
            transport,
            name="x",
            provenance=provenance(run, zone="daemon"),
            persist_text="allowed",
            payload_class="fixture",
            staging_root=tmp_path,
        ):
            pass
    assert zone.value.reason_code == "provenance_zone_mismatch"
    with pytest.raises(CaptureRefused) as empty:
        with capture_calls(
            transport,
            name="x",
            provenance=provenance(run),
            persist_text="allowed",
            payload_class="fixture",
            staging_root=tmp_path,
        ):
            pass
    assert empty.value.reason_code == "nothing_captured"


def _staged(tmp_path: Path, run: str, mutate: dict[str, object] | None = None) -> Path:
    doc = {
        "schema": "martes.recording/1",
        "name": "crafted",
        "provenance": provenance(run).as_dict(),
        "hops": [
            {
                "request": {
                    "method": "GET",
                    "scheme": "https",
                    "host": ECHO_HOST,
                    "port": 443,
                    "path": "/anything",
                    "query": [],
                    "headers": [],
                    "body": {"encoding": "utf-8", "text": ""},
                },
                "address": PUBLIC_IP,
                "response": {
                    "status": 200,
                    "headers": [],
                    "body": {"encoding": "utf-8", "text": "{}"},
                },
            }
        ],
    }
    hop = doc["hops"][0]  # type: ignore[index]
    for key, value in (mutate or {}).items():
        section, field = key.split(".")
        hop[section][field] = value
    path = tmp_path / "crafted.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (
            {"response.body": {"encoding": "utf-8", "text": "marker " + request_text_canary()}},
            "persist_text_never_present",
        ),
        ({"request.headers": [["x-api-key", "abc"]]}, "request_header_not_scrubbed"),
        ({"response.headers": [["set-cookie", "a=b"]]}, "response_header_not_scrubbed"),
        ({"request.query": [["mailto", "someone"]]}, "contact_parameter_present"),
        ({"request.port": "443"}, "recording_invalid"),
    ],
)
def test_promotion_checks(run: str, tmp_path: Path, mutate: dict[str, object], reason: str) -> None:
    with pytest.raises(PromotionRefused) as caught:
        promote(_staged(tmp_path, run, mutate), recordings_root=tmp_path / "rec", environ={})
    assert caught.value.reason_code == reason


def test_promotion_fails_closed_on_an_uncheckable_short_credential(
    run: str, tmp_path: Path
) -> None:
    with pytest.raises(PromotionRefused) as caught:
        promote(
            _staged(tmp_path, run),
            recordings_root=tmp_path / "rec",
            environ={"MARTES_CONTACT_ADDRESS": "a@b"},
        )
    assert caught.value.name == "MARTES_CONTACT_ADDRESS"


def test_local_role_provenance_needs_its_digest(run: str) -> None:
    on, at = utc_stamp()
    with pytest.raises(RecordingInvalid):
        Provenance(
            service="ollama-daemon",
            zone="daemon",
            step_id="S-21",
            run_id=run,
            captured_on=on,
            captured_at=at,
            version="0.40.13",
            role="embedding",
            model_tag="embeddinggemma-2:270m",
        )
    Provenance(
        service="ollama-daemon",
        zone="daemon",
        step_id="S-21",
        run_id=run,
        captured_on=on,
        captured_at=at,
        version="0.40.13",
        role="embedding",
        model_tag="embeddinggemma-2:270m",
        digest="e" * 64,
    )


def test_replay_answers_a_live_transport_from_recordings(
    transport: EgressTransport,
    audit: AuditWriter,
    canary_env: CanaryEnvironment,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_wire(monkeypatch, transport, WireLog(plain))
    with capture_calls(
        transport,
        name="echo-get",
        provenance=provenance(run),
        persist_text="allowed",
        payload_class="fixture",
        staging_root=tmp_path,
    ) as session:
        call(transport, canary_env)
    assert session.staged is not None
    promote(session.staged, recordings_root=tmp_path / "rec")
    replay = ReplayTransport(load_recordings(tmp_path / "rec" / STEP))
    fresh = asyncio.run(ServiceOverlay.pin(audit=audit, resolver=_resolver)).transport(audit)
    install_replay(fresh, replay)

    async def main(url: str) -> httpx2.Response:
        async with egress_client(fresh) as client:
            return await client.get(url, headers={"x-api-key": canary_env.value("MARTES_MP_KEY")})

    response = asyncio.run(main(f"https://{ECHO_HOST}/anything"))
    assert response.status_code == 200 and response.json() == {"ok": True}
    assert replay.served == 1
    with pytest.raises(ReplayMiss):
        asyncio.run(main(f"https://{ECHO_HOST}/anything?other=1"))


def test_replay_pins_service_hosts_so_no_lookup_is_made(
    audit: AuditWriter, run: str, tmp_path: Path
) -> None:
    """A product ``service`` host has no pinned address; replay pins the recorded one, so the
    network guard (which refuses every lookup) is never reached."""
    policy = load_package_policy()
    on, at = utc_stamp()
    prov = Provenance(
        service="materials-project",
        zone="service",
        step_id="S-20",
        run_id=run,
        captured_on=on,
        captured_at=at,
        version="2025.09.25",
    )
    staged = _staged(tmp_path, run)
    doc = json.loads(staged.read_text())
    doc["provenance"] = prov.as_dict()
    doc["hops"][0]["request"].update(host="api.materialsproject.org", path="/heartbeat")
    doc["hops"][0]["response"]["body"]["text"] = '{"db_version": "2025.09.25"}'
    (tmp_path / "mp").mkdir()
    (tmp_path / "mp" / "heartbeat.json").write_text(json.dumps(doc))
    mp = EgressTransport(policy=policy, zone=ServiceZone("materials-project"), audit=audit)
    install_replay(mp, ReplayTransport(load_recordings(tmp_path / "mp")))

    async def main() -> httpx2.Response:
        async with egress_client(mp) as client:
            return await client.get("https://api.materialsproject.org/heartbeat")

    assert asyncio.run(main()).json() == {"db_version": "2025.09.25"}
