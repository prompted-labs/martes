"""V14-11 offline tests: each ``promote()`` check is held by a test of its own.

Each case changes one field of an otherwise clean recording, so that exactly one check refuses
it. Removing that check alone makes its case fail. That was verified by mutation (S-12b fix2):
the path scan, the query and header-value scans, the request and response header scrubs, the
in-memory credential check and the IP refusal as a whole.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from testinfra_helpers import PUBLIC_IP

from capture import PromotionRefused, promote, utc_stamp
from capture.recording import Provenance

GLOBAL_IP = "203.0.114.7"
KEY = "mp/real-looking+key_0123456789abcdef"


def _doc(**changes: Any) -> dict[str, Any]:
    on, at = utc_stamp()
    provenance = Provenance(
        service="pt0-echo",
        zone="service",
        step_id="S-15",
        run_id="testinfrarun1",
        captured_on=on,
        captured_at=at,
        version="httpbin-0.9.2",
    )
    request: dict[str, Any] = {
        "method": "GET",
        "scheme": "https",
        "host": "httpbin.org",
        "port": 443,
        "path": "/anything",
        "query": [["q", "1"]],
        "headers": [["accept", "application/json"]],
        "body": {"encoding": "utf-8", "text": ""},
    }
    response: dict[str, Any] = {
        "status": 200,
        "headers": [["content-type", "application/json"]],
        "body": {"encoding": "utf-8", "text": '{"ok": true}'},
    }
    for key, value in changes.items():
        section, field = key.split("__")
        (request if section == "request" else response)[field] = value
    return {
        "schema": "martes.recording/1",
        "name": "checks",
        "provenance": provenance.as_dict(),
        "hops": [{"request": request, "address": PUBLIC_IP, "response": response}],
    }


def _promote(tmp_path: Path, environ: dict[str, str] | None = None, **changes: Any) -> Path:
    staged = tmp_path / "staged.json"
    staged.write_text(json.dumps(_doc(**changes)), encoding="utf-8")
    return promote(staged, recordings_root=tmp_path / "rec", environ=environ or {})


def test_the_clean_recording_promotes(tmp_path: Path) -> None:
    assert _promote(tmp_path, {"MARTES_MP_KEY": KEY}).is_file()


CASES: dict[str, tuple[dict[str, Any], str]] = {
    "ip_in_path": ({"request__path": f"/anything/{GLOBAL_IP}"}, "global_ip_literal_present"),
    "ip_in_query_value": ({"request__query": [["q", GLOBAL_IP]]}, "global_ip_literal_present"),
    "ip_in_request_header_value": (
        {"request__headers": [["accept", f"text/{GLOBAL_IP}"]]},
        "global_ip_literal_present",
    ),
    "ip_in_response_body": (
        {"response__body": {"encoding": "utf-8", "text": json.dumps({"origin": GLOBAL_IP})}},
        "global_ip_literal_present",
    ),
    "request_header_not_scrubbed": (
        {"request__headers": [["x-forwarded-for", "10.0.0.1"]]},
        "request_header_not_scrubbed",
    ),
    "response_header_not_scrubbed": (
        {"response__headers": [["set-cookie", "a=b"]]},
        "response_header_not_scrubbed",
    ),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_one_check_refuses_one_change(case: str, tmp_path: Path) -> None:
    changes, reason = CASES[case]
    with pytest.raises(PromotionRefused) as caught:
        _promote(tmp_path, **changes)
    assert caught.value.reason_code == reason
    assert GLOBAL_IP not in str(caught.value)
    assert not (tmp_path / "rec").exists() or not any((tmp_path / "rec").rglob("*.json"))


def test_a_global_ip_in_a_non_utf8_body_is_refused(tmp_path: Path) -> None:
    import base64

    data = b"\xff\xfe origin " + GLOBAL_IP.encode() + b" \xff"
    body = {"encoding": "base64", "text": base64.b64encode(data).decode()}
    with pytest.raises(PromotionRefused) as caught:
        _promote(tmp_path, response__body=body)
    assert caught.value.reason_code == "global_ip_literal_present"


@pytest.mark.parametrize(
    "form",
    [KEY, json.dumps(KEY)[1:-1], quote(KEY, safe="")],
    ids=["raw", "json_escaped", "percent_encoded"],
)
def test_credential_value_is_checked_in_memory_in_every_form(form: str, tmp_path: Path) -> None:
    body = {"encoding": "utf-8", "text": f"echo {form} end"}
    with pytest.raises(PromotionRefused) as caught:
        _promote(tmp_path, {"MARTES_MP_KEY": KEY}, response__body=body)
    assert caught.value.reason_code == "credential_value_present"
    assert caught.value.name == "MARTES_MP_KEY"
    assert KEY not in str(caught.value)


def test_credential_in_a_path_is_refused(tmp_path: Path) -> None:
    with pytest.raises(PromotionRefused) as caught:
        _promote(tmp_path, {"MARTES_MP_KEY": KEY}, request__path="/anything/" + quote(KEY, safe=""))
    assert caught.value.reason_code == "credential_value_present"
