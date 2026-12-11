"""S28-06 offline tests: promotion refuses a recording that holds a global IP literal.

The PT-0 echo service returns the caller's public IP (httpbin ``origin``). It must never reach
``martes/tests/recordings/`` or an RH record. Staging is git-ignored and may hold it in the
meantime. The pinned service address recorded in a hop's ``address`` field is exempt.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from testinfra_helpers import PUBLIC_IP

from capture import PromotionRefused, promote, utc_stamp
from capture.capture import STAGING_ROOT
from capture.recording import Provenance

STEP = "S-15"
GLOBAL_V4 = "203.0.114.7"  # outside every special-purpose block: global
GLOBAL_V6 = "2606:4700:4700::1111"


def _staged(tmp_path: Path, *, body: str = "{}", headers: list[list[str]] | None = None) -> Path:
    on, at = utc_stamp()
    provenance = Provenance(
        service="pt0-echo",
        zone="service",
        step_id=STEP,
        run_id="testinfrarun1",
        captured_on=on,
        captured_at=at,
        version="httpbin-0.9.2",
    )
    doc: dict[str, Any] = {
        "schema": "martes.recording/1",
        "name": "echo",
        "provenance": provenance.as_dict(),
        "hops": [
            {
                "request": {
                    "method": "GET",
                    "scheme": "https",
                    "host": "httpbin.org",
                    "port": 443,
                    "path": "/anything",
                    "query": [],
                    "headers": [],
                    "body": {"encoding": "utf-8", "text": ""},
                },
                "address": PUBLIC_IP,
                "response": {
                    "status": 200,
                    "headers": headers or [],
                    "body": {"encoding": "utf-8", "text": body},
                },
            }
        ],
    }
    path = tmp_path / "echo.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _promote(path: Path, tmp_path: Path) -> Path:
    return promote(path, recordings_root=tmp_path / "rec", environ={})


@pytest.mark.parametrize(
    "origin",
    [GLOBAL_V4, GLOBAL_V6, f"{GLOBAL_V4}, 10.0.0.1", f"::ffff:{GLOBAL_V4}", "8.8.8.8"],
)
def test_echoed_global_origin_is_refused(origin: str, tmp_path: Path) -> None:
    staged = _staged(tmp_path, body=json.dumps({"origin": origin, "url": "https://httpbin.org"}))
    with pytest.raises(PromotionRefused) as caught:
        _promote(staged, tmp_path)
    assert caught.value.reason_code == "global_ip_literal_present"
    assert origin not in str(caught.value)
    assert not (tmp_path / "rec").exists() or not any((tmp_path / "rec").rglob("*.json"))


@pytest.mark.parametrize(
    "origin", ["192.0.2.1", "2001:db8::1", "10.1.2.3", "127.0.0.1", "::1", "fe80::1%en0"]
)
def test_documentation_and_non_global_addresses_pass(origin: str, tmp_path: Path) -> None:
    staged = _staged(tmp_path, body=json.dumps({"origin": origin}))
    target = _promote(staged, tmp_path)
    assert target.read_bytes() == staged.read_bytes()


def test_the_pinned_service_address_is_exempt(tmp_path: Path) -> None:
    staged = _staged(tmp_path, body=json.dumps({"served_by": PUBLIC_IP}))
    assert _promote(staged, tmp_path).is_file()


def test_a_global_ip_in_a_kept_response_header_is_refused(tmp_path: Path) -> None:
    staged = _staged(tmp_path, headers=[["location", f"https://{GLOBAL_V4}/next"]])
    with pytest.raises(PromotionRefused) as caught:
        _promote(staged, tmp_path)
    assert caught.value.reason_code == "global_ip_literal_present"


@pytest.mark.parametrize("text", ["version 1.20.1", "at 12:34:56", "1.2.3.4.5", "{}"])
def test_non_address_text_is_not_mistaken_for_an_address(text: str, tmp_path: Path) -> None:
    assert _promote(_staged(tmp_path, body=json.dumps({"t": text})), tmp_path).is_file()


def test_staging_stays_ignored_by_git() -> None:
    git = shutil.which("git")
    if git is None:
        pytest.skip("git not available")
    probe = STAGING_ROOT / STEP / "testinfrarun1" / "recordings" / "echo.json"
    proc = subprocess.run(  # noqa: S603 - fixed argv, offline
        [git, "check-ignore", "-q", str(probe)],
        cwd=STAGING_ROOT.parent,
        capture_output=True,
        check=False,
    )
    if proc.returncode == 128:
        pytest.skip("not a git work tree")
    assert proc.returncode == 0
