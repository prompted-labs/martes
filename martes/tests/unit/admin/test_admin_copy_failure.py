"""fixL8: a copy the daemon refuses records its HTTP status and a closed error class.

S-18 saw the daemon refuse ``POST /api/copy`` from a ``:cloud`` source 4 of 4 times, and the
admin client kept no status. These tests pin what a failed copy now carries
(``AdminRefused.http_status``, ``AdminRefused.error_class``). They also show the body text never
travels, except one daemon string pinned by value, and that the client still fails closed: no
tag, no chained row, nothing deleted.
"""

from __future__ import annotations

import json
from collections.abc import Callable

import httpx2
import pytest
from admin_fake_daemon import DIGEST_EMBED, FakeDaemon

from admin import (
    COPY_ERROR_CLASSES,
    COPY_SOURCE_CLOUD,
    COPY_SOURCE_EMBEDDING,
    AdminClient,
    AdminRefused,
    classify_copy_failure,
    read_creation_records,
)
from martes.audit import AuditKey
from martes.obs import counter
from martes.state import Database

MakeClient = Callable[..., AdminClient]
SECRETISH = "cloud copy refused for account 7f3a-LEAKMARK"


def body(payload: object) -> bytes:
    return json.dumps(payload).encode()


@pytest.mark.parametrize(
    ("status", "content", "expected"),
    [
        (404, body({"error": f"model '{COPY_SOURCE_CLOUD}' not found"}), "source_not_found"),
        (404, body({"error": "model 'llama-user' not found"}), "error_text_unpinned"),
        (404, body({"error": f"model '{COPY_SOURCE_CLOUD}' not found "}), "error_text_unpinned"),
        (400, body({"error": SECRETISH}), "error_text_unpinned"),
        (400, body({"error": 7}), "error_not_text"),
        (400, body({"status": "nope"}), "json_without_error"),
        (400, body(["error"]), "json_not_object"),
        (502, b"<html>bad gateway</html>", "not_json"),
        (500, b"", "empty_body"),
        (400, body({"error": "x" * 5000}), "body_too_large"),
    ],
)
def test_the_error_class_is_closed_and_pins_only_by_value(
    status: int, content: bytes, expected: str
) -> None:
    response = httpx2.Response(status, content=content)
    assert classify_copy_failure(response, source=COPY_SOURCE_CLOUD) == (status, expected)
    assert expected in COPY_ERROR_CLASSES


@pytest.mark.parametrize("status", [99, 600, 999])
def test_a_status_outside_http_range_is_recorded_as_none(status: int) -> None:
    response = httpx2.Response(status, content=b"")
    assert classify_copy_failure(response, source=COPY_SOURCE_CLOUD) == (None, "empty_body")


def test_a_refused_cloud_copy_records_status_and_class_and_changes_nothing(
    make_client: MakeClient, daemon: FakeDaemon, database: Database, key: AuditKey, run_a: str
) -> None:
    daemon.copy_failure = (400, body({"error": SECRETISH}))
    client = make_client()
    before = dict(daemon.models)
    failed = counter("admin_copy_failed_count").value(
        http_status=400, error_class="error_text_unpinned"
    )
    with pytest.raises(AdminRefused) as caught:
        client.create_copy(COPY_SOURCE_CLOUD)
    refusal = caught.value
    assert (refusal.reason_code, refusal.http_status, refusal.error_class) == (
        "copy_failed",
        400,
        "error_text_unpinned",
    )
    assert "LEAKMARK" not in f"{refusal!s} {refusal!r} {refusal.args} {vars(refusal)}"
    assert (
        counter("admin_copy_failed_count").value(http_status=400, error_class="error_text_unpinned")
        == failed + 1
    )
    assert daemon.models == before and len(read_creation_records(database, key)) == 0
    report = client.cleanup_session()  # the manifest hint stays, and the guard reports it
    assert [d.reason_code for d in report.decisions] == ["creation_record_missing"]
    assert not any(m == "DELETE" for m, _ in daemon.paths())


def test_a_pinned_not_found_answer_is_named(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    daemon.copy_failure = (404, body({"error": f"model '{COPY_SOURCE_EMBEDDING}' not found"}))
    with pytest.raises(AdminRefused) as caught:
        make_client().create_copy(COPY_SOURCE_EMBEDDING)
    assert (caught.value.http_status, caught.value.error_class) == (404, "source_not_found")


def test_a_refused_repoint_copy_records_status_and_class(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    client = make_client()
    created = client.create_copy(COPY_SOURCE_EMBEDDING)
    daemon.copy_failure = (500, b"")
    with pytest.raises(AdminRefused) as caught:
        client.repoint(created.tag_name, COPY_SOURCE_CLOUD)
    refusal = caught.value
    assert (refusal.reason_code, refusal.http_status, refusal.error_class) == (
        "copy_failed",
        500,
        "empty_body",
    )
    assert created.tag_name + ":latest" not in daemon.models  # the guarded delete ran; no copy


def test_every_other_refusal_carries_no_daemon_facts(
    make_client: MakeClient, daemon: FakeDaemon, run_a: str
) -> None:
    with pytest.raises(AdminRefused) as caught:
        make_client().create_copy("llama-user")
    assert caught.value.http_status is None and caught.value.error_class is None
    assert daemon.models[COPY_SOURCE_EMBEDDING]["digest"] == DIGEST_EMBED
