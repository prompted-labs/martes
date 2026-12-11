"""PT-7 (c) leg: the ``proving`` Qdrant refuses a keyless request; payload filtering is exact.

Runs in the test-runner container on the ``internal`` network, through the product's own C-04
``internal`` zone (``pin_internal_endpoint`` then ``EgressTransport(InternalZone)``), with the
session's ephemeral Qdrant key read from the environment by name (A10: never written to a file).
The leg creates a throw-away collection of synthetic 4-dimension points carrying two payload
fields (``publication_id``, ``embedding_version``), then asks for the points matching both fields
and for the count of every point, and deletes the collection. It reports status codes, counts and
integer point ids only: never the key, a header, a payload or a vector.
"""

from __future__ import annotations

import os
import secrets
from typing import Any, Final

from martes.audit import AuditWriter
from martes.egress import (
    DependencyUnavailable,
    EgressError,
    EgressRefused,
    EgressTransport,
    InternalZone,
    egress_client,
    load_package_policy,
    pin_internal_endpoint,
)
from martes.state import Database
from proving.cases.legs import LegContext, leg

BASE: Final = "http://qdrant:6333"
KEY_HEADER: Final = "api-key"
PUBLICATION: Final = "pub-a"
VERSION: Final = "v1"
POINTS: Final = (  # id, publication_id, embedding_version
    (1, "pub-a", "v1"),
    (2, "pub-a", "v1"),
    (3, "pub-a", "v2"),
    (4, "pub-b", "v1"),
    (5, "pub-b", "v2"),
    (6, "pub-c", "v3"),
)
EXPECTED: Final = tuple(p[0] for p in POINTS if p[1] == PUBLICATION and p[2] == VERSION)


def _point(point_id: int, publication: str, version: str) -> dict[str, Any]:
    vector = [float(point_id), 1.0, 0.0, 0.0]
    return {
        "id": point_id,
        "vector": vector,
        "payload": {"publication_id": publication, "embedding_version": version},
    }


def _filter() -> dict[str, Any]:
    return {
        "must": [
            {"key": "publication_id", "match": {"value": PUBLICATION}},
            {"key": "embedding_version", "match": {"value": VERSION}},
        ]
    }


async def _call(
    transport: EgressTransport,
    method: str,
    path: str,
    *,
    key: str | None,
    body: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    """``(status, json)``; status ``-1`` when the egress layer refused or the call failed."""
    headers = {} if key is None else {KEY_HEADER: key}
    async with egress_client(transport) as http:
        try:
            response = await http.request(method, f"{BASE}{path}", headers=headers, json=body)
        except (EgressRefused, DependencyUnavailable, EgressError):
            return -1, None
    try:
        return int(response.status_code), response.json()
    except ValueError:
        return int(response.status_code), None


def _ids(payload: Any) -> list[int]:
    points = (((payload or {}).get("result") or {}).get("points")) or []
    return sorted(int(p["id"]) for p in points if isinstance(p, dict) and "id" in p)


def _count(payload: Any) -> int:
    value = ((payload or {}).get("result") or {}).get("count")
    return value if isinstance(value, int) else -1


@leg
async def qdrant_key_and_filter(ctx: LegContext) -> dict[str, Any]:
    key = os.environ["MARTES_QDRANT_KEY"]
    package = load_package_policy()
    database = Database.open(ctx.data_directory("pt7"))
    audit: AuditWriter = ctx.session.audit_writer(database)
    endpoint = await pin_internal_endpoint(BASE, refused=package.refused)
    transport = EgressTransport(policy=package, zone=InternalZone(endpoint), audit=audit)
    collection = f"pt7_{secrets.token_hex(6)}"
    path = f"/collections/{collection}"
    report: dict[str, Any] = {"pinned_non_global": package.refused.is_refused(endpoint.address)}
    # keyless and wrong-key requests, before anything exists
    wrong = "wrong-" + secrets.token_hex(16)
    report["keyless_list_status"], _ = await _call(transport, "GET", "/collections", key=None)
    report["keyless_create_status"], _ = await _call(
        transport, "PUT", path, key=None, body={"vectors": {"size": 4, "distance": "Cosine"}}
    )
    report["wrong_key_list_status"], _ = await _call(transport, "GET", "/collections", key=wrong)
    # the keyed control and the filter
    report["keyed_create_status"], _ = await _call(
        transport, "PUT", path, key=key, body={"vectors": {"size": 4, "distance": "Cosine"}}
    )
    report["keyed_upsert_status"], _ = await _call(
        transport,
        "PUT",
        f"{path}/points?wait=true",
        key=key,
        body={"points": [_point(*p) for p in POINTS]},
    )
    report["keyless_scroll_status"], keyless_body = await _call(
        transport, "POST", f"{path}/points/scroll", key=None, body={"limit": 100}
    )
    report["keyless_scroll_returned_points"] = len(_ids(keyless_body))
    status, body = await _call(
        transport,
        "POST",
        f"{path}/points/scroll",
        key=key,
        body={"limit": 100, "filter": _filter(), "with_payload": False, "with_vector": False},
    )
    report["filter_status"] = status
    report["filter_ids"] = ",".join(str(i) for i in _ids(body))
    report["expected_ids"] = ",".join(str(i) for i in EXPECTED)
    status, body = await _call(
        transport,
        "POST",
        f"{path}/points/count",
        key=key,
        body={"filter": _filter(), "exact": True},
    )
    report["filter_count_status"], report["filter_count"] = status, _count(body)
    status, body = await _call(
        transport, "POST", f"{path}/points/count", key=key, body={"exact": True}
    )
    report["total_count_status"], report["total_count"] = status, _count(body)
    report["points_stored"] = len(POINTS)
    report["delete_status"], _ = await _call(transport, "DELETE", path, key=key)
    return report
