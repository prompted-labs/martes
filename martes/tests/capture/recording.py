"""The recording format ``martes.recording/1`` (design T-5 "Test recordings"; plan S-12b).

A recording is one JSON file: a provenance block and the hops of the captured calls, each hop as
it went on the wire through C-04 (after C-04's own rules) and as it came back.

* **Provenance** carries the service, the UTC capture date and time, the step and run ids, the
  service or database version, and for a local role the model digest (required: T-5 "digest for
  local roles").
* **A hop** carries method, scheme, host, port, path, the scrubbed query, the scrubbed request
  headers, the body, the address C-04 pinned, and the response status, scrubbed headers and
  body. A body is kept as UTF-8 text when it decodes, else base64.

``parse_recording`` refuses anything that is not exactly this shape (closed keys), so a replay
never loads a file the capture tool did not write.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from martes.config import LOCAL_ROLES, ROLES
from martes.obs.context import RUN_ID_PATTERN
from proving.runner.ids import STEP_ID

__all__ = [
    "RECORDING_SCHEMA",
    "Body",
    "Hop",
    "Provenance",
    "Recording",
    "RecordingInvalid",
    "parse_recording",
]

RECORDING_SCHEMA: Final = "martes.recording/1"
_ZONES: Final = frozenset({"service", "daemon", "internal"})
_DATE: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)
_TS: Final = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", re.ASCII
)
_NAME: Final = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}", re.ASCII)
_DIGEST: Final = re.compile(r"(sha256:)?[0-9a-f]{64}", re.ASCII)
_TEXT: Final = re.compile(r"[\x20-\x7e]{1,200}", re.ASCII)


class RecordingInvalid(ValueError):
    """A recording file does not have the ``martes.recording/1`` shape (names no content)."""


def _require(ok: bool, reason: str) -> None:
    if not ok:
        raise RecordingInvalid(reason)


@dataclass(frozen=True)
class Provenance:
    service: str
    zone: Literal["service", "daemon", "internal"]
    step_id: str
    run_id: str
    captured_on: str
    captured_at: str
    version: str
    role: str | None = None
    model_tag: str | None = None
    digest: str | None = None

    def __post_init__(self) -> None:
        _require(_NAME.fullmatch(self.service) is not None, "provenance_service")
        _require(self.zone in _ZONES, "provenance_zone")
        _require(STEP_ID.fullmatch(self.step_id) is not None, "provenance_step_id")
        _require(RUN_ID_PATTERN.fullmatch(self.run_id) is not None, "provenance_run_id")
        _require(_DATE.fullmatch(self.captured_on) is not None, "provenance_date")
        _require(_TS.fullmatch(self.captured_at) is not None, "provenance_time")
        _require(self.captured_at.startswith(self.captured_on), "provenance_date")
        _require(_TEXT.fullmatch(self.version) is not None, "provenance_version")
        _require(self.role is None or self.role in ROLES, "provenance_role")
        _require(self.model_tag is None or _TEXT.fullmatch(self.model_tag) is not None, "tag")
        _require(self.digest is None or _DIGEST.fullmatch(self.digest) is not None, "digest")
        if self.role in LOCAL_ROLES:
            _require(self.digest is not None and self.model_tag is not None, "local_role_digest")

    def as_dict(self) -> dict[str, Any]:
        return {
            "service": self.service,
            "zone": self.zone,
            "step_id": self.step_id,
            "run_id": self.run_id,
            "captured_on": self.captured_on,
            "captured_at": self.captured_at,
            "version": self.version,
            "role": self.role,
            "model_tag": self.model_tag,
            "digest": self.digest,
        }


@dataclass(frozen=True)
class Body:
    data: bytes

    def as_dict(self) -> dict[str, str]:
        try:
            return {"encoding": "utf-8", "text": self.data.decode("utf-8")}
        except UnicodeDecodeError:
            return {"encoding": "base64", "text": base64.b64encode(self.data).decode("ascii")}

    @staticmethod
    def from_dict(doc: Any) -> Body:
        _require(isinstance(doc, dict) and set(doc) == {"encoding", "text"}, "body_shape")
        text = doc["text"]
        _require(isinstance(text, str), "body_shape")
        if doc["encoding"] == "utf-8":
            return Body(text.encode("utf-8"))
        _require(doc["encoding"] == "base64", "body_encoding")
        try:
            return Body(base64.b64decode(text, validate=True))
        except ValueError:
            raise RecordingInvalid("body_encoding") from None

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def _pairs(value: Any, reason: str) -> tuple[tuple[str, str], ...]:
    _require(isinstance(value, list), reason)
    out: list[tuple[str, str]] = []
    for item in value:
        _require(
            isinstance(item, list) and len(item) == 2 and all(isinstance(x, str) for x in item),
            reason,
        )
        out.append((item[0], item[1]))
    return tuple(out)


@dataclass(frozen=True)
class Hop:
    method: str
    scheme: str
    host: str
    port: int
    path: str
    query: tuple[tuple[str, str], ...]
    request_headers: tuple[tuple[str, str], ...]
    request_body: Body
    address: str
    status: int
    response_headers: tuple[tuple[str, str], ...]
    response_body: Body

    def __post_init__(self) -> None:
        _require(re.fullmatch(r"[A-Z]{3,7}", self.method) is not None, "hop_method")
        _require(self.scheme in ("http", "https"), "hop_scheme")
        _require(1 <= self.port <= 65535, "hop_port")
        _require(self.path.startswith("/"), "hop_path")
        _require(100 <= self.status <= 599, "hop_status")
        ipaddress.ip_address(self.address)

    def as_dict(self) -> dict[str, Any]:
        return {
            "request": {
                "method": self.method,
                "scheme": self.scheme,
                "host": self.host,
                "port": self.port,
                "path": self.path,
                "query": [list(p) for p in self.query],
                "headers": [list(p) for p in self.request_headers],
                "body": self.request_body.as_dict(),
            },
            "address": self.address,
            "response": {
                "status": self.status,
                "headers": [list(p) for p in self.response_headers],
                "body": self.response_body.as_dict(),
            },
        }

    @staticmethod
    def from_dict(doc: Any) -> Hop:
        _require(isinstance(doc, dict) and set(doc) == {"request", "address", "response"}, "hop")
        req, resp = doc["request"], doc["response"]
        _require(
            isinstance(req, dict)
            and set(req)
            == {"method", "scheme", "host", "port", "path", "query", "headers", "body"},
            "hop_request",
        )
        _require(
            isinstance(resp, dict) and set(resp) == {"status", "headers", "body"}, "hop_response"
        )
        _require(isinstance(doc["address"], str), "hop_address")
        for key in ("method", "scheme", "host", "path"):
            _require(isinstance(req[key], str), "hop_request")
        _require(type(req["port"]) is int and type(resp["status"]) is int, "hop_number")
        try:
            return Hop(
                method=req["method"],
                scheme=req["scheme"],
                host=req["host"],
                port=req["port"],
                path=req["path"],
                query=_pairs(req["query"], "hop_query"),
                request_headers=_pairs(req["headers"], "hop_headers"),
                request_body=Body.from_dict(req["body"]),
                address=doc["address"],
                status=resp["status"],
                response_headers=_pairs(resp["headers"], "hop_headers"),
                response_body=Body.from_dict(resp["body"]),
            )
        except ValueError as error:
            if isinstance(error, RecordingInvalid):
                raise
            raise RecordingInvalid("hop_address") from None


@dataclass(frozen=True)
class Recording:
    name: str
    provenance: Provenance
    hops: tuple[Hop, ...]

    def __post_init__(self) -> None:
        _require(_NAME.fullmatch(self.name) is not None, "recording_name")
        _require(bool(self.hops), "recording_empty")

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": RECORDING_SCHEMA,
            "name": self.name,
            "provenance": self.provenance.as_dict(),
            "hops": [h.as_dict() for h in self.hops],
        }

    def serialise(self) -> bytes:
        return (json.dumps(self.as_dict(), sort_keys=True, indent=2) + "\n").encode("utf-8")


def _provenance(doc: Any) -> Provenance:
    keys = {
        "service",
        "zone",
        "step_id",
        "run_id",
        "captured_on",
        "captured_at",
        "version",
        "role",
        "model_tag",
        "digest",
    }
    _require(isinstance(doc, dict) and set(doc) == keys, "provenance_shape")
    for key in keys:
        _require(doc[key] is None or isinstance(doc[key], str), "provenance_shape")
    return Provenance(**doc)


def parse_recording(data: bytes) -> Recording:
    """Parse and check one recording file's bytes (closed shape)."""
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RecordingInvalid("recording_not_json") from None
    _require(
        isinstance(doc, dict) and set(doc) == {"schema", "name", "provenance", "hops"},
        "recording_shape",
    )
    _require(doc["schema"] == RECORDING_SCHEMA, "recording_schema")
    _require(isinstance(doc["name"], str) and isinstance(doc["hops"], list), "recording_shape")
    hops: Sequence[Any] = doc["hops"]
    return Recording(
        name=doc["name"],
        provenance=_provenance(doc["provenance"]),
        hops=tuple(Hop.from_dict(h) for h in hops),
    )
