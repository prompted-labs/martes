"""The read-only daemon observer (G1 amendment 1 sections 3.1 and 4; plan S-52a; L9).

PT-10 needs four facts from the daemon that the product's classifier call does not hand back:
which tags exist and with what digest (``GET /api/tags``), the daemon version
(``GET /api/version``), what is resident in memory (``GET /api/ps``), and a model's build
identity, licence and thinking settings (``POST /api/show``). This observer makes exactly
those requests and **nothing else**:

* the allowlist is four ``(method, path)`` pairs; any other route is refused *before a connection
  is opened* (``observer_route_refused``);
* ``POST /api/show`` may name only the tags the observer was built with (the two classifier tags and
  the embedding tag); any other name is refused (``observer_show_tag_refused``);
* no body is sent except the ``{"model": <tag>}`` of a show request; no header carries a credential;
* a reply is read to a size cap and reduced to **closed facts** (names, digests, sizes, booleans, a
  licence hash). Nothing here pulls, loads, unloads, copies, deletes or changes anything, so
  L9 holds: no ``/api/pull``, ``/api/generate``, ``/api/chat``, ``/api/create``, ``/api/copy``,
  ``/api/delete`` and no ``keep_alive`` field exist in this module.

Test code only. Offline tests point it at a loopback listener in the test process; it never assumes
the daemon's default port.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import urlsplit

from proving.runner.errors import RunnerRefused

__all__ = [
    "ALLOWED_ROUTES",
    "PsEntry",
    "ReadOnlyObserver",
    "ShowFacts",
    "TagFacts",
]

ALLOWED_ROUTES: Final = frozenset(
    {("GET", "/api/tags"), ("GET", "/api/version"), ("GET", "/api/ps"), ("POST", "/api/show")}
)
MAX_BODY_BYTES: Final = 8 * 1024 * 1024
_TOKEN: Final = re.compile(r"[A-Za-z0-9._:/+@=-]{1,96}", re.ASCII)
_DIGEST: Final = re.compile(r"(?:sha256:)?([0-9a-f]{64})", re.ASCII)


def _refuse(reason: str, name: str | None = None) -> RunnerRefused:
    return RunnerRefused(reason, name)


def _digest(value: object) -> str | None:
    if type(value) is not str:
        return None
    match = _DIGEST.fullmatch(value.strip())
    return match.group(1) if match else None


def _token(value: object) -> str | None:
    return value if type(value) is str and _TOKEN.fullmatch(value) else None


def _size(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _non_empty(value: object) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, str | list | dict):
        return bool(value) and (not isinstance(value, str) or bool(value.strip()))
    return True


@dataclass(frozen=True)
class TagFacts:
    """One ``/api/tags`` entry, reduced."""

    name: str
    digest: str | None
    size: int | None
    remote_fields_present: tuple[str, ...]


@dataclass(frozen=True)
class PsEntry:
    """One ``/api/ps`` entry (a resident model), reduced."""

    name: str
    digest: str | None
    size: int | None
    size_vram: int | None


@dataclass(frozen=True)
class ShowFacts:
    """One ``/api/show`` reply, reduced to build identity facts (never the licence text)."""

    tag: str
    details: Mapping[str, str]
    capabilities: tuple[str, ...]
    thinking_values: tuple[str, ...]
    licence_sha256: str | None
    remote_fields_present: tuple[str, ...]


class ReadOnlyObserver:
    """See the module docstring. ``base_url`` is ``http://host:port``, nothing after the port."""

    def __init__(self, base_url: str, *, show_tags: Collection[str], timeout: float = 10.0) -> None:
        parts = urlsplit(base_url)
        if (
            parts.scheme != "http"
            or not parts.hostname
            or parts.port is None
            or parts.path not in ("", "/")
            or parts.query
            or parts.fragment
            or parts.username
            or parts.password
        ):
            raise _refuse("observer_endpoint_invalid")
        tags = tuple(show_tags)
        if not tags or any(_token(t) is None for t in tags):
            raise _refuse("observer_show_tags_invalid")
        self._host = parts.hostname
        self._port = parts.port
        self._timeout = timeout
        self._show_tags = frozenset(tags)
        self.requests_made = 0

    # ------------------------------------------------------------------ the one transport

    def _request(self, method: str, path: str, body: bytes | None = None) -> bytes:
        if (method, path) not in ALLOWED_ROUTES:
            raise _refuse("observer_route_refused", f"{method} {path}")
        connection = http.client.HTTPConnection(self._host, self._port, timeout=self._timeout)
        headers = {"content-type": "application/json"} if body is not None else {}
        try:
            try:
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
                data = response.read(MAX_BODY_BYTES + 1)
                status = response.status
            except (OSError, http.client.HTTPException):
                raise _refuse("observer_unreachable") from None
        finally:
            connection.close()
        self.requests_made += 1
        if status != 200:
            raise _refuse("observer_status_not_ok")
        if len(data) > MAX_BODY_BYTES:
            raise _refuse("observer_body_too_large")
        return data

    @staticmethod
    def _reduce_thinking_values(values: object) -> tuple[str, ...]:
        """Reduce ``thinking.values`` to the plan's lowercase vocabulary (qc_report § 6).

        The daemon reports setting *names*: strings matching ``_token`` are kept as-is, a JSON
        boolean is normalised to ``"true"``/``"false"`` (qwen3:4b reports ``{"values": [true]}``),
        and anything else is dropped — the reduction stays a closed fact either way.
        """
        if not isinstance(values, list):
            return ()
        out: list[str] = []
        for value in values:
            if type(value) is bool:
                out.append("true" if value else "false")
            elif isinstance(value, str) and _token(value) is not None:
                out.append(value)
        return tuple(out)

    @staticmethod
    def _json(data: bytes) -> dict[str, Any]:
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise _refuse("observer_body_not_json") from None
        if not isinstance(document, dict):
            raise _refuse("observer_body_shape")
        return document

    def raw(self, method: str, path: str) -> bytes:
        """A bodyless request on an allowlisted route (``POST /api/show`` needs ``show``)."""
        if (method, path) == ("POST", "/api/show"):
            raise _refuse("observer_route_refused", "show_needs_tag")
        return self._request(method, path)

    # ------------------------------------------------------------------ the four reads

    def tags(self) -> tuple[TagFacts, ...]:
        document = self._json(self._request("GET", "/api/tags"))
        models = document.get("models")
        if not isinstance(models, list):
            raise _refuse("observer_body_shape")
        out: list[TagFacts] = []
        for item in models:
            if not isinstance(item, dict):
                raise _refuse("observer_body_shape")
            name = item.get("name")
            if type(name) is not str or not name:
                raise _refuse("observer_body_shape")
            remote = tuple(
                sorted(
                    k
                    for k, v in item.items()
                    if isinstance(k, str) and k.startswith("remote_") and _non_empty(v)
                )
            )
            out.append(TagFacts(name, _digest(item.get("digest")), _size(item.get("size")), remote))
        return tuple(out)

    def version(self) -> str:
        value = self._json(self._request("GET", "/api/version")).get("version")
        token = _token(value)
        if token is None:
            raise _refuse("observer_body_shape")
        return token

    def ps(self) -> tuple[PsEntry, ...]:
        document = self._json(self._request("GET", "/api/ps"))
        models = document.get("models", [])
        if not isinstance(models, list):
            raise _refuse("observer_body_shape")
        out: list[PsEntry] = []
        for item in models:
            if not isinstance(item, dict) or type(item.get("name")) is not str:
                raise _refuse("observer_body_shape")
            out.append(
                PsEntry(
                    item["name"],
                    _digest(item.get("digest")),
                    _size(item.get("size")),
                    _size(item.get("size_vram")),
                )
            )
        return tuple(out)

    def show(self, tag: str) -> ShowFacts:
        if tag not in self._show_tags:
            raise _refuse("observer_show_tag_refused")
        body = json.dumps({"model": tag}, separators=(",", ":")).encode("ascii")
        document = self._json(self._request("POST", "/api/show", body))
        raw_details = document.get("details")
        details: dict[str, str] = {}
        if isinstance(raw_details, dict):
            for key in ("family", "parameter_size", "quantization_level", "format"):
                value = _token(raw_details.get(key))
                if value is not None:
                    details[key] = value
        caps = document.get("capabilities")
        capabilities = tuple(sorted(c for c in caps if _token(c))) if isinstance(caps, list) else ()
        thinking = document.get("thinking")
        values = thinking.get("values") if isinstance(thinking, dict) else None
        thinking_values = self._reduce_thinking_values(values)
        licence = document.get("license")
        licence_sha = (
            hashlib.sha256(licence.encode("utf-8")).hexdigest() if type(licence) is str else None
        )
        remote = tuple(
            sorted(
                k
                for k, v in document.items()
                if isinstance(k, str) and k.startswith("remote_") and _non_empty(v)
            )
        )
        return ShowFacts(tag, details, capabilities, thinking_values, licence_sha, remote)
