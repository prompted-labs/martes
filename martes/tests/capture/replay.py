"""The test-only replay transport (design T-5: recordings are "Loaded only by a test-only
transport"; plan S-12b).

``ReplayTransport`` is an ``httpx2.AsyncBaseTransport`` that answers from promoted recordings
and never opens a socket. ``install_replay(transport, replay)`` makes one live ``EgressTransport``
instance send its wire hops to it: every C-04 rule (zone, host, path, method, pass, redirect,
size cap, refusal rows) still runs in the product transport; only the final hop is answered
from the recording. For a ``service``-zone transport it also pins each recorded host to the
address recorded at capture, so a replay makes no DNS lookup.

A request with no matching recorded hop raises ``ReplayMiss`` (not an ``httpx2`` error, so the
product does not turn it into a dependency outage). Matching is exact: method, host, port, path,
query (after the capture scrub) and the SHA-256 of the body.
"""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Iterable
from pathlib import Path
from typing import Final

import httpx2

from capture.recording import Hop, Recording, parse_recording
from capture.scrub import scrub_query
from martes.egress import EgressTransport

__all__ = ["ReplayMiss", "ReplayTransport", "install_replay", "load_recordings"]

_INNER_METHOD: Final = "_inner_for"
_PINS: Final = "_pins"

_Key = tuple[str, str, int, str, tuple[tuple[str, str], ...], str]


class ReplayMiss(Exception):
    """No recorded hop matches the request (names no request content)."""


def load_recordings(directory: Path) -> tuple[Recording, ...]:
    """Every ``*.json`` recording in ``directory`` (sorted), each checked by its parser."""
    return tuple(parse_recording(p.read_bytes()) for p in sorted(directory.glob("*.json")))


def _key(
    method: str, host: str, port: int, path: str, query: Iterable[tuple[str, str]], body: bytes
) -> _Key:
    return (
        method,
        host.lower(),
        port,
        path,
        tuple(scrub_query(query)),
        hashlib.sha256(body).hexdigest(),
    )


class ReplayTransport(httpx2.AsyncBaseTransport):
    """Answers wire requests from recorded hops, in recorded order per identical request."""

    def __init__(self, recordings: Iterable[Recording]) -> None:
        self._hops: dict[_Key, list[Hop]] = {}
        self.served = 0
        for recording in recordings:
            for hop in recording.hops:
                key = _key(
                    hop.method, hop.host, hop.port, hop.path, hop.query, hop.request_body.data
                )
                self._hops.setdefault(key, []).append(hop)

    def hops(self) -> tuple[Hop, ...]:
        return tuple(h for hops in self._hops.values() for h in hops)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        body = await request.aread()
        netloc = request.headers.get("host", "")
        host, _, port_text = netloc.rpartition(":")
        if not host or not port_text.isdigit():
            host = netloc
            port = request.url.port or (443 if request.url.scheme == "https" else 80)
        else:
            port = int(port_text)
        key = _key(
            request.method, host, port, request.url.path, request.url.params.multi_items(), body
        )
        queue = self._hops.get(key)
        if not queue:
            raise ReplayMiss("no recorded hop for this request")
        hop = queue.pop(0) if len(queue) > 1 else queue[0]
        self.served += 1
        return httpx2.Response(
            hop.status,
            headers=list(hop.response_headers),
            content=hop.response_body.data,
            request=request,
        )


def install_replay(transport: EgressTransport, replay: ReplayTransport) -> None:
    """Send ``transport``'s wire hops to ``replay`` (and pin recorded service hosts)."""
    if not isinstance(transport, EgressTransport) or not isinstance(replay, ReplayTransport):
        raise TypeError("install_replay takes an EgressTransport and a ReplayTransport")
    if getattr(transport, _INNER_METHOD, None) is None or not isinstance(
        getattr(transport, _PINS, None), dict
    ):
        raise TypeError("transport_shape_unknown")
    setattr(transport, _INNER_METHOD, lambda _key: replay)
    if transport.zone_name == "service":
        pins: dict[tuple[str, int], object] = getattr(transport, _PINS)
        for hop in replay.hops():
            pins.setdefault((hop.host, hop.port), ipaddress.ip_address(hop.address))
