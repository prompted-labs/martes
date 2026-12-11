"""The capture tool: record calls through a live C-04 transport into staging (plan S-12b; T-5).

``capture_calls(transport, ...)`` instruments one ``EgressTransport`` instance for the duration
of a block. Every hop the transport sends (after C-04's own checks: zone rules, pinning,
redirect handling, its own header stripping) is recorded with its response; nothing about the
transport's behaviour changes. On a clean exit the hops become one ``martes.recording/1`` file in
the staging tree, ``staging/<step_id>/<run_id>/recordings/<name>.json``. Staged files reach
``recordings/<step_id>/`` only through ``capture.promote``.

**Refused, never captured** (T-5: "Calls with ``persist_text: never`` or ``RequestDerived``
content never captured"; T-8 "refuses tainted and ``persist_text: never`` calls"):

* a block declared ``persist_text="never"``, or ``payload_class="request_derived"``;
* any hop sent while the call context holds a pass whose ``persist_text`` is ``never`` or whose
  payload class is ``request_derived`` (read with ``martes.egress.current_pass``), or a pass that
  does not state them (fail closed);
* any hop sent inside a ``martes.evidence.fetch_scope``: an outbound body built from a
  ``QuerySpec`` is tainted for capture (A21, MF-14), read per hop with
  ``martes.evidence.fetch_taint_refusal`` (reason ``request_derived``);
* any block or hop in the **triage or eval lane** (MF-14: "no capture in live triage or eval"),
  where capture is off by a switch (``capture_lane`` in process, or ``MARTES_PROVING_LANE`` in
  the environment); an unrecognised lane value fails closed (``capture_lane_unknown``);
* a body that is not exactly ``bytes``.

The ``origin`` field of a JSON response body (the PT-0 echo host returns the caller's public
address there) is redacted at staging (FU-M0-59, ``capture.scrub.redact_origin``), so the host's
address never reaches the staging tree.

A refused block raises ``CaptureRefused`` and writes nothing. Auth headers, every other request
header outside ``KEPT_REQUEST_HEADERS``, ``set-cookie`` and the contact query parameters are
dropped at capture (``capture.scrub``).

The instrumentation replaces the instance attribute ``_exchange`` (C-04's one-hop wire method)
and restores it on exit. A rename in C-04 makes ``capture_calls`` refuse loudly
(``transport_shape_unknown``) rather than capture nothing.
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal

import httpx2

from capture.recording import Body, Hop, Provenance, Recording
from capture.scrub import (
    redact_origin,
    scrub_query,
    scrub_request_headers,
    scrub_response_headers,
)
from martes.egress import EgressTransport, current_pass
from martes.evidence import fetch_taint_refusal
from proving.runner.ids import check_run_id, check_step_id

__all__ = [
    "CAPTURE_LANES",
    "CAPTURE_OFF_LANES",
    "LANE_ENV",
    "STAGING_ROOT",
    "CaptureRefused",
    "CaptureSession",
    "capture_calls",
    "capture_lane",
    "capture_lane_refusal",
    "staged_path",
    "utc_stamp",
]

TESTS_ROOT: Final = Path(__file__).resolve().parents[1]
STAGING_ROOT: Final = TESTS_ROOT / "staging"
_WIRE_METHOD: Final = "_exchange"

LANE_ENV: Final = "MARTES_PROVING_LANE"
"""The process-level lane name, set by the runner for a triage or eval invocation (MF-14)."""
CAPTURE_OFF_LANES: Final = frozenset({"triage", "eval"})
"""Lanes where capture is switched off: a request-derived run may never be recorded."""
CAPTURE_LANES: Final = frozenset({"fixture"})
"""The only lane where capture may run (shipped fixtures and the PT-0 echo host)."""

_lane: ContextVar[str | None] = ContextVar("martes_capture_lane", default=None)


def _lane_refusal(lane: str | None) -> str | None:
    if lane is None or lane == "":
        return None
    if lane in CAPTURE_OFF_LANES:
        return "capture_off_lane"
    if lane in CAPTURE_LANES:
        return None
    return "capture_lane_unknown"


def capture_lane_refusal(environ: Mapping[str, str] | None = None) -> str | None:
    """Why capture is off here, or ``None``: the in-process lane, then ``MARTES_PROVING_LANE``.

    Both are read, so a lane named in either place switches capture off; neither one can
    switch it back on while the other names an off lane.
    """
    env = os.environ if environ is None else environ
    return _lane_refusal(_lane.get()) or _lane_refusal(env.get(LANE_ENV))


@contextmanager
def capture_lane(lane: str) -> Iterator[str]:
    """Bind the lane for the calls made inside the block (``triage`` and ``eval`` switch off)."""
    token = _lane.set(lane)
    try:
        yield lane
    finally:
        _lane.reset(token)


class CaptureRefused(Exception):
    """A capture was refused; nothing was written. Carries a reason code only."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


def staged_path(staging_root: Path, provenance: Provenance, name: str) -> Path:
    step = check_step_id(provenance.step_id)
    run = check_run_id(provenance.run_id)
    return staging_root / step / run / "recordings" / f"{name}.json"


def _pass_refusal() -> str | None:
    granted = current_pass()
    if granted is None:
        return None
    persist = getattr(granted, "persist_text", None)
    payload = getattr(granted, "payload_class", None)
    if persist not in ("never", "allowed") or not isinstance(payload, str):
        return "pass_undeclared"
    if persist == "never":
        return "persist_text_never"
    if payload == "request_derived":
        return "request_derived"
    return None


def _hop_refusal() -> str | None:
    """The per-hop refusal: the lane switch, then the call's pass, then the fetch taint.

    ``fetch_taint_refusal`` (S-43) is ``request_derived`` while a ``QuerySpec``-derived fetch body
    is on the wire, so a hop sent inside a ``fetch_scope`` is refused (A21, MF-14).
    """
    return capture_lane_refusal() or _pass_refusal() or fetch_taint_refusal()


@dataclass
class CaptureSession:
    """The hops captured in one block; ``refusal`` is set by the first refused hop."""

    name: str
    provenance: Provenance
    hops: list[Hop] = field(default_factory=list)
    refusal: str | None = None
    staged: Path | None = None

    def recording(self) -> Recording:
        return Recording(name=self.name, provenance=self.provenance, hops=tuple(self.hops))


def _hop(out: Any, response: httpx2.Response) -> Hop:
    url: httpx2.URL = out.url
    body = out.body
    if type(body) is not bytes:
        raise CaptureRefused("body_not_bytes")
    query = [(k, v) for k, v in url.params.multi_items()]
    return Hop(
        method=str(out.method),
        scheme=url.scheme,
        host=(url.host or "").lower(),
        port=url.port if url.port is not None else (443 if url.scheme == "https" else 80),
        path=url.path,
        query=tuple(scrub_query(query)),
        request_headers=tuple(scrub_request_headers(out.headers.multi_items())),
        request_body=Body(body),
        address=str(out.address),
        status=response.status_code,
        response_headers=tuple(scrub_response_headers(response.headers.multi_items())),
        response_body=Body(redact_origin(response.content)),
    )


def _write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


@contextmanager
def capture_calls(
    transport: EgressTransport,
    *,
    name: str,
    provenance: Provenance,
    persist_text: Literal["never", "allowed"],
    payload_class: Literal["fixture", "paper", "request_derived", "none"],
    staging_root: Path = STAGING_ROOT,
) -> Iterator[CaptureSession]:
    """Record every hop ``transport`` sends inside the block; stage them on a clean exit."""
    if not isinstance(transport, EgressTransport):
        raise CaptureRefused("transport_not_egress")
    if persist_text == "never":
        raise CaptureRefused("persist_text_never")
    if persist_text != "allowed":
        raise CaptureRefused("persist_text_undeclared")
    if payload_class == "request_derived":
        raise CaptureRefused("request_derived")
    lane = capture_lane_refusal()
    if lane is not None:
        raise CaptureRefused(lane)
    if provenance.zone != transport.zone_name:
        raise CaptureRefused("provenance_zone_mismatch")
    original = getattr(transport, _WIRE_METHOD, None)
    if original is None or _WIRE_METHOD in vars(transport):
        raise CaptureRefused("transport_shape_unknown")
    target = staged_path(staging_root, provenance, name)
    if target.exists():
        raise CaptureRefused("recording_exists")
    session = CaptureSession(name=name, provenance=provenance)
    wire: Callable[[Any], Awaitable[httpx2.Response]] = original

    async def recorded(out: Any) -> httpx2.Response:
        refusal = _hop_refusal()
        if refusal is not None and session.refusal is None:
            session.refusal = refusal
        response = await wire(out)
        if session.refusal is None:
            try:
                session.hops.append(_hop(out, response))
            except CaptureRefused as error:
                session.refusal = error.reason_code
        return response

    setattr(transport, _WIRE_METHOD, recorded)
    try:
        yield session
    finally:
        delattr(transport, _WIRE_METHOD)
    if session.refusal is not None:
        raise CaptureRefused(session.refusal)
    if not session.hops:
        raise CaptureRefused("nothing_captured")
    _write_new(target, session.recording().serialise())
    session.staged = target


def utc_stamp(moment: datetime | None = None) -> tuple[str, str]:
    """``(captured_on, captured_at)`` for a provenance block, in UTC."""
    now = (moment or datetime.now(UTC)).astimezone(UTC)
    stamp = now.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return stamp[:10], stamp
