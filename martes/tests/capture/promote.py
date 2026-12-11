"""Promotion: staged recording -> ``recordings/<step_id>/`` through the scrub check (C5; T-5).

``promote(staged)`` reads the staged file's bytes once, into memory, and refuses promotion
(``PromotionRefused``, naming a variable or fixture id, never a value) unless all hold:

* the bytes parse as ``martes.recording/1`` (``capture.recording.parse_recording``);
* no credential value present in the environment occurs in them, in raw, JSON-escaped or
  percent-encoded form (``capture.scrub.credential_hits``): "the staged bytes are checked in
  memory for every real credential value in the environment" (plan S-12b);
* no ``persist_text: never`` fixture text or canary token occurs in them
  (``capture.scrub.never_fixture_hits``);
* no request header outside the kept set survived, and no contact parameter is in a query;
* no global IPv4 or IPv6 literal occurs in any body, path, query or header value, other than a
  hop's own recorded pinned service ``address`` (S28-06: an echo service such as httpbin
  returns the caller's public IP as ``origin``). Documentation, private, loopback and other
  non-global addresses pass. Staging is git-ignored and may hold it transiently;
* the destination does not exist yet (recordings are never overwritten).

The promoted file holds exactly the checked bytes. The staged file is left in place: staging is
a sink-set member and is cleared by the run, not here.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Final

from capture.recording import Recording, RecordingInvalid, parse_recording
from capture.scrub import (
    CONTACT_PARAMETERS,
    KEPT_REQUEST_HEADERS,
    KEPT_RESPONSE_HEADERS,
    credential_hits,
    never_fixture_hits,
)
from proving.runner.ids import check_step_id

__all__ = ["RECORDINGS_ROOT", "PromotionRefused", "global_ip_literals", "promote"]

RECORDINGS_ROOT: Final = Path(__file__).resolve().parents[1] / "recordings"


_IPV4: Final = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])", re.ASCII)
_IPV6: Final = re.compile(
    r"(?<![0-9A-Za-z:.])(?=[0-9A-Fa-f:.]*:[0-9A-Fa-f.]*:)[0-9A-Fa-f:.]{2,45}(?:%[0-9A-Za-z]+)?"
    r"(?![0-9A-Za-z:.])",
    re.ASCII,
)


def _texts(recording: Recording) -> Iterator[str]:
    for hop in recording.hops:
        yield hop.path
        for pairs in (hop.query, hop.request_headers, hop.response_headers):
            for _, value in pairs:
                yield value
        for body in (hop.request_body, hop.response_body):
            yield body.data.decode("latin-1")


def global_ip_literals(recording: Recording) -> list[str]:
    """Global IP literals in ``recording`` (bodies, paths, queries, header values) other than
    a hop's pinned ``address``; returned for counting only, never printed by ``promote``."""
    pinned: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for hop in recording.hops:
        try:
            pinned.add(ipaddress.ip_address(hop.address))
        except ValueError:
            pass
    found: list[str] = []
    for text in _texts(recording):
        for pattern in (_IPV4, _IPV6):
            for match in pattern.finditer(text):
                candidate = match.group(0).split("%", 1)[0]
                try:
                    address = ipaddress.ip_address(candidate)
                except ValueError:
                    continue
                mapped = getattr(address, "ipv4_mapped", None)
                effective = mapped if mapped is not None else address
                if effective.is_global and effective not in pinned and address not in pinned:
                    found.append(candidate)
    return found


class PromotionRefused(Exception):
    """Promotion refused; ``name`` is a variable name or fixture id when one is involved."""

    def __init__(self, reason_code: str, name: str | None = None) -> None:
        self.reason_code = reason_code
        self.name = name
        super().__init__(reason_code if name is None else f"{reason_code}: {name}")


def promote(
    staged: Path,
    *,
    recordings_root: Path = RECORDINGS_ROOT,
    environ: Mapping[str, str] | None = None,
) -> Path:
    """Check ``staged`` in memory and copy its bytes to ``recordings/<step_id>/<name>.json``."""
    data = staged.read_bytes()
    try:
        recording = parse_recording(data)
    except RecordingInvalid as error:
        raise PromotionRefused("recording_invalid", str(error)) from None
    hits = credential_hits(data, os.environ if environ is None else environ)
    if hits:
        raise PromotionRefused("credential_value_present", hits[0])
    never = never_fixture_hits(data)
    if never:
        raise PromotionRefused("persist_text_never_present", never[0])
    for hop in recording.hops:
        if any(k not in KEPT_REQUEST_HEADERS for k, _ in hop.request_headers):
            raise PromotionRefused("request_header_not_scrubbed")
        if any(k not in KEPT_RESPONSE_HEADERS for k, _ in hop.response_headers):
            raise PromotionRefused("response_header_not_scrubbed")
        if any(k.lower() in CONTACT_PARAMETERS for k, _ in hop.query):
            raise PromotionRefused("contact_parameter_present")
    if global_ip_literals(recording):
        raise PromotionRefused("global_ip_literal_present")
    step = check_step_id(recording.provenance.step_id)
    target = recordings_root / step / f"{recording.name}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    except FileExistsError:
        raise PromotionRefused("recording_exists") from None
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return target
