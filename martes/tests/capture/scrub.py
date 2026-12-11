"""The scrub rules and the in-memory checks (design T-5 "Test recordings", T-8 "Capture tool";
CP-D0 C5; plan S-12b).

**At capture** (``scrub_request_headers``, ``scrub_response_headers``, ``scrub_query``):

* request headers are dropped except ``KEPT_REQUEST_HEADERS``, so every auth header
  (``authorization``, ``x-api-key``, cookies and the rest) and every header that can carry a
  contact address (``user-agent``, ``from``) is gone before anything is written;
* response headers are dropped except ``KEPT_RESPONSE_HEADERS`` (no ``set-cookie``);
* contact query parameters (``mailto``, ``email``, ``contact``) are dropped;
* the ``origin`` value of a JSON response body is redacted (``redact_origin``; FU-M0-59).

``key_named_flag`` / ``key_named_hits`` are the name-based ``*_KEY=`` argv flag (FU-M0-60): they
name the words of a command line that carry a value under a ``*_KEY`` variable name, for the
runner's command-log shaping to redact and count beside its value-based check.

**Before promotion and before any record is written** (``credential_hits``,
``never_fixture_hits``): the bytes are checked in memory for every credential value present in
the environment, in its raw, JSON-escaped and percent-encoded forms, and for the text of every
``persist_text: never`` fixture. The functions return names only (a variable or a fixture id),
never a value. A credential value too short to check reliably (under ``MIN_CHECKABLE``
characters) is itself reported, so the check fails closed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from functools import lru_cache
from typing import Final
from urllib.parse import quote

from martes.fixtures.loader import package_fixture_manifest
from proving.runner.canary_env import credential_values

__all__ = [
    "CONTACT_PARAMETERS",
    "KEPT_REQUEST_HEADERS",
    "KEPT_RESPONSE_HEADERS",
    "MIN_CHECKABLE",
    "ORIGIN_PLACEHOLDER",
    "credential_hits",
    "forms_of",
    "key_named_flag",
    "key_named_hits",
    "never_fixture_hits",
    "redact_origin",
    "scrub_query",
    "scrub_request_headers",
    "scrub_response_headers",
]

KEPT_REQUEST_HEADERS: Final = frozenset({"accept", "content-type"})
KEPT_RESPONSE_HEADERS: Final = frozenset({"content-type", "location", "retry-after"})
CONTACT_PARAMETERS: Final = frozenset({"mailto", "email", "contact"})
MIN_CHECKABLE: Final = 8
_TOKEN: Final = re.compile(r"CANARY-[0-9a-z]{20,}", re.ASCII)


def _kept(headers: Iterable[tuple[str, str]], names: frozenset[str]) -> list[tuple[str, str]]:
    return [(k.lower(), v) for k, v in headers if k.lower() in names]


def scrub_request_headers(headers: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    return _kept(headers, KEPT_REQUEST_HEADERS)


def scrub_response_headers(headers: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    return _kept(headers, KEPT_RESPONSE_HEADERS)


def scrub_query(pairs: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(k, v) for k, v in pairs if k.lower() not in CONTACT_PARAMETERS]


ORIGIN_PLACEHOLDER: Final = "<redacted>"
_ORIGIN_VALUE: Final = re.compile(rb'("origin"\s*:\s*)"(?:[^"\\]|\\.)*"')
# A value named under a ``*_KEY``: ``NAME_KEY=value``, prefixed ``-NAME_KEY=value`` or
# ``--NAME_KEY=value``, or the joined flag ``--env=NAME_KEY=value`` / ``-e=NAME_KEY=value``
# (S-62a F-05). Only the name is captured, never the value.
_KEY_NAMED_WORD: Final = re.compile(
    r"(?:-{1,2}[A-Za-z_][A-Za-z0-9_]*=)?-{0,2}([A-Za-z_][A-Za-z0-9_]*_KEY)=(.+)",
    re.ASCII | re.I | re.S,
)


def redact_origin(data: bytes) -> bytes:
    """``data`` with every string ``origin`` value of a JSON object body replaced (FU-M0-59).

    The PT-0 echo host returns the caller's public address as ``origin``; a staged recording must
    not hold it. Bytes that are not a JSON object with a string ``origin`` are returned as they
    came. The edit is made in place on the text, so the rest of the body is byte-identical; if
    that edit does not leave a top-level ``origin`` equal to the placeholder (an unusual
    spelling), the body is re-serialised with the field replaced instead, never passed on.
    """
    try:
        payload = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        return data
    if not isinstance(payload, dict) or not isinstance(payload.get("origin"), str):
        return data
    replaced = _ORIGIN_VALUE.sub(rb'\1"' + ORIGIN_PLACEHOLDER.encode("ascii") + rb'"', data)
    try:
        again = json.loads(replaced)
    except (ValueError, UnicodeDecodeError):
        again = None
    if isinstance(again, dict) and again.get("origin") == ORIGIN_PLACEHOLDER:
        return replaced
    return json.dumps({**payload, "origin": ORIGIN_PLACEHOLDER}).encode("utf-8")


def key_named_flag(word: str) -> str | None:
    """The variable name if ``word`` is a ``NAME_KEY=value`` argv word with a value, else None.

    The name-based flag (FU-M0-60): the evidence secret counter is value-based, so a key passed
    on a command line under a ``*_KEY`` name that is not in the credential set would go
    unflagged. A leading ``-`` or ``--`` is allowed, and so is a joined flag carrying the pair
    (``--env=NAME_KEY=value``, ``-e=NAME_KEY=value``; S-62a F-05). Only the name is returned,
    never the value.
    """
    match = _KEY_NAMED_WORD.fullmatch(word)
    return match.group(1) if match is not None else None


def key_named_hits(argv: Iterable[str]) -> list[str]:
    """The names of the ``NAME_KEY=value`` words of ``argv``, in order (names only)."""
    return [name for word in argv if (name := key_named_flag(word)) is not None]


def forms_of(value: str) -> frozenset[bytes]:
    """The byte forms a value can take in a recording: raw, JSON-escaped, percent-encoded."""
    escaped = json.dumps(value, ensure_ascii=True)[1:-1]
    forms = {value.encode("utf-8"), escaped.encode("ascii"), quote(value, safe="").encode("ascii")}
    return frozenset(f for f in forms if f)


def credential_hits(data: bytes, environ: Mapping[str, str]) -> list[str]:
    """Names of the credential variables in ``environ`` whose value occurs in ``data``."""
    hits: list[str] = []
    for name, value in credential_values(environ).items():
        if len(value.strip()) < MIN_CHECKABLE:
            if value:
                hits.append(name)
            continue
        if any(form in data for form in forms_of(value)):
            hits.append(name)
    return hits


@lru_cache(maxsize=1)
def _never_fixture_forms() -> tuple[tuple[str, frozenset[bytes]], ...]:
    manifest = package_fixture_manifest()
    out: list[tuple[str, frozenset[bytes]]] = []
    for fixture_id in manifest.ids():
        if manifest.get(fixture_id).persist_text != "never":
            continue
        part = manifest.load(fixture_id)
        if not part.is_text:
            continue
        text = part.text()
        forms: set[bytes] = set(forms_of(text.strip()))
        for token in _TOKEN.findall(text):
            forms |= forms_of(token)
        out.append((fixture_id, frozenset(forms)))
    return tuple(out)


def never_fixture_hits(data: bytes) -> list[str]:
    """Ids of the ``persist_text: never`` fixtures whose text or canary token occurs in
    ``data``."""
    return [fid for fid, forms in _never_fixture_forms() if any(f in data for f in forms)]
