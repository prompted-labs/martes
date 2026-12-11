"""Closed classification of a daemon refusal of ``POST /api/copy`` (S-18 pin 7; fixL8).

A failed copy records two facts and nothing else: the HTTP status, and an ``error_class`` drawn
from the closed set ``COPY_ERROR_CLASSES``. The body text is never kept. The one exception is a
fixed daemon string pinned **by value** here, compared for exact equality after it is built
from the copy's own source name (a constant of ``admin.names``), so a match reveals nothing the
caller did not send:

* ``source_not_found`` -- ``{"error": "model '<source>' not found"}``, the daemon's not-found
  text (Ollama v0.40.0 ``routes.go``, S-12a interop note).

Every other body maps to a shape class: ``empty_body``, ``not_json``, ``json_not_object``,
``json_without_error``, ``error_not_text``, ``error_text_unpinned`` (an ``error`` string that
matches no pin: present, not recorded), or ``body_too_large``. A status outside 100..599 is
recorded as ``None``.
"""

from __future__ import annotations

import json
from typing import Final

import httpx2

__all__ = ["COPY_ERROR_CLASSES", "MAX_ERROR_BODY", "classify_copy_failure"]

MAX_ERROR_BODY: Final = 4096
COPY_ERROR_CLASSES: Final = frozenset(
    {
        "source_not_found",
        "empty_body",
        "not_json",
        "json_not_object",
        "json_without_error",
        "error_not_text",
        "error_text_unpinned",
        "body_too_large",
    }
)


def _status(response: httpx2.Response) -> int | None:
    code = response.status_code
    return code if isinstance(code, int) and 100 <= code <= 599 else None


def _error_class(body: bytes, *, source: str) -> str:
    if not body:
        return "empty_body"
    if len(body) > MAX_ERROR_BODY:
        return "body_too_large"
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return "not_json"
    if not isinstance(payload, dict):
        return "json_not_object"
    if "error" not in payload:
        return "json_without_error"
    text = payload["error"]
    if not isinstance(text, str):
        return "error_not_text"
    if text == f"model '{source}' not found":
        return "source_not_found"
    return "error_text_unpinned"


def classify_copy_failure(response: httpx2.Response, *, source: str) -> tuple[int | None, str]:
    """(HTTP status, closed error class) for a copy the daemon did not accept."""
    try:
        body = response.read()
    except httpx2.HTTPError:
        body = b""
    return _status(response), _error_class(body, source=source)
