"""Named evidence errors (design T-4 "Named errors"; plan S-43).

Each carries a fixed snake_case ``reason_code`` and a fixed message. Messages never embed a path,
a value, a query term or any input: a ``QuerySpec`` is interpret output and therefore tainted
(A21), so an error that quoted its terms would put request-derived text into a log or a span.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "CasCorrupt",
    "CasRefused",
    "EvidenceError",
    "EvidenceQueryUnderspecified",
    "SnapshotMismatch",
]

_QUERY_MESSAGES: Final = {
    "no_required_elements": "the query names no required element, so no source can be asked",
    "too_many_required_elements": "the query names more required elements than a source accepts",
}
_CAS_MESSAGES: Final = {
    "request_derived": "request-derived content is never stored in the content store",
    "tainted": "tainted content is never stored in the content store",
    "not_bytes": "the content store takes bytes only",
    "kind_unknown": "the content store does not take this kind of content",
    "digest_invalid": "a content digest is 64 lowercase hex characters",
}


class EvidenceError(Exception):
    """Base of the evidence errors. ``reason_code`` names the failure; messages are fixed."""

    reason_code: str = "evidence_error"


class EvidenceQueryUnderspecified(EvidenceError):
    """The ``QuerySpec`` gives the fetch nothing a source can be asked with."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _QUERY_MESSAGES:
            raise ValueError("unknown query reason code")
        super().__init__(_QUERY_MESSAGES[reason_code])
        self.reason_code = reason_code


class CasRefused(EvidenceError):
    """The content store refused a write; nothing was stored."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in _CAS_MESSAGES:
            raise ValueError("unknown content store reason code")
        super().__init__(_CAS_MESSAGES[reason_code])
        self.reason_code = reason_code


class CasCorrupt(EvidenceError):
    """A stored object does not hash to its own name, or a stored name is not a regular file."""

    reason_code = "cas_corrupt"

    def __init__(self) -> None:
        super().__init__("a content store object does not match its digest")


class SnapshotMismatch(EvidenceError):
    """A stored snapshot does not hash to its own id, or its members are not what was frozen."""

    reason_code = "snapshot_mismatch"

    def __init__(self) -> None:
        super().__init__("a stored snapshot does not match its id")
