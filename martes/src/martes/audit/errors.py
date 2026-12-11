"""Named audit errors. Messages are fixed text: never a kind name, field value or path."""

from __future__ import annotations

__all__ = [
    "AuditChainBroken",
    "AuditError",
    "AuditKeyInvalid",
    "AuditKeyMissing",
    "AuditKeyUnreadable",
    "AuditKindRefused",
    "AuditRowInvalid",
]


_CHECK_REASONS = {
    "unkeyed_link": "audit_link_unkeyed",
    "key_id_mismatch": "audit_key_mismatch",
}


class AuditError(Exception):
    """Base of the audit errors. ``reason_code`` is the stable snake_case failure name."""

    reason_code: str = "audit_error"


class AuditKeyInvalid(AuditError):
    reason_code = "audit_key_invalid"

    def __init__(self) -> None:
        super().__init__("the audit key is empty or not text or bytes")


class AuditKeyMissing(AuditError):
    """No audit key: the writer appends nothing and ``audit verify`` fails loudly."""

    reason_code = "audit_key_absent"

    def __init__(self) -> None:
        super().__init__("there is no audit key")


class AuditKeyUnreadable(AuditError):
    """The key file cannot be used. ``reason_code`` is a fixed ``key_file_*`` name, never a path."""

    def __init__(self, reason_code: str) -> None:
        super().__init__("the audit key file cannot be used")
        self.reason_code = reason_code


class AuditKindRefused(AuditError):
    """The writer's closed kind registry refused a kind (or a kind registration)."""

    def __init__(self, reason_code: str) -> None:
        super().__init__("the audit writer refused this row kind")
        self.reason_code = reason_code


class AuditRowInvalid(AuditError):
    """A row does not fit its kind's closed shape. ``field`` names the offending field."""

    def __init__(self, reason_code: str, field: str | None = None) -> None:
        super().__init__("an audit row does not fit its kind's shape")
        self.reason_code = reason_code
        self.field = field


class AuditChainBroken(AuditError):
    """The hash chain does not verify; ``seq`` is the first row that failed, ``check`` the test.

    ``reason_code`` is ``audit_link_unkeyed`` for a link made without a key, ``audit_key_mismatch``
    for a row written under another key, and ``audit_chain_broken`` for every other failure.
    """

    reason_code = "audit_chain_broken"

    def __init__(self, seq: int, check: str) -> None:
        super().__init__("the audit chain does not verify")
        self.seq = seq
        self.check = check
        self.reason_code = _CHECK_REASONS.get(check, "audit_chain_broken")
