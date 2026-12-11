"""Shared base for martes typed contracts (S-07, S-33).

Versioning convention: a contract id is ``martes.<name>/<n>``. A trailing ``/0`` marks an
M0 draft whose shape the milestone that owns the stage may still change; ``/1`` or higher marks
a shape the design fixes. Every contract module records its id in ``CONTRACT_ID`` and the
model carries the same value as the ``contract_id`` class attribute.

MF-4: a model that parses request-derived or classifier-output data must not echo that data in
an error. Two layers hold that line. Every contract hides the offending input in pydantic's
own error text (``hide_input_in_errors``) and its validators raise fixed codes, never values.
Parse sites that take untrusted data call :meth:`ContractModel.from_untrusted` (or
``from_untrusted_json``), which turns any failure into a :class:`ContractInvalid` carrying the
contract id, a fixed reason code and an error count: no field path (a path can be an input key),
no value, and no chained pydantic error (the original is not kept as cause or context).
"""

from __future__ import annotations

import re
from typing import ClassVar, Final, Self

from pydantic import BaseModel, ConfigDict, ValidationError

CONTRACT_ID_PATTERN: Final = re.compile(r"^martes\.[a-z][a-z_]*/\d+$")

__all__ = ["CONTRACT_ID_PATTERN", "ContractInvalid", "ContractModel"]


class ContractInvalid(Exception):  # noqa: N818 -- a contract's "invalid" signal, not an Error
    """Untrusted data did not satisfy a contract. Carries a type and a reason code only."""

    def __init__(self, contract_id: str, reason_code: str, error_count: int) -> None:
        super().__init__(f"{contract_id}: {reason_code}")
        self.contract_id = contract_id
        self.reason_code = reason_code
        self.error_count = error_count


class ContractModel(BaseModel):
    """Immutable, strict model that refuses unknown fields and hides input in its errors."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        allow_inf_nan=False,
        hide_input_in_errors=True,
    )

    contract_id: ClassVar[str]

    @classmethod
    def from_untrusted(cls, data: object) -> Self:
        """Validate ``data``; on failure raise :class:`ContractInvalid` (MF-4: no input echoed)."""
        try:
            return cls.model_validate(data)
        except ValidationError as exc:
            code, count = _summarise(exc)
        raise ContractInvalid(cls.contract_id, code, count)

    @classmethod
    def from_untrusted_json(cls, raw: str | bytes) -> Self:
        """As :meth:`from_untrusted`, for a JSON document."""
        try:
            return cls.model_validate_json(raw)
        except ValidationError as exc:
            code, count = _summarise(exc)
        raise ContractInvalid(cls.contract_id, code, count)


def _summarise(exc: ValidationError) -> tuple[str, int]:
    """The first error's fixed ``type`` code and the error count; never a value or a path."""
    errors = exc.errors(include_url=False, include_context=False, include_input=False)
    code = str(errors[0]["type"]) if errors else "invalid"
    return code, len(errors)
