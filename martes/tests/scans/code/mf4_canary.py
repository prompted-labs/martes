"""MF-4 error-text canary (plan S-50; DoD 3; CP-S0 MF-4).

A model that parses request-derived or classifier-output data must not echo that data in an error.
Two layers hold that line (``martes.contracts._base``): every contract sets ``hide_input_in_errors``
and the untrusted-parse entry points raise ``ContractInvalid`` with a fixed code. This module is the
scan's instrument; ``tests/scans/selftest/code/test_mf4_error_text_canary.py`` runs it.

Two limbs, because the two layers fail differently:

* the **direct-parse limb** validates planted data with a canary value in every field straight
  through ``model_validate`` and ``model_validate_json`` (no wrapper), so it depends on
  ``hide_input_in_errors`` alone. Remove that setting from a contract and this limb finds the
  canary in the pydantic error text;
* the **sink limb** runs a whole offline triage with a canary in an invalid interpret output and in
  an invalid write-up, then looks for the canary in the sinks a run writes: stderr and stdout, the
  run row, the audit rows, the log lines with their fields, the spans, and the errors with their
  whole cause chain (a pydantic error kept as a cause is where hide-input matters at run level).

What it reads: the ``str`` and ``repr`` of each error and of its chain, which is what
``hide_input_in_errors`` governs. ``ValidationError.errors()`` returns the input whatever that
setting says (the contracts' own wrapper calls it with ``include_input=False``); code that reads
it is not seen by this instrument.

Reporting contract (C5): a leak is a *where*, never the matched text. Nothing here returns,
prints or logs a canary context.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel, ValidationError

# Fixed, synthetic, and unmistakable. It is not a credential and matches no K-19 rule.
CANARY = "ZQMF4CANARYd41c7e90b3"


def plants(model: type[BaseModel]) -> list[dict[str, Any]]:
    """Planted documents: the canary as every field's value, bare, in a list and in an object."""
    names = list(model.model_fields)
    return [
        {name: CANARY for name in names},
        {name: [CANARY] for name in names},
        {
            name: [{"text": CANARY, "evidence_ids": [CANARY], "candidate_slot": CANARY}]
            for name in names
        },
        {name: {"value": CANARY} for name in names},
    ]


def exception_text(error: BaseException) -> str:
    """Every textual face of an exception and its whole cause/context chain."""
    parts: list[str] = []
    seen: set[int] = set()
    link: BaseException | None = error
    while link is not None and id(link) not in seen:
        seen.add(id(link))
        parts.append(f"{link} {link!r} {link.args!r}")
        parts.append(repr(vars(link)))
        link = link.__cause__ or link.__context__
    return "\n".join(parts)


def direct_parse_leaks(models: Iterable[type[BaseModel]]) -> list[str]:
    """``"<model>:<limb>"`` for each parse path whose error text holds the canary."""
    leaks: list[str] = []
    for model in models:
        for planted in plants(model):
            for limb in ("model_validate", "model_validate_json"):
                try:
                    if limb == "model_validate":
                        model.model_validate(planted)
                    else:
                        model.model_validate_json(json.dumps(planted))
                except Exception as error:  # noqa: BLE001 - any error is read for its text
                    if CANARY in exception_text(error):
                        leaks.append(f"{model.__name__}:{limb}")
    return sorted(set(leaks))


def invalid_output_error(
    model: type[BaseModel], step: str, error_class: type[BaseException]
) -> Any:
    """An ``error_class(step)`` whose cause is the real pydantic error of a planted parse.

    Used to script a daemon that fails the way a real structured-output parse fails: the typed
    error carries the pydantic error as its cause. With hide-input on, the cause holds no canary.
    """
    failure: BaseException = error_class(step)
    try:
        model.model_validate(plants(model)[0])
    except ValidationError as cause:
        failure.__cause__ = cause
    return failure


def sink_text(
    *,
    audit_rows: Iterable[Any],
    run_row: object,
    log_records: Iterable[Any],
    spans: Iterable[Any],
    streams: Iterable[str] = (),
    errors: Iterable[object] = (),
    outputs: Iterable[object] = (),
) -> str:
    """Every sink a run writes, as one string. ``errors`` are read down their whole cause chain."""
    parts: list[str] = [json.dumps([dict(r.fields) for r in audit_rows], default=str)]
    parts.append(repr(run_row))
    for record in log_records:
        parts.append(record.getMessage())
        parts.append(json.dumps(getattr(record, "martes_fields", {}), default=str))
        parts.append(str(record.exc_info))
    parts.extend(span.to_json() for span in spans)
    parts.extend(streams)
    for item in errors:
        if isinstance(item, BaseException):
            parts.append(exception_text(item))
        else:
            parts.append(str(item))
    parts.extend(str(item) for item in outputs)
    return "\n".join(parts)
