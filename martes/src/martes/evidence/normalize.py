"""Source records to evidence rows (design C-07; plan S-43).

A source answers with parsed JSON records. Each record becomes one ``composition`` evidence row
(the formula, from the source's own formula field) and one ``property`` row per requested
registry property the record carries a usable number for. Nothing of the response is kept
beyond the normalised fields and ``body_sha256``, the SHA-256 of the **canonical JSON of the
source record as received** (sorted keys, no whitespace). The service clients hand back parsed
JSON, not wire bytes, so this is the hash of the parsed record, not of the HTTP body; the raw
body is never stored.

**Formulas are normalised** to one closed form so that two sources agree: element symbols in
alphabetical order, each with its count (omitted when 1), counts as plain decimals. A formula the
normaliser does not recognise (parentheses, unknown symbols) is skipped and counted, never kept.

**Evidence ids** are ``db:<provider>:<16 hex>``, the hex being a SHA-256 prefix over the fetch run
id, the provider, the source record id and the slot (``composition`` or the property id). An id is
therefore specific to one fetch run, which is what P-2 needs; the run id itself is stored in the
row (``fetch_run_id``), not parsed out of the id.

**content_hash** is the SHA-256 of the canonical JSON of the normalised fields only (provider,
source record id, kind, formula, space group, property, value, unit, database version). It
excludes the run id, the retrieval time and the URL, so equal observations hash equal across runs.

**Space group (S-44f/S-43p).** A Materials Project summary document's ``symmetry.number`` (an
integer, from the ``SymmetryData`` schema of the public OpenAPI spec) is set on every row of that
record. OPTIMADE has no standard space-group field and none is verified for a listed provider
(the providers' own prefixed fields are undocumented without a provider call), so every OPTIMADE
row carries ``None``. ``space_groups_of`` is the ``(provider, source_record_id)`` mapping the
dossier builder takes.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from decimal import Decimal, InvalidOperation
from typing import Any, Final

from pydantic import ValidationError

from martes.contracts.evidence import CONTRACT_ID, EvidenceRecord
from martes.registry import Property, package_registry
from martes.state.evidence_schema import StoredEvidence

__all__ = [
    "MP_SYMMETRY_FIELD",
    "SKIP_REASONS",
    "body_sha256",
    "canonical_formula",
    "content_hash_of",
    "evidence_id_for",
    "materials_project_rows",
    "optimade_rows",
    "space_groups_of",
]

SKIP_REASONS: Final = ("record_invalid", "formula_invalid", "value_invalid")
MP_PROVIDER: Final = "materials_project"
MP_SITE: Final = "https://next-gen.materialsproject.org/materials"
MP_ID_FIELD: Final = "material_id"
MP_FORMULA_FIELD: Final = "formula_pretty"
MP_SYMMETRY_FIELD: Final = "symmetry"  # a SymmetryData object; its ``number`` is the space group
OPTIMADE_FORMULA_FIELD: Final = "chemical_formula_reduced"

_TERM: Final = re.compile(r"([A-Z][a-z]?)(\d+(?:\.\d+)?)?")
_FORMULA: Final = re.compile(r"(?:[A-Z][a-z]?(?:\d+(?:\.\d+)?)?)+")


def body_sha256(record: object) -> str | None:
    """SHA-256 of the canonical JSON of a parsed source record, or ``None`` if it is not JSON."""
    try:
        # NaN and infinities are allowed in the fingerprint: Python's JSON reader accepts them, and
        # a field that is not a usable number is skipped on its own, not by losing the record.
        text = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=True)
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_formula(text: object) -> str | None:
    """Alphabetical element order, counts as plain decimals, 1 omitted; ``None`` if not plain."""
    if type(text) is not str or _FORMULA.fullmatch(text) is None:
        return None
    totals: dict[str, Decimal] = {}
    for symbol, count in _TERM.findall(text):
        try:
            amount = Decimal(count) if count else Decimal(1)
        except InvalidOperation:
            return None
        totals[symbol] = totals.get(symbol, Decimal(0)) + amount
    parts: list[str] = []
    for symbol in sorted(totals):
        amount = totals[symbol]
        if amount <= 0:
            return None
        shown = format(amount.normalize(), "f")
        parts.append(symbol if shown == "1" else symbol + shown)
    result = "".join(parts)
    return result if 1 <= len(result) <= 64 else None


def evidence_id_for(*, provider: str, run_id: str, source_record_id: str, slot: str) -> str:
    """``db:<provider>:<16 hex>`` for one slot of one source record in one fetch run."""
    key = "\x1f".join((run_id, provider, source_record_id, slot))
    return f"db:{provider}:{hashlib.sha256(key.encode('utf-8')).hexdigest()[:16]}"


def content_hash_of(
    *,
    provider: str,
    source_record_id: str,
    kind: str,
    formula: str,
    prop: str | None,
    value: float | None,
    unit: str | None,
    database_version: str | None,
    space_group: int | None = None,
) -> str:
    """SHA-256 of the canonical JSON of the normalised fields (no run id, time or URL)."""
    payload = {
        "contract": CONTRACT_ID,
        "provider": provider,
        "source_record_id": source_record_id,
        "kind": kind,
        "formula": formula,
        "space_group": space_group,
        "property": prop,
        "value": value,
        "unit": unit,
        "database_version": database_version,
    }
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _number(raw: object) -> float | None:
    if isinstance(raw, bool) or not isinstance(raw, int | float):
        return None
    value = float(raw)
    return value if math.isfinite(value) else None


def _space_group(symmetry: object) -> int | None:
    """``symmetry.number`` if it is an integer 1 to 230, else ``None`` (never a skip reason)."""
    number = symmetry.get("number") if isinstance(symmetry, Mapping) else None
    if type(number) is int and 1 <= number <= 230:
        return number
    return None


def space_groups_of(rows: Iterable[StoredEvidence]) -> dict[tuple[str, str], int]:
    """``(provider, source_record_id) -> space-group number`` for the rows that carry one."""
    found: dict[tuple[str, str], int] = {}
    for row in rows:
        record = row.record
        if record.space_group is not None:
            found[(record.provider, record.source_record_id)] = record.space_group
    return found


def _pick(document: Mapping[str, Any], field: str, select: str | None) -> object:
    raw = document.get(field)
    if select is None:
        return raw
    return raw.get(select) if isinstance(raw, Mapping) else None


def _build(
    *,
    provider: str,
    run_id: str,
    source_record_id: str,
    anchor: str,
    kind: str,
    formula: str,
    space_group: int | None,
    prop: str | None,
    value: float | None,
    unit: str | None,
    database_version: str | None,
    source_url: str,
    retrieved_at: str,
    body: str,
) -> StoredEvidence | None:
    slot = "composition" if prop is None else prop
    try:
        record = EvidenceRecord.model_validate(
            {
                "evidence_id": evidence_id_for(
                    provider=provider, run_id=run_id, source_record_id=source_record_id, slot=slot
                ),
                "kind": kind,
                "provider": provider,
                "source_record_id": source_record_id,
                "formula": formula,
                "space_group": space_group,
                "property": prop,
                "value": value,
                "unit": unit,
                "database_version": database_version,
                "source_url": source_url,
                "retrieved_at": retrieved_at,
                "content_hash": content_hash_of(
                    provider=provider,
                    source_record_id=source_record_id,
                    kind=kind,
                    formula=formula,
                    space_group=space_group,
                    prop=prop,
                    value=value,
                    unit=unit,
                    database_version=database_version,
                ),
            }
        )
        return StoredEvidence(record=record, fetch_run_id=run_id, anchor=anchor, body_sha256=body)
    except ValidationError:
        return None


def _rows_for_document(
    document: object,
    *,
    provider: str,
    run_id: str,
    source_record_id: object,
    formula_field_path: str,
    formula_raw: object,
    space_group: int | None,
    wanted: Sequence[tuple[Property, str, str | None, str]],
    values: Mapping[str, object],
    database_version: str | None,
    source_url: str,
    retrieved_at: str,
    skipped: Counter[str],
) -> list[StoredEvidence]:
    body = body_sha256(document)
    formula = canonical_formula(formula_raw)
    if type(source_record_id) is not str or body is None:
        skipped["record_invalid"] += 1
        return []
    if formula is None:
        skipped["formula_invalid"] += 1
        return []
    rows: list[StoredEvidence] = []
    composition = _build(
        provider=provider,
        run_id=run_id,
        source_record_id=source_record_id,
        anchor=formula_field_path,
        kind="composition",
        formula=formula,
        space_group=space_group,
        prop=None,
        value=None,
        unit=None,
        database_version=database_version,
        source_url=source_url,
        retrieved_at=retrieved_at,
        body=body,
    )
    if composition is None:
        skipped["record_invalid"] += 1
        return []
    rows.append(composition)
    for registered, anchor, _select, field in wanted:
        number = _number(values.get(field))
        if number is None:
            if values.get(field) is not None:
                skipped["value_invalid"] += 1
            continue
        row = _build(
            provider=provider,
            run_id=run_id,
            source_record_id=source_record_id,
            anchor=anchor,
            kind="property",
            formula=formula,
            space_group=space_group,
            prop=registered.id,
            value=number,
            unit=registered.unit,
            database_version=database_version,
            source_url=source_url,
            retrieved_at=retrieved_at,
            body=body,
        )
        if row is None:
            skipped["value_invalid"] += 1
        else:
            rows.append(row)
    return rows


def _wanted(
    properties: Sequence[str], provider_kind: str
) -> list[tuple[Property, str, str | None, str]]:
    """``(property, anchor, select, field)`` for each property the provider kind can answer."""
    registry = package_registry()
    wanted: list[tuple[Property, str, str | None, str]] = []
    for property_id in properties:
        registered = registry.get_property(property_id)
        if registered is None:
            continue
        for source in registered.sources:
            if source.provider == provider_kind:
                anchor = (
                    source.field if source.select is None else f"{source.field}.{source.select}"
                )
                wanted.append((registered, anchor, source.select, source.field))
                break
    return wanted


def materials_project_rows(
    data: Sequence[Mapping[str, Any]],
    *,
    run_id: str,
    properties: Sequence[str],
    database_version: str,
    retrieved_at: str,
) -> tuple[list[StoredEvidence], dict[str, int]]:
    """Evidence rows for Materials Project summary documents, and the skip counts by reason."""
    wanted = _wanted(properties, "materials_project")
    skipped: Counter[str] = Counter()
    rows: dict[str, StoredEvidence] = {}
    for document in data:
        record_id = document.get(MP_ID_FIELD)
        values = {field: _pick(document, field, select) for _p, _a, select, field in wanted}
        found = _rows_for_document(
            document,
            provider=MP_PROVIDER,
            run_id=run_id,
            source_record_id=record_id,
            formula_field_path=MP_FORMULA_FIELD,
            formula_raw=document.get(MP_FORMULA_FIELD),
            space_group=_space_group(document.get(MP_SYMMETRY_FIELD)),
            wanted=wanted,
            values=values,
            database_version=database_version,
            source_url=f"{MP_SITE}/{record_id}",
            retrieved_at=retrieved_at,
            skipped=skipped,
        )
        for row in found:
            rows[row.record.evidence_id] = row
    return list(rows.values()), dict(skipped)


def optimade_rows(
    data: Sequence[Mapping[str, Any]],
    *,
    provider: str,
    base_url: str,
    run_id: str,
    properties: Sequence[str],
    retrieved_at: str,
) -> tuple[list[StoredEvidence], dict[str, int]]:
    """Evidence rows for one OPTIMADE provider's structures, and the skip counts by reason.

    The database version is ``None``: OPTIMADE's ``api_version`` is the specification version,
    not a database release, and no provider this milestone reads reports a release label.
    """
    wanted = _wanted(properties, "optimade")
    skipped: Counter[str] = Counter()
    rows: dict[str, StoredEvidence] = {}
    prefix = base_url.rstrip("/")
    for document in data:
        record_id = document.get("id")
        attributes = document.get("attributes")
        attributes = attributes if isinstance(attributes, Mapping) else {}
        found = _rows_for_document(
            document,
            provider=provider,
            run_id=run_id,
            source_record_id=record_id,
            formula_field_path=f"attributes.{OPTIMADE_FORMULA_FIELD}",
            formula_raw=attributes.get(OPTIMADE_FORMULA_FIELD),
            space_group=None,
            wanted=[(p, f"attributes.{a}", s, f) for p, a, s, f in wanted],
            values=attributes,
            database_version=None,
            source_url=f"{prefix}/v1/structures/{record_id}",
            retrieved_at=retrieved_at,
            skipped=skipped,
        )
        for row in found:
            rows[row.record.evidence_id] = row
    return list(rows.values()), dict(skipped)
