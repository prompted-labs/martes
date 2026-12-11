"""C-15 database dossiers: one typed evidence object per candidate (design C-15; plan S-44, Q-D2).

Built **only from the frozen evidence snapshot** (C-07) and the hazard list (C-21): no request
text, no `QuerySpec` free text and no paper evidence (that is M5) enters a dossier. Per candidate:

* **Candidate.** Polymorphs are distinct materials, so the candidate key is the reduced formula
  **and the space-group number** (``cand:<formula>:sg<N>``) when the source record's space group
  is known: records with the same key merge, across providers too, and their values are compared
  under the agreement rule below. A record with no known space group is its own candidate,
  ``cand:<provider>:<source_record_id>``, and carries the ``no_space_group`` rule caveat. The
  space group is supplied as ``space_groups`` (see ``SpaceGroups``): the evidence rows hold none
  yet, so until they do every record is keyed by its provider id. Ids are a pure function of the
  record and the space-group mapping.
* **Property.** For each requested property: ``missing`` when no record carries it (no value, no
  evidence, confidence ``none``); ``observed`` when every record agrees; ``conflicting`` when
  they do not, with **no value** so that no ranker silently picks a side. Agreement is a spread
  within ``AGREEMENT_RELATIVE_TOLERANCE`` of the larger magnitude (or within
  ``AGREEMENT_ABSOLUTE_FLOOR`` near zero). The observed value is the lower median, an observed
  value and never a computed one. Confidence: ``high`` for agreement across two or more
  providers, ``medium`` for one provider, ``low`` for a conflict, ``none`` for missing.
* **`missing_fields`** is always present (empty when nothing is missing) and lists the missing
  properties. **Rule caveats** are closed codes: ``hazard_caveat``, ``hazard_excluded``,
  ``property_conflict``, ``properties_missing``, ``no_space_group``.
* **Hazard.** Every candidate gets a hazard evaluation record, checked with
  ``require_evaluations`` before any dossier is built: a candidate with no record is a failure.
  The record's ``mode_source`` travels into the dossier unchanged, so a site-set mode (the only
  way a mode is configured) is distinguishable from a preset or list default in the audit trail.

A candidate the contract cannot carry is listed in ``DossierBuild.skipped`` with a reason code;
it is never ranked and never passes a hazard check by being dropped silently from the record.
The per-property and per-dossier evidence-id lists are capped by the contract (16 and 256); the
agreement test runs over every record, and only the cited ids are cut, in sorted order.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from pydantic import ValidationError

from martes.contracts.dossier import (
    Confidence,
    Dossier,
    DossierProperty,
    HazardEvaluation,
)
from martes.contracts.query_spec import PropertyRange, QuerySpec
from martes.dossier.errors import DossierError
from martes.evidence.normalize import canonical_formula
from martes.evidence.snapshot import EvidenceSnapshot
from martes.hazards import (
    HazardList,
    ModeSetting,
    evaluate_candidates,
    require_evaluations,
)
from martes.registry import package_registry
from martes.state.evidence_schema import StoredEvidence

__all__ = [
    "AGREEMENT_ABSOLUTE_FLOOR",
    "AGREEMENT_RELATIVE_TOLERANCE",
    "CANDIDATE_PREFIX",
    "SKIP_REASONS",
    "SPACE_GROUP_RANGE",
    "DossierBuild",
    "SpaceGroups",
    "build_dossiers",
    "candidate_id_for",
    "requested_properties",
    "source_candidate_id",
]

CANDIDATE_PREFIX: Final = "cand:"
AGREEMENT_RELATIVE_TOLERANCE: Final = 0.05
AGREEMENT_ABSOLUTE_FLOOR: Final = 1e-9
SKIP_REASONS: Final = (
    "formula_not_canonical",
    "too_many_elements",
    "evidence_overflow",
    "candidate_id_invalid",
)
SPACE_GROUP_RANGE: Final = (1, 230)
SpaceGroups = Mapping[tuple[str, str], int]

_MAX_PROPERTY_IDS: Final = 16
_MAX_DOSSIER_IDS: Final = 256
_MAX_ELEMENTS: Final = 16
_ELEMENT: Final = re.compile(r"[A-Z][a-z]?")
_RECORD_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}")


@dataclass(frozen=True)
class DossierBuild:
    """The dossiers (candidate-id order) and the candidates that could not be built."""

    dossiers: tuple[Dossier, ...]
    skipped: tuple[tuple[str, str], ...]


def candidate_id_for(formula: str, space_group: int | None = None) -> str:
    """``cand:<formula>:sg<N>`` with a space group; ``cand:<formula>`` without one."""
    if space_group is None:
        return f"{CANDIDATE_PREFIX}{formula}"
    return f"{CANDIDATE_PREFIX}{formula}:sg{space_group}"


def source_candidate_id(provider: str, source_record_id: str) -> str:
    """``cand:<provider>:<source_record_id>``: a record with no known space group."""
    return f"{CANDIDATE_PREFIX}{provider}:{source_record_id}"


def requested_properties(spec: QuerySpec) -> tuple[str, ...]:
    """The registry properties a ``QuerySpec`` filters or ranks on, deduplicated and sorted."""
    wanted = {p.property for p in spec.preferences}
    wanted.update(f.property for f in spec.hard_filters if isinstance(f, PropertyRange))
    return tuple(sorted(wanted))


def _agree(values: Sequence[float]) -> bool:
    low, high = min(values), max(values)
    allowed = max(AGREEMENT_RELATIVE_TOLERANCE * max(abs(low), abs(high)), AGREEMENT_ABSOLUTE_FLOOR)
    return high - low <= allowed


def _property(property_id: str, records: Sequence[StoredEvidence]) -> DossierProperty:
    unit = _unit_of(property_id)
    if not records:
        return DossierProperty(
            property=property_id,
            value=None,
            unit=unit,
            status="missing",
            confidence="none",
            evidence_ids=[],
        )
    ordered = sorted(records, key=lambda r: r.record.evidence_id)
    ids = [r.record.evidence_id for r in ordered][:_MAX_PROPERTY_IDS]
    values = sorted(r.record.value for r in ordered if r.record.value is not None)
    if not _agree(values):
        return DossierProperty(
            property=property_id,
            value=None,
            unit=unit,
            status="conflicting",
            confidence="low",
            evidence_ids=ids,
        )
    providers = {r.record.provider for r in ordered}
    confidence: Confidence = "high" if len(providers) >= 2 else "medium"
    return DossierProperty(
        property=property_id,
        value=values[(len(values) - 1) // 2],
        unit=unit,
        status="observed",
        confidence=confidence,
        evidence_ids=ids,
    )


def _unit_of(property_id: str) -> str:
    registered = package_registry().get_property(property_id)
    if registered is None:
        raise DossierError
    return registered.unit


def _caveats(
    hazard: HazardEvaluation, properties: Iterable[DossierProperty], *, space_group_known: bool
) -> list[str]:
    found: set[str] = set()
    if not space_group_known:
        found.add("no_space_group")
    if hazard.outcome == "caveat":
        found.add("hazard_caveat")
    if hazard.outcome == "excluded":
        found.add("hazard_excluded")
    for prop in properties:
        if prop.status == "conflicting":
            found.add("property_conflict")
        if prop.status == "missing":
            found.add("properties_missing")
    return sorted(found)


@dataclass
class _Candidate:
    formula: str
    space_group: int | None
    records: list[StoredEvidence]


def _check_space_groups(space_groups: SpaceGroups) -> None:
    low, high = SPACE_GROUP_RANGE
    for number in space_groups.values():
        if type(number) is not int or not low <= number <= high:
            raise DossierError


def _group(
    snapshot: EvidenceSnapshot, space_groups: SpaceGroups
) -> tuple[dict[str, _Candidate], list[tuple[str, str]]]:
    candidates: dict[str, _Candidate] = {}
    skipped: dict[str, str] = {}
    for stored in snapshot.records:
        record = stored.record
        formula = canonical_formula(record.formula)
        if formula is None:
            skipped[record.formula] = "formula_not_canonical"
            continue
        number = space_groups.get((record.provider, record.source_record_id))
        candidate_id = (
            source_candidate_id(record.provider, record.source_record_id)
            if number is None
            else candidate_id_for(formula, number)
        )
        if _RECORD_ID.fullmatch(candidate_id) is None:
            skipped[candidate_id[:64]] = "candidate_id_invalid"
            continue
        found = candidates.setdefault(candidate_id, _Candidate(formula, number, []))
        found.records.append(stored)
    return candidates, sorted(skipped.items())


def build_dossiers(
    snapshot: EvidenceSnapshot,
    *,
    properties: Iterable[str],
    hazards: HazardList,
    mode: ModeSetting | None = None,
    space_groups: SpaceGroups | None = None,
) -> DossierBuild:
    """One dossier per candidate in ``snapshot``, with a hazard evaluation record for each.

    ``space_groups`` maps ``(provider, source_record_id)`` to a space-group number (1 to 230);
    a record absent from it has no known space group.
    """
    wanted = tuple(sorted(set(properties)))
    known = space_groups if space_groups is not None else {}
    _check_space_groups(known)
    candidates, skipped = _group(snapshot, known)
    elements_of: dict[str, list[str]] = {}
    for candidate_id, candidate in candidates.items():
        symbols = sorted(set(_ELEMENT.findall(candidate.formula)))
        if len(symbols) > _MAX_ELEMENTS:
            skipped.append((candidate_id, "too_many_elements"))
        else:
            elements_of[candidate_id] = symbols
    evaluations = require_evaluations(elements_of, evaluate_candidates(hazards, elements_of, mode))
    dossiers: list[Dossier] = []
    for candidate_id in sorted(elements_of):
        candidate = candidates[candidate_id]
        records = candidate.records
        built = [
            _property(
                pid,
                [r for r in records if r.record.kind == "property" and r.record.property == pid],
            )
            for pid in wanted
        ]
        compositions = sorted(
            r.record.evidence_id for r in records if r.record.kind == "composition"
        )
        cited = {eid for prop in built for eid in prop.evidence_ids}
        listed = sorted(cited | set(compositions[:_MAX_PROPERTY_IDS]))
        if len(listed) > _MAX_DOSSIER_IDS:
            skipped.append((candidate_id, "evidence_overflow"))
            continue
        hazard = evaluations[candidate_id]
        try:
            dossiers.append(
                Dossier(
                    candidate_id=candidate_id,
                    formula=candidate.formula,
                    elements=elements_of[candidate_id],
                    properties=built,
                    caveats=_caveats(
                        hazard, built, space_group_known=candidate.space_group is not None
                    ),
                    hazard=hazard,
                    missing_fields=[p.property for p in built if p.status == "missing"],
                    evidence_ids=listed,
                )
            )
        except ValidationError:
            raise DossierError from None
    return DossierBuild(dossiers=tuple(dossiers), skipped=tuple(sorted(skipped)))
