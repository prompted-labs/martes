"""Hazard evaluation: one record for every candidate (design C-21, C-15; plan S-44).

``evaluate_candidate`` matches a candidate's elements against the verified list and returns a
``HazardEvaluation`` (``martes.hazard_evaluation/1``). It flags per element: a compound is never
matched as a compound (design residual 4), only through the elements it contains.

**The mode.** The effective mode of a candidate is the configured ``hazards.mode.<preset>`` when
the effective configuration sets one; only the site layer may set it (S44-02), so a scientist or
per-query layer cannot downgrade an exclude-class candidate. Otherwise the stricter of the
preset's ``hazard_mode_default`` (registry, C-20) and the ``default_mode`` of each matched list
entry applies, so an unconfigured run still excludes a candidate that holds an ``exclude``-class
element (CP-S0 section 4 rule 5). A candidate that matches nothing records the mode in force:
the configured mode, else the preset default, else ``caveat``. Mode and match decide the outcome
(``none``, ``caveat`` or ``excluded``); the contract validates that they agree.

**The mode source** (S44-03). Every record also carries ``mode_source``, where the mode came from:
``site_config`` (the configured mode), ``preset_default`` (the registry preset's own default),
``entry_default`` (a matched list entry's default) or ``built_in_default`` (nothing set, nothing
matched, no preset). When the preset default and an entry default give the same mode, the preset
is named. A mode the site set to ``caveat`` over an exclude-class entry is therefore visible in
the record as ``mode: caveat`` with ``mode_source: site_config``.

**No record is a failure.** ``require_evaluations`` takes the candidate ids the run means to rank
and the records produced, and raises ``HazardRecordMissing`` for any id without a record. It also
refuses a duplicate record, a record for a candidate not being ranked, and records made from
more than one list. A candidate never passes by absence.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, get_args

from pydantic import ValidationError

from martes.config.errors import ConfigInvalid
from martes.contracts.dossier import (
    HazardEvaluation,
    HazardFlag,
    HazardMode,
    HazardModeSource,
    HazardOutcome,
)
from martes.hazards.errors import HazardEvaluationInvalid, HazardRecordMissing
from martes.hazards.model import HazardEntry, HazardList
from martes.registry import package_registry

if TYPE_CHECKING:
    from martes.config.loader import Snapshot

__all__ = [
    "ModeSetting",
    "configured_hazard_mode",
    "effective_mode",
    "effective_mode_source",
    "mode_setting",
    "evaluate_candidate",
    "evaluate_candidates",
    "require_evaluations",
]

MODE_KEY_PREFIX: Final = "hazards.mode."


@dataclass(frozen=True)
class ModeSetting:
    """The hazard mode inputs of one run: what configuration sets, and the preset's default."""

    configured: HazardMode | None = None
    preset_default: HazardMode | None = None


def configured_hazard_mode(snapshot: Snapshot, preset_id: str | None) -> HazardMode | None:
    """``hazards.mode.<preset_id>`` from the effective configuration; ``None`` when not set."""
    if preset_id is None:
        return None
    key = f"{MODE_KEY_PREFIX}{preset_id}"
    entry = snapshot.entries.get(key)
    if entry is None:
        raise ConfigInvalid(key, layer="package", reason_code="key_unknown")
    value = entry.value
    if value is None:
        return None
    if value not in get_args(HazardMode):
        raise ConfigInvalid(key, layer=entry.layer, reason_code="value_invalid")
    mode: HazardMode = "exclude" if value == "exclude" else "caveat"
    return mode


def mode_setting(snapshot: Snapshot, preset_id: str | None) -> ModeSetting:
    """The mode inputs for ``preset_id``: its configured mode and its registry default."""
    configured = configured_hazard_mode(snapshot, preset_id)
    preset = None if preset_id is None else package_registry().get_preset(preset_id)
    return ModeSetting(configured, None if preset is None else preset.hazard_mode_default)


def effective_mode(
    matched: Sequence[HazardEntry], setting: ModeSetting | None = None
) -> HazardMode:
    """The mode in force for one candidate (module docstring, "The mode")."""
    return effective_mode_source(matched, setting)[0]


def effective_mode_source(
    matched: Sequence[HazardEntry], setting: ModeSetting | None = None
) -> tuple[HazardMode, HazardModeSource]:
    """The mode in force for one candidate and where it came from (module docstring)."""
    chosen = setting if setting is not None else ModeSetting()
    if chosen.configured is not None:
        return chosen.configured, "site_config"
    if chosen.preset_default == "exclude":
        return "exclude", "preset_default"
    if any(e.default_mode == "exclude" for e in matched):
        return "exclude", "entry_default"
    if chosen.preset_default == "caveat":
        return "caveat", "preset_default"
    return "caveat", "entry_default" if matched else "built_in_default"


def evaluate_candidate(
    hazards: HazardList,
    candidate_id: str,
    elements: Iterable[str],
    setting: ModeSetting | None = None,
) -> HazardEvaluation:
    """The hazard evaluation record of one candidate, from its element symbols."""
    matched = [entry for element in sorted(set(elements)) for entry in hazards.entries_for(element)]
    flags = [
        {"element": e.element, "entry_id": e.entry_id, "citation_id": e.citation_id}
        for e in matched
    ]
    mode, mode_source = effective_mode_source(matched, setting)
    outcome: HazardOutcome = "none"
    if matched:
        outcome = "caveat" if mode == "caveat" else "excluded"
    try:
        return HazardEvaluation.model_validate(
            {
                "candidate_id": candidate_id,
                "list_sha256": hazards.sha256,
                "mode": mode,
                "mode_source": mode_source,
                "status": "flagged" if matched else "clear",
                "flags": [HazardFlag.model_validate(flag) for flag in flags],
                "outcome": outcome,
            }
        )
    except ValidationError as error:
        too_many = any(item["type"] == "too_long" for item in error.errors(include_input=False))
        raise HazardEvaluationInvalid(
            "flags_overflow" if too_many else "candidate_invalid"
        ) from None


def evaluate_candidates(
    hazards: HazardList,
    candidates: Mapping[str, Iterable[str]],
    setting: ModeSetting | None = None,
) -> tuple[HazardEvaluation, ...]:
    """One record per candidate id, in candidate-id order."""
    return tuple(
        evaluate_candidate(hazards, candidate_id, candidates[candidate_id], setting)
        for candidate_id in sorted(candidates)
    )


def require_evaluations(
    candidate_ids: Iterable[str], evaluations: Iterable[HazardEvaluation]
) -> dict[str, HazardEvaluation]:
    """The records keyed by candidate id, after checking that every candidate has exactly one.

    Raises ``HazardRecordMissing`` for a candidate with no record, and
    ``HazardEvaluationInvalid`` for a duplicate record, a record for a candidate not in
    ``candidate_ids``, or records made from different lists.
    """
    records: dict[str, HazardEvaluation] = {}
    for record in evaluations:
        if record.candidate_id in records:
            raise HazardEvaluationInvalid("duplicate_record")
        records[record.candidate_id] = record
    wanted = set(candidate_ids)
    if any(candidate_id not in records for candidate_id in wanted):
        raise HazardRecordMissing
    if any(candidate_id not in wanted for candidate_id in records):
        raise HazardEvaluationInvalid("unknown_record")
    if len({record.list_sha256 for record in records.values()}) > 1:
        raise HazardEvaluationInvalid("list_mismatch")
    return dict(sorted(records.items()))
