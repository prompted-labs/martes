"""C-16 ``rank``: the pure ranking function (design C-16; plan S-45).

* ``rank`` / ``rank_outcome`` -- ``rank(spec, snapshot, dossiers) -> RankResult``: hard filters,
  then non-dominated fronts, then weighted order within each front, then a canonical-id tie-break;
  each candidate carries its completeness level and the result carries the sensitivity grid
  (``martes.rank.ranker``). ``rank_outcome`` adds what the ranking could not see: truncated
  sources and size-cap cuts;
* ``RankSettings`` / ``resolve_criteria`` -- the resolved ``rank.*`` configuration, the hazard
  exclusions and the truncation flags the ranker is told (``martes.rank.settings``);
* ``candidates_from_dossiers`` -- a candidate is a dossier, and its canonical id is the
  dossier's candidate id, carried through untouched (``martes.rank.candidates``);
* ``required_properties`` -- the properties the dossiers must be built for.

The package does no I/O, reads no clock and uses no randomness. It imports no module that does:
the evidence snapshot is a type-only import, the dossier is its pure contract, and the registry
is the one already loaded when the contracts were imported.
"""

from martes.rank.candidates import Candidate, Observation, candidates_from_dossiers
from martes.rank.errors import REASON_CODES, RankInputInvalid
from martes.rank.ranker import (
    MAX_EXCLUSIONS,
    MAX_RANKED,
    RANK_LIST_LABEL,
    SENSITIVITY_FACTOR,
    RankOutcome,
    rank,
    rank_outcome,
)
from martes.rank.settings import (
    MISSING_RULES,
    AppliedCriterion,
    RankSettings,
    required_properties,
    resolve_criteria,
)

__all__ = [
    "MAX_EXCLUSIONS",
    "MAX_RANKED",
    "MISSING_RULES",
    "RANK_LIST_LABEL",
    "REASON_CODES",
    "SENSITIVITY_FACTOR",
    "AppliedCriterion",
    "Candidate",
    "Observation",
    "RankInputInvalid",
    "RankOutcome",
    "RankSettings",
    "candidates_from_dossiers",
    "rank",
    "rank_outcome",
    "required_properties",
    "resolve_criteria",
]
