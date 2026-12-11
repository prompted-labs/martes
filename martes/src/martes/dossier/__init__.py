"""C-15 ``dossier``: per-candidate evidence dossiers, database evidence only (M1; paper is M5).

* ``build_dossiers`` -- one ``Dossier`` per candidate from the frozen evidence snapshot, the
  hazard list and the known space groups, each with its hazard evaluation record, rule caveats,
  a per-property status and confidence, and an always-present ``missing_fields``
  (``martes.dossier.build``). A candidate is (formula, space group), or one source record when
  the space group is unknown;
* ``requested_properties`` -- the registry properties a ``QuerySpec`` asks about;
* ``DossierError`` -- the named error, exit 4 (``martes.dossier.errors``).

Built only from evidence ids: nothing request-derived enters a dossier.
"""

from martes.dossier.build import (
    AGREEMENT_ABSOLUTE_FLOOR,
    AGREEMENT_RELATIVE_TOLERANCE,
    CANDIDATE_PREFIX,
    SKIP_REASONS,
    SPACE_GROUP_RANGE,
    DossierBuild,
    SpaceGroups,
    build_dossiers,
    candidate_id_for,
    requested_properties,
    source_candidate_id,
)
from martes.dossier.errors import DossierError

__all__ = [
    "AGREEMENT_ABSOLUTE_FLOOR",
    "AGREEMENT_RELATIVE_TOLERANCE",
    "CANDIDATE_PREFIX",
    "SKIP_REASONS",
    "SPACE_GROUP_RANGE",
    "DossierBuild",
    "DossierError",
    "SpaceGroups",
    "build_dossiers",
    "candidate_id_for",
    "requested_properties",
    "source_candidate_id",
]
