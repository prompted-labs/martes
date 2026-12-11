"""C-21 ``hazards``: the element-level hazard list loader and the per-candidate evaluation.

* ``load_hazard_list`` / ``hazard_list_from_config`` -- the verified list, or ``ConfigInvalid``
  (exit 6, fails closed) when it is missing or invalid (``martes.hazards.loader``);
* ``HazardList``, ``HazardEntry`` -- the verified entries, with derived ``entry_id``
  (``<element>:<class_id>``) and ``citation_id`` (``cite:<entry_id>``) (``martes.hazards.model``);
* ``evaluate_candidate`` / ``evaluate_candidates`` -- one ``HazardEvaluation`` per candidate,
  with the preset mode (``ModeSetting``, ``mode_setting``) and the mode's source
  (``effective_mode_source``) (``martes.hazards.evaluate``);
* ``require_evaluations`` -- a candidate with no record is a failure, never a pass;
* ``HazardRecordMissing``, ``HazardEvaluationInvalid`` -- the named evaluation errors, exit 4
  (``martes.hazards.errors``).

The list's data is ``martes.hazard_list`` (S-37); this package is its only reader.
"""

from martes.hazards.errors import HazardError, HazardEvaluationInvalid, HazardRecordMissing
from martes.hazards.evaluate import (
    ModeSetting,
    configured_hazard_mode,
    effective_mode,
    effective_mode_source,
    evaluate_candidate,
    evaluate_candidates,
    mode_setting,
    require_evaluations,
)
from martes.hazards.loader import (
    LIST_PATH_KEY,
    MAX_LIST_BYTES,
    hazard_list_from_config,
    load_hazard_list,
    parse_hazard_list,
)
from martes.hazards.model import (
    CITATION_PREFIX,
    HAZARD_CLASSES,
    HAZARD_LIST_CONTRACT,
    ClassDefaults,
    HazardClass,
    HazardEntry,
    HazardList,
    HazardListFile,
)

__all__ = [
    "CITATION_PREFIX",
    "HAZARD_CLASSES",
    "HAZARD_LIST_CONTRACT",
    "LIST_PATH_KEY",
    "MAX_LIST_BYTES",
    "ClassDefaults",
    "HazardClass",
    "HazardEntry",
    "HazardError",
    "HazardEvaluationInvalid",
    "HazardList",
    "HazardListFile",
    "HazardRecordMissing",
    "ModeSetting",
    "configured_hazard_mode",
    "effective_mode",
    "effective_mode_source",
    "evaluate_candidate",
    "evaluate_candidates",
    "hazard_list_from_config",
    "load_hazard_list",
    "mode_setting",
    "parse_hazard_list",
    "require_evaluations",
]
