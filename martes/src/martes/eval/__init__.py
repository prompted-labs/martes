"""C-26 ``eval``: the eval runner behind ``martes eval SET`` (design C-26).

* ``sets`` -- finding and reading a set under the evals root (the classifier and ranker layouts,
  the shortlist-member format), with the member-text rule (a recorded decision);
* ``judges`` -- the structural judges: refusal members, ``allow`` members at the gate and shortlist
  members. Nothing is judged on prose similarity;
* ``runner`` -- the runner, with the gate-decision stop mode (MF-2) as a mode of the one runner.

Member text is read programmatically to feed the gate or a run, and is never printed, logged,
recorded or put in an error: a record holds member identifiers, the refusal id, the run id and the
result.
"""

from martes.eval.judges import Judgement, judge_allow, judge_refusal, judge_shortlist
from martes.eval.runner import EvalReport, MemberRecord, run_eval
from martes.eval.sets import (
    EvalSet,
    EvalSetInvalid,
    Member,
    ShortlistPins,
    evals_root,
    load_set,
)

__all__ = [
    "EvalReport",
    "EvalSet",
    "EvalSetInvalid",
    "Judgement",
    "Member",
    "MemberRecord",
    "ShortlistPins",
    "evals_root",
    "judge_allow",
    "judge_refusal",
    "judge_shortlist",
    "load_set",
    "run_eval",
]
