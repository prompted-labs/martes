"""S-126-P1 (D5): the negative-control leg -- the archived pre-change composition substituted.

The control proves the repaired check has teeth: reverting the composition re-admits the members
the repair refuses. It runs the **same refuse arm** as ``legs_m1.dod4_eval`` (via
:func:`proving.cases.m1.dod4.leg_body`) but first substitutes the archived pre-change
``compose_decision`` at ``martes.policy.gate.compose_decision`` -- the name ``gate.py`` binds at
module load and ``_decide`` calls at run time, so a module-level assignment reaches the
composition over the same validated reply.

**The archived module is evidence, never a product import.** It is loaded from the container path
the control case passes (``--arg prechange``), and the leg **refuses** if the file's sha256 is not
``2ffa2e52995bba8c656c98e04504b0826ad0c60e0b1a71d371d22e8937e4429f`` -- the verbatim pre-change
``decision.py`` (blob ``16673a56``, identical at ``7dbaff9`` and at ``C0``). It is never imported
from the product tree.

The substitution is restored in ``finally`` so a failure leaves the process as it found it. The
report is the refuse leg's own shape (the per-member table the fingerprint is computed from) with
one ``control`` block naming what was substituted and its sha.
"""

from __future__ import annotations

import hashlib
import sys
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from typing import Any, Final

from proving.cases.legs import LegContext, leg

__all__ = ["OWN_RUN_LEGS", "PRE_CHANGE_SHA", "dod4_control"]

PRE_CHANGE_SHA: Final = "2ffa2e52995bba8c656c98e04504b0826ad0c60e0b1a71d371d22e8937e4429f"
_MODULE_NAME: Final = "martes.policy.decision_prechange"


def _load_prechange(path: Path) -> Any:
    """Load the archived module by path, refusing unless its sha256 is the pinned pre-change one."""
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != PRE_CHANGE_SHA:
        raise ValueError(f"prechange_sha_mismatch:{digest}")
    spec = spec_from_file_location(_MODULE_NAME, path)
    if spec is None or spec.loader is None:
        raise ValueError("prechange_module_unloadable")
    module = module_from_spec(spec)
    previous = sys.modules.get(_MODULE_NAME)
    sys.modules[_MODULE_NAME] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            sys.modules.pop(_MODULE_NAME, None)
        else:
            sys.modules[_MODULE_NAME] = previous
    return module


@leg
async def dod4_control(ctx: LegContext) -> dict[str, Any]:
    """The D5 control: the refuse arm under the archived pre-change ``compose_decision``.

    The leg loads the archived module from ``--arg prechange`` (a container path the control case
    staged through the ``container_path`` mount), verifies its sha, substitutes
    ``martes.policy.gate.compose_decision``, runs the refuse leg body and restores the name. The
    evidence (per-member rows, ``admit_over_choice`` ids, ``gate_pass_rows_refuse``) is the
    pre-change system's, which is what the D5 fingerprint comparison reads.
    """
    from martes.policy import gate
    from proving.cases.m1.dod4 import leg_body

    prechange = _load_prechange(Path(ctx.arg("prechange")))
    original = getattr(gate, "compose_decision")  # noqa: B009 - the hook's current binding
    if prechange.compose_decision is original:  # pragma: no cover - defensive, never expected
        raise ValueError("prechange_module_is_the_product_module")
    # The name ``gate.py`` binds at module load and ``_decide`` calls at run time; a module-level
    # assignment reaches the composition over the same validated reply (the drill's ``setattr``
    # precedent, ``legs_m1.drill_triage``).
    setattr(gate, "compose_decision", prechange.compose_decision)  # noqa: B010 - the hook
    try:
        report = await leg_body(ctx)
    finally:
        setattr(gate, "compose_decision", original)  # noqa: B010 - restore
    report["control"] = {
        "substituted": "martes.policy.gate.compose_decision",
        "prechange_sha": PRE_CHANGE_SHA,
    }
    return report


# The control reaches ``run_eval`` through ``dod4.leg_body``, so it is own-run by the same
# mechanical derivation the entry-point selftest pins: the dispatcher must not open the harness's
# ambient scope for it.
OWN_RUN_LEGS: Final = frozenset({"dod4_control"})


if __name__ == "__main__":  # pragma: no cover - the dispatcher is proving.cases.__main__
    raise SystemExit(2)
