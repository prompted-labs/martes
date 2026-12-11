"""The S-67 and S-68 re-run cases (plan S-53b; DoD 0 (b), (c)).

``S-67.pt3`` is the M1 PT-3 re-run: the M0 leg set is reused unchanged and the judge reads the
provider statuses alone (ok, optional-unavailable, failed; OQMD re-observed; Unpaywall never
called). ``S-68.pt1b`` is the PT-1 (b) predicate: for each of ``QuerySpec`` and ``WriteUp``,
compare the prompt-registry sha256 and the contract schema hash with the M0-credited versions,
read from the committed prior source (``cases/m1/pins.py``, provenance in its docstring); no leg
differing means "stands as credited at M0" and no rerun, and **either** leg differing means the
20-call bar runs here (the M0 ``run_pt1_b`` machinery, unchanged). Fail-closed **per leg**: a
missing, unreadable or malformed prior source, or a missing/malformed prior for either leg of a
contract, makes that leg count as changed, hence that contract changed -- a malformed prior can
never yield "unchanged".

**Both hash pairs recorded per contract**, verdict and hashes only; no member text anywhere.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any, Final

from proving.cases.m1.pins import M0_PRIORS
from proving.cases.outcome import CaseOutcome
from proving.cases.pt3 import PROVIDERS, REAL_KEY_LIMB, UNPAYWALL_ABSENT

__all__ = [
    "M1_CONTRACTS",
    "current_hashes",
    "judge_pt1b_m1",
    "judge_pt3_m1",
    "m1_predicate",
    "prior_hashes",
]

M1_CONTRACTS: Final = ("query_spec", "write_up")

_HEX_DIGITS: Final = frozenset("0123456789abcdef")


def current_hashes() -> dict[str, dict[str, str]]:
    """The current prompt-registry and contract schema hashes, per M1 contract."""
    from martes.llm.prompts import package_prompt_registry

    registry = package_prompt_registry()
    out: dict[str, dict[str, str]] = {}
    for short in M1_CONTRACTS:
        prompt_id = f"martes.prompt.{short}"
        prompt = registry.get(prompt_id)
        contract = prompt.contract
        schema = json.dumps(contract.model_json_schema(), sort_keys=True).encode("utf-8")
        out[short] = {
            "prompt_id": prompt_id,
            "prompt_version": prompt.version,
            "prompt_sha256": hashlib.sha256(prompt.text.encode("utf-8")).hexdigest(),
            "contract_id": contract.contract_id,
            "contract_sha256": hashlib.sha256(schema).hexdigest(),
        }
    return out


def _prior_leg(source: Any, short: str, leg: str) -> str:
    """One prior leg, read from the source by its named field.

    The prompt leg and the schema leg are two kinds: each is read only from the field that
    names it -- never lexically selected, never scanned out of a record. A missing, unreadable
    or malformed leg (wrong type, wrong length, not hex) is returned as ``""``; the predicate
    treats an absent prior as changed, so a malformed prior can never yield "unchanged".
    """
    try:
        value = source[short][leg]
    except Exception:
        return ""
    if not isinstance(value, str) or len(value) != 64 or not set(value) <= _HEX_DIGITS:
        return ""
    return value


def prior_hashes() -> dict[str, dict[str, str]]:
    """The M0-credited prior per contract, read from the committed source (``cases/m1/pins.py``).

    Each leg is read from its named field (``prompt_sha256`` / ``contract_sha256``, both under
    the shipped instrument's convention, labelled in the pins module). A missing or malformed
    leg is returned as ``""``; the predicate treats it as changed (fail-closed).
    """
    out: dict[str, dict[str, str]] = {}
    current = current_hashes()
    for short in M1_CONTRACTS:
        out[short] = {
            "prompt_id": current[short]["prompt_id"],
            "prompt_sha256_m0": _prior_leg(M0_PRIORS, short, "prompt_sha256"),
            "contract_sha256_m0": _prior_leg(M0_PRIORS, short, "contract_sha256"),
        }
    return out


def m1_predicate(priors: Mapping[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """The predicate table: both hash pairs per contract, with ``changed`` set.

    Per contract the output carries ``prompt_sha256_m0`` / ``prompt_sha256_head`` and
    ``contract_sha256_m0`` / ``contract_sha256_head`` (the M0-credited prior and the current
    value, both under the shipped convention) and ``changed``: true when **either** leg differs
    from its M0-credited prior. A missing, unreadable or malformed prior source -- or a
    missing/malformed prior for either leg of a contract -- makes that leg count as changed,
    hence that contract changed (fail-closed; a malformed prior can never yield
    ``changed = False``). ``priors`` overrides the committed source (a test seam); the
    no-argument call reads ``cases.m1.pins.M0_PRIORS``.
    """
    source: Any = M0_PRIORS if priors is None else priors
    current = current_hashes()
    table: dict[str, dict[str, Any]] = {}
    for short in M1_CONTRACTS:
        own = current[short]
        prompt_m0 = _prior_leg(source, short, "prompt_sha256")
        contract_m0 = _prior_leg(source, short, "contract_sha256")
        table[short] = {
            "prompt_id": own["prompt_id"],
            "prompt_version": own["prompt_version"],
            "prompt_sha256_m0": prompt_m0,
            "prompt_sha256_head": own["prompt_sha256"],
            "contract_id": own["contract_id"],
            "contract_sha256_m0": contract_m0,
            "contract_sha256_head": own["contract_sha256"],
            "changed": (prompt_m0 != own["prompt_sha256"] or contract_m0 != own["contract_sha256"]),
        }
    return table


def judge_pt1b_m1(
    case_id: str,
    predicate: Mapping[str, Mapping[str, Any]],
    rerun: CaseOutcome | None,
) -> CaseOutcome:
    """S-68: unchanged contracts stand as credited at M0 (both hash pairs recorded); a changed
    contract runs the M0 bar (>= 19/20 valid within the retry limit, mean retries <= 1.0) and
    that outcome must pass."""
    failures: list[str] = []
    changed = [str(c) for c, entry in predicate.items() if entry.get("changed")]
    if changed:
        if rerun is None or not rerun.passed:
            failures.append("pt1b_changed_contract_bar_not_met")
    elif rerun is not None and rerun.passed and not changed:
        failures.append("pt1b_rerun_run_on_unchanged_contracts")
    measures: dict[str, Any] = {
        "contracts": {
            short: {
                "prompt_sha256_m0": entry["prompt_sha256_m0"],
                "prompt_sha256_head": entry["prompt_sha256_head"],
                "contract_sha256_m0": entry["contract_sha256_m0"],
                "contract_sha256_head": entry["contract_sha256_head"],
                "changed": bool(entry.get("changed")),
            }
            for short, entry in sorted(predicate.items())
        },
        "changed": changed,
        "unchanged_verdict": (
            "stands as credited at M0" if not changed else "see changed contracts"
        ),
    }
    return CaseOutcome.judged(
        case_id,
        calls=("host:prompt_registry",),
        failures=failures,
        measures=measures,
    )


STATUS_KINDS: Final = ("ok", "optional-unavailable", "failed")
_OK: Final = STATUS_KINDS[0]
_OPTIONAL_UNAVAILABLE: Final = STATUS_KINDS[1]
_FAILED: Final = STATUS_KINDS[2]

# The M0 labels that mean "no status row": the provider was not run or not observed, or the
# keyed Materials Project query had no credential. Every other MP failure is absorbed by a
# ``failed`` row or is fatal in the partition.
_MP_NO_STATUS: Final = (
    "materials_project_not_run",
    "materials_project_reported_nothing",
    "materials_project_no_credential",
)
_MP_NOT_A_STATUS_LABEL: Final = frozenset({*_MP_NO_STATUS, "materials_project_no_result"})

# The ``materials_project_outcome`` measure *values* that mean the provider never answered. A
# separate vocabulary from ``_MP_NO_STATUS`` above, which names the M0 failure *labels* for the
# same states; comparing a value against labels is what made ``no_credential`` a false row.
_MP_NO_ANSWER_VALUES: Final = ("not_run", "reported_nothing", "no_credential")


def _as_int(value: Any, default: int = -1) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _optimade_status_label(failures: Sequence[str], provider: str) -> str | None:
    """The M0 failure that states this provider's status: its error label or ``no_result``.

    The two fatal per-provider labels (not observed, grammar) are never absorbed here.
    """
    excluded = {
        f"optimade_{provider}_not_observed",
        f"optimade_{provider}_records_do_not_satisfy_filter",
    }
    return next(
        (
            failure
            for failure in failures
            if failure.startswith(f"optimade_{provider}_") and failure not in excluded
        ),
        None,
    )


def _materials_project_status_label(failures: Sequence[str]) -> str | None:
    return next(
        (
            failure
            for failure in failures
            if failure.startswith("materials_project_") and failure not in _MP_NOT_A_STATUS_LABEL
        ),
        None,
    )


def judge_pt3_m1(case_id: str, m0: CaseOutcome) -> CaseOutcome:
    """S-67: the M0 PT-3 flow re-applied on this run's pins, judged as a provider status table.

    ``m0`` is the outcome ``proving.cases.pt3.judge_pt3`` returned for this run (the same legs,
    the same provider set). Each of ``("materials_project", *PROVIDERS)`` gets exactly one of
    ``STATUS_KINDS`` or the case fails: the criterion is "every provider has a status", not "every
    provider is healthy". OQMD's entry may be ``failed`` (FU-M0-33); a grammar miss on a provider
    that returned records stays fatal.

    **Two vocabularies, kept apart.** The Materials Project *outcome measure value* is tested
    against ``_MP_NO_ANSWER_VALUES`` (``not_run``, ``reported_nothing``, ``no_credential``, or a
    missing measure): the provider was never queried, so it has **no status row** and is fatal.
    ``_MP_NO_STATUS`` is the *failure-label* vocabulary for the same states and only names that
    fatal label (the M0 label already present, else ``materials_project_no_status``). A
    provider-error value is a ``failed`` row.

    Both limbs are run, not waived. ``real_key_byte_count`` must hold (S28-02). Unpaywall is not
    called: the positive ``unpaywall_outcome == "not_called"`` marker is required; the M0 absence
    marker (``UNPAYWALL_ABSENT``) and a missing measure fail ``pt3_unpaywall_not_recorded``, and
    every other outcome (``answered``, ``failed``, …) fails ``pt3_unpaywall_called``. The M0
    judge's ``unpaywall_not_observed`` is tolerated only alongside a positive ``not_called``, so
    the absent path reports both ``pt3_unpaywall_not_recorded`` and ``unpaywall_not_observed``.
    Every M0 failure outside the per-provider status labels is fatal (fail-closed).
    """
    failures: list[str] = []
    measures: dict[str, Any] = {"m0_measures": dict(m0.measures)}
    statuses: dict[str, str] = {}
    status_reasons: dict[str, str] = {}
    tolerated: set[str] = set()

    if m0.measures.get(REAL_KEY_LIMB) != "holds":
        failures.append("pt3_real_key_not_run")

    unpaywall = m0.measures.get("unpaywall_outcome")
    not_called = unpaywall == "not_called"
    if unpaywall is None or unpaywall == UNPAYWALL_ABSENT:
        failures.append("pt3_unpaywall_not_recorded")
    elif not not_called:
        failures.append("pt3_unpaywall_called")
    if "unpaywall_status" in m0.measures or "unpaywall_requires_contact_address" in m0.measures:
        failures.append("pt3_unpaywall_called")
    if not_called:
        tolerated.add("unpaywall_not_observed")

    mp_outcome = m0.measures.get("materials_project_outcome")
    if mp_outcome == "answered":
        if _as_int(m0.measures.get("materials_project_results")) >= 1:
            statuses["materials_project"] = _OK
        else:
            statuses["materials_project"] = _FAILED
            status_reasons["materials_project"] = "materials_project_no_result"
            tolerated.add("materials_project_no_result")
    elif mp_outcome is None or mp_outcome in _MP_NO_ANSWER_VALUES:
        failures.append(
            next(
                (failure for failure in _MP_NO_STATUS if failure in m0.failures),
                "materials_project_no_status",
            )
        )
    else:
        statuses["materials_project"] = _FAILED
        mp_label = _materials_project_status_label(m0.failures) or f"materials_project_{mp_outcome}"
        status_reasons["materials_project"] = mp_label
        tolerated.add(mp_label)

    for provider in PROVIDERS:
        outcome = m0.measures.get(f"optimade_{provider}_outcome")
        results = _as_int(m0.measures.get(f"optimade_{provider}_results"))
        if outcome is None:
            failures.append(
                "pt3_oqmd_not_reobserved" if provider == "oqmd" else f"pt3_{provider}_no_status"
            )
            continue
        if outcome == "answered" and results >= 1:
            if m0.measures.get(f"optimade_{provider}_grammar") == "accepted":
                statuses[provider] = _OK
            else:
                failures.append(f"pt3_{provider}_records_do_not_satisfy_filter")
                tolerated.add(f"optimade_{provider}_records_do_not_satisfy_filter")
            continue
        statuses[provider] = _FAILED if provider == "oqmd" else _OPTIONAL_UNAVAILABLE
        provider_label = _optimade_status_label(m0.failures, provider)
        status_reasons[provider] = provider_label or f"optimade_{provider}_{outcome}"
        if provider_label is not None:
            tolerated.add(provider_label)
        # A 0-result row also carries the M0 grammar label; the status absorbs it — only a
        # grammar miss on a row that returned records is fatal.
        tolerated.add(f"optimade_{provider}_records_do_not_satisfy_filter")

    for failure in m0.failures:
        if failure not in tolerated:
            failures.append(failure)

    measures["statuses"] = statuses
    measures["status_reasons"] = status_reasons
    return CaseOutcome.judged(case_id, calls=m0.calls, failures=failures, measures=measures)
