"""A case's outcome, and how a pytest case settles it (plan S-13: no silent skip-as-pass).

``CaseOutcome.status`` is one of:

* ``holds`` -- every judged term of the pinned criterion held;
* ``fails`` -- at least one did not (``failures`` names each, never a value);
* ``recorded`` -- a record-only criterion (for example PT-1 (d), PT-8): the observation was made
  and is in ``measures``; nothing is judged beyond its presence;
* ``not_run`` -- the case did not run (no authorisation, a declined CP-U3 limb, a missing
  precondition); ``reason`` says why;
* ``incomplete`` -- the case ran and nothing it judged failed, but a limb its pinned criterion
  requires did not run; ``reason`` names each such limb and why. It is **not passed**.

**Limbs.** A judge records each limb that can be left unrun with ``record_limb``: the measure
``limb.<name>`` is its state (``holds``, ``fails``, ``recorded`` or ``not_run``), with
``limb.<name>.reason`` and, only where the pin itself marks the limb optional,
``limb.<name>.optional = True``. A required limb that is ``not_run`` can never sit under a pass:
``judged`` and ``recorded_only`` turn such an outcome into ``incomplete``, and constructing a
``holds`` or ``recorded`` outcome that carries one is refused (``OutcomeInvalid``).

**A case cannot pass without its real call.** ``holds`` and ``recorded`` require at least one
entry in ``calls``: a label for each real call the case observed (``daemon:/api/embed``,
``engine:config_show``, ``host:listen_listing``). The judges in ``proving.cases`` set it only from
evidence the call left (a status code, a counter delta, a container exit status, a listing), so
an outcome built without that evidence is refused at construction.

``settle`` maps an outcome to pytest: ``fails`` fails the test with the failure names;
``incomplete`` fails it with a message that starts ``INCOMPLETE:`` and names the limbs;
``not_run`` skips it with a reason that starts ``NOT RUN:``; ``holds`` and ``recorded`` return.
The verifier records the verdict; ``as_data`` is what goes into the run record.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Final, Literal, NoReturn

import pytest

__all__ = [
    "check_recordable",
    "INCOMPLETE_PREFIX",
    "LIMB_PREFIX",
    "LIMB_STATES",
    "NOT_RUN_PREFIX",
    "CaseOutcome",
    "OutcomeInvalid",
    "Status",
    "record_limb",
    "required_limbs_not_run",
    "settle",
]

Status = Literal["holds", "fails", "recorded", "not_run", "incomplete"]
NOT_RUN_PREFIX: Final = "NOT RUN: "
INCOMPLETE_PREFIX: Final = "INCOMPLETE: "
LIMB_PREFIX: Final = "limb."
LIMB_STATES: Final = frozenset({"holds", "fails", "recorded", "not_run"})
_LABEL: Final = re.compile(r"[a-z0-9][a-z0-9_.:/-]{0,127}", re.ASCII)
_NAME: Final = re.compile(r"[a-z][a-z0-9]*([_.-][a-z0-9]+)*", re.ASCII)
_LIMB: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*", re.ASCII)


class OutcomeInvalid(ValueError):
    """An outcome that breaks its own invariants (for example ``holds`` with no call)."""


def record_limb(
    measures: dict[str, Any],
    name: str,
    state: str,
    *,
    reason: str | None = None,
    optional: bool = False,
) -> None:
    """Record limb ``name`` as ``state`` in ``measures`` (see the module docstring).

    ``optional=True`` is for a limb the pinned criterion itself marks optional (for example
    "a recorded observation, not a gate", or a CP-U3 limb that "is not a failure" when declined);
    the conformance selftest holds every such use to a phrase in its case's pin. A ``not_run``
    limb needs a reason.
    """
    if _LIMB.fullmatch(name) is None:
        raise OutcomeInvalid("limb: a name is lowercase snake")
    if state not in LIMB_STATES:
        raise OutcomeInvalid("limb: unknown state")
    if state == "not_run" and not reason:
        raise OutcomeInvalid("limb: not_run carries a reason")
    measures[f"{LIMB_PREFIX}{name}"] = state
    if reason:
        measures[f"{LIMB_PREFIX}{name}.reason"] = reason
    if optional:
        measures[f"{LIMB_PREFIX}{name}.optional"] = True


def _limb_states(measures: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key[len(LIMB_PREFIX) :]: value
        for key, value in measures.items()
        if key.startswith(LIMB_PREFIX) and "." not in key[len(LIMB_PREFIX) :]
    }


def required_limbs_not_run(measures: Mapping[str, Any]) -> list[tuple[str, str]]:
    """``(limb, reason)`` for every limb in ``measures`` that is ``not_run`` and not optional."""
    out: list[tuple[str, str]] = []
    for name, state in sorted(_limb_states(measures).items()):
        if state != "not_run" or measures.get(f"{LIMB_PREFIX}{name}.optional") is True:
            continue
        out.append((name, str(measures.get(f"{LIMB_PREFIX}{name}.reason") or "no reason")))
    return out


def _incomplete_reason(missing: Iterable[tuple[str, str]]) -> str:
    return "required limb not run: " + "; ".join(f"{name} ({why})" for name, why in missing)


_RECORD_CHECK_RUN: Final = "outcomerecordcheck"
_RECORD_CHECK_STEP: Final = "S-13"


def check_recordable(name: str, data: Mapping[str, Any]) -> None:
    """D3 (PT-0 live attempt): ``data`` must be writable into the run record under ``name``.

    ``RunRecord`` accepts plain JSON only, every mapping key matching its lowercase name rule
    (``N3-1`` is refused) and every string short and single-line. The check is the record's own:
    ``data`` is observed into a throwaway ``RunRecord`` (nothing is written). ``OutcomeInvalid``
    names the refused place, never a value."""
    from proving.runner.errors import RunnerRefused
    from proving.runner.record import RunRecord

    probe = RunRecord(run_id=_RECORD_CHECK_RUN, step_id=_RECORD_CHECK_STEP, key_ids={})
    try:
        probe.observe(name, dict(data))
    except RunnerRefused as refused:
        raise OutcomeInvalid(f"not recordable: {refused}") from None


def _check_recordable(outcome: CaseOutcome) -> None:
    """Every outcome is checked where it is built, so a judge that would produce an unrecordable
    outcome fails offline, not at the end of a live run."""
    check_recordable("outcome", outcome.as_data())


def _labels(values: Iterable[str], what: str) -> tuple[str, ...]:
    out = tuple(values)
    for value in out:
        if not isinstance(value, str) or _LABEL.fullmatch(value) is None:
            raise OutcomeInvalid(f"{what}: a label is short lowercase ascii")
    return out


@dataclass(frozen=True)
class CaseOutcome:
    case_id: str
    status: Status
    calls: tuple[str, ...] = ()
    failures: tuple[str, ...] = ()
    measures: Mapping[str, Any] = field(default_factory=dict)
    reason: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "calls", _labels(self.calls, "calls"))
        object.__setattr__(self, "failures", _labels(self.failures, "failures"))
        for key in self.measures:
            if not isinstance(key, str) or _NAME.fullmatch(key) is None:
                raise OutcomeInvalid("measures: names are lowercase snake or dotted")
        object.__setattr__(self, "measures", MappingProxyType(dict(self.measures)))
        if any(state not in LIMB_STATES for state in _limb_states(self.measures).values()):
            raise OutcomeInvalid("measures: a limb state is holds, fails, recorded or not_run")
        missing = required_limbs_not_run(self.measures)
        if self.status in ("holds", "recorded"):
            if not self.calls:
                raise OutcomeInvalid(f"{self.status} needs at least one observed real call")
            if self.failures:
                raise OutcomeInvalid(f"{self.status} carries no failure")
            if missing:
                raise OutcomeInvalid(f"{self.status} with a required limb not run")
        elif self.status == "incomplete":
            if not self.reason or self.failures or not missing:
                raise OutcomeInvalid(
                    "incomplete carries a reason, no failure, and a required limb not run"
                )
        elif self.status == "fails":
            if not self.failures:
                raise OutcomeInvalid("fails names at least one failure")
        elif self.status == "not_run":
            if not self.reason or self.failures:
                raise OutcomeInvalid("not_run carries a reason and no failure")
        else:
            raise OutcomeInvalid("unknown status")
        _check_recordable(self)

    # ------------------------------------------------------------------ constructors

    @classmethod
    def judged(
        cls,
        case_id: str,
        *,
        calls: Iterable[str],
        failures: Iterable[str],
        measures: Mapping[str, Any] | None = None,
    ) -> CaseOutcome:
        """``holds`` when ``failures`` is empty, otherwise ``fails``.

        With no observed call the outcome is ``fails`` (``no_real_call_observed``): a judged
        case whose call left no evidence has not shown anything.
        """
        call_list = tuple(calls)
        fail_list = tuple(dict.fromkeys(failures))
        if not call_list:
            fail_list = (*fail_list, "no_real_call_observed")
        data = dict(measures or {})
        if not fail_list:
            missing = required_limbs_not_run(data)
            if missing:
                return cls.incomplete(case_id, missing, calls=call_list, measures=data)
        return cls(
            case_id,
            "fails" if fail_list else "holds",
            calls=call_list,
            failures=fail_list,
            measures=data,
        )

    @classmethod
    def recorded_only(
        cls,
        case_id: str,
        *,
        calls: Iterable[str],
        measures: Mapping[str, Any],
        failures: Iterable[str] = (),
    ) -> CaseOutcome:
        """A record-only criterion: ``recorded`` unless the observation itself failed."""
        call_list = tuple(calls)
        fail_list = tuple(dict.fromkeys(failures))
        if not call_list:
            fail_list = (*fail_list, "no_real_call_observed")
        if fail_list:
            return cls(
                case_id, "fails", calls=call_list, failures=fail_list, measures=dict(measures)
            )
        missing = required_limbs_not_run(measures)
        if missing:
            return cls.incomplete(case_id, missing, calls=call_list, measures=dict(measures))
        return cls(case_id, "recorded", calls=call_list, measures=dict(measures))

    @classmethod
    def incomplete(
        cls,
        case_id: str,
        missing: Iterable[tuple[str, str]],
        *,
        calls: Iterable[str] = (),
        measures: Mapping[str, Any] | None = None,
    ) -> CaseOutcome:
        """Not passed: a limb the pin requires did not run (``missing`` is ``(limb, reason)``)."""
        return cls(
            case_id,
            "incomplete",
            calls=tuple(calls),
            measures=dict(measures or {}),
            reason=_incomplete_reason(missing),
        )

    @classmethod
    def not_run(
        cls, case_id: str, reason: str, *, measures: Mapping[str, Any] | None = None
    ) -> CaseOutcome:
        return cls(case_id, "not_run", reason=reason, measures=dict(measures or {}))

    # ------------------------------------------------------------------ output

    @property
    def passed(self) -> bool:
        return self.status in ("holds", "recorded")

    def as_data(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "status": self.status,
            "calls": list(self.calls),
            "failures": list(self.failures),
            "reason": self.reason,
            "measures": dict(self.measures),
        }


def _fail(outcome: CaseOutcome) -> NoReturn:
    pytest.fail(f"{outcome.case_id} fails: {', '.join(outcome.failures)}", pytrace=False)


def settle(outcome: CaseOutcome) -> CaseOutcome:
    """Fail, skip (``NOT RUN:``) or return, per the outcome's status."""
    if outcome.status == "fails":
        _fail(outcome)
    if outcome.status == "incomplete":
        pytest.fail(f"{INCOMPLETE_PREFIX}{outcome.case_id}: {outcome.reason}", pytrace=False)
    if outcome.status == "not_run":
        pytest.skip(f"{NOT_RUN_PREFIX}{outcome.case_id}: {outcome.reason}")
    return outcome
