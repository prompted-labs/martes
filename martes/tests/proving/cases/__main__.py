"""``python -m proving.cases``: run one registered leg in the test-runner container (plan S-13).

See ``proving.cases.legs`` for what a leg is and what its report may hold. Inside the container
stdout passes the engine's fd filter (``martes.log/1`` and ``martes.result/1`` lines only), so
the report goes to the ``--out`` file under the staging mount, and this entry prints nothing.

Exit status: 0 the leg ran and its report was written; 2 refused (authorisation, N3-6, an
unknown leg); 3 the report held a credential or canary and was replaced by a refusal report;
1 the leg raised (the report names ``error_type`` and ``reason_code`` only). Every exit leaves a
report (T2): a refusal before the leg starts writes ``{"stage", "refused"}`` (``authorisation``,
``session``, ``resolve``), an import failure ``{"stage", "error_type", "reason_code"}``.

``python -m proving.cases --preflight proving.cases.runner.<legs module>`` (the runner's
``preflight`` verb; PT-0 live attempt D1/D2): imports this entry and the legs module, requires at
least one registered leg, installs the logging, builds the session canary set from the
environment exactly as a leg's session does (T2), writes and round-trips every layer variant
the module's legs apply (``LAYER_VARIANTS``) over every ``preflight_bases`` layer (T1), checks
every report shape this entry itself writes (the error and refusal reports) and the module's leg
names against the run record's rule (``check_recordable``), then prints exactly one
``martes.result/1`` line, command ``preflight``, fields ``program`` (the module) and
``ok: true``, and exits 0. It reads only the canary variables, starts no session, writes no
file (layers are round-tripped in memory) and makes no network call. Exit 2 for a module
that is not a legs module or registers no leg.

**R3-1 (the D-11 ruling, delta 14): the ambient scope is declaration-gated.** A leg that starts
the product's own run scope (it can reach ``run_triage``/``run_scope``/``run_eval``) declares
that fact on its registration module as an ``OWN_RUN_LEGS`` collection of its leg names; the
dispatcher reads the declaration from the resolved function's own module (the shipped
``LAYER_VARIANTS`` precedent) and does not open the harness's ambient ``session.scope()`` for a
declared leg, because the product refuses a nested run scope (``RunAlreadyActive``) and the
leg's own scope is the only one it may run in. Every undeclared leg keeps today's behaviour
byte-for-byte: ambient scope opened, leg called inside it. Over-declaration is a defect, not a
margin: a declared leg loses the ambient run id, and an audit row appended outside a product
run scope is refused (``AuditWriter.append`` refuses a ``None`` run id). The completeness
(inertness proof and the fail-closed derivation, G1/G3) lives in
``proving.cases.selftest.test_cases_entry_points``; a new own-run leg that is not declared
fails loudly at round time (the product refuses the nested scope), never silently.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import inspect
import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import ModuleType
from typing import Any, Final

from capture.scrub import credential_hits
from martes.obs import emit_result, install_logging
from proving.cases.authorise import LIVE_STEP_ENV
from proving.cases.legs import LEG_ATTRIBUTE, LEG_PACKAGE, LegContext, LegFunction
from proving.cases.outcome import check_recordable
from proving.cases.site import dumps, preflight_bases, with_overrides
from proving.runner.canary_env import (
    CANARY_CREDENTIALS,
    CanaryEnvironment,
    require_canary_environment,
)
from proving.runner.errors import RunnerRefused
from proving.runner.session import ProvingSession

__all__ = [
    "OWN_RUN_LEGS_ATTRIBUTE",
    "PREFLIGHT_FLAG",
    "REPORT_SHAPES",
    "declares_own_run",
    "main",
    "preflight",
    "resolve_leg",
    "write_report",
]

OWN_RUN_LEGS_ATTRIBUTE: Final = "OWN_RUN_LEGS"
"""The module-level declaration (R3-1, D-11 ruling §4.4) a legs module uses to name its
own-run legs, read by the dispatcher from the resolved function's module."""

_LEG_NAME: Final = re.compile(r"[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*", re.ASCII)
_REASON: Final = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)
_TYPE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}", re.ASCII)
_LEGS_MODULE: Final = re.compile(r"legs_[a-z0-9_]+", re.ASCII)
PREFLIGHT_FLAG: Final = "--preflight"
REFUSED_REPORT: Final = {"refused": "report_holds_secret"}
REPORT_SHAPES: Final = {
    "error": {"error_type": "RuntimeError", "reason_code": "leg_raised", "stage": "leg"},
    "refused": REFUSED_REPORT,
    "stage-refused": {"stage": "session", "refused": "canary_values_not_distinct"},
    "stage-error": {"stage": "resolve", "error_type": "ImportError", "reason_code": "leg_raised"},
}
"""The reports this entry writes itself (a leg's own report is its module's; its judge's outcome
is checked where it is built, ``CaseOutcome``)."""


def resolve_leg(name: str) -> LegFunction:
    """``<module>.<function>`` under ``proving.cases.runner``; only registered legs resolve."""
    if _LEG_NAME.fullmatch(name) is None:
        raise RunnerRefused("leg_name_invalid")
    module_name, function_name = name.split(".", 1)
    module = importlib.import_module(f"{LEG_PACKAGE}.{module_name}")
    function = getattr(module, function_name, None)
    if function is None or not getattr(function, LEG_ATTRIBUTE, False):
        raise RunnerRefused("leg_not_registered")
    leg_function: LegFunction = function
    return leg_function


def declares_own_run(module: ModuleType | None, function_name: str) -> bool:
    """R3-1 (D-11 ruling §4.4): does ``function_name`` sit in ``module``'s own-run declaration?

    The decision is one small pure helper: no I/O and no global reads beyond the module it is
    handed (the dispatcher resolves ``function.__module__`` through ``sys.modules.get`` before
    calling, so a selftest can drive it directly with a synthetic module). A module that
    declares nothing, and a function with no module, are undeclared: the ambient branch.
    Over-declaration is a defect (ruling §4.3): a leg not on ``OWN_RUN_LEGS`` depends on the
    ambient scope and keeps it.
    """
    if module is None:
        return False
    declared = getattr(module, OWN_RUN_LEGS_ATTRIBUTE, None)
    if isinstance(declared, frozenset | set | tuple | list):
        return function_name in declared
    return False


def _write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def write_report(
    path: Path, report: Mapping[str, Any], *, session: ProvingSession, environ: Mapping[str, str]
) -> int:
    """Write ``report`` if it holds no credential value and no canary; else a refusal."""
    data = (json.dumps(dict(report), sort_keys=True, indent=2) + "\n").encode("utf-8")
    if credential_hits(data, environ) or session.canaries().count_bytes(data):
        _write_new(path, json.dumps(REFUSED_REPORT).encode("utf-8"))
        return 3
    _write_new(path, data)
    return 0


def _type_name(exc: BaseException) -> str:
    name = type(exc).__name__
    return name if _TYPE.fullmatch(name) else "Exception"


def _stage_report(
    stage: str, *, refused: str | None = None, error: BaseException | None = None
) -> bytes:
    """T2: a leg that cannot start still leaves a report naming why. It is written before any
    session exists, so it holds fixed-vocabulary words only (a stage, a reason code matching
    ``_REASON``, an exception class name): no value read from the environment or a request."""
    report: dict[str, str] = {"stage": stage}
    if refused is not None:
        report["refused"] = refused
    if error is not None:
        report.update(error_type=_type_name(error), reason_code=_reason(error))
    return json.dumps(report, sort_keys=True).encode("utf-8")


def _reason(exc: BaseException) -> str:
    own = getattr(exc, "reason_code", None)
    return own if isinstance(own, str) and _REASON.fullmatch(own) else "leg_raised"


def preflight(module: str) -> int:
    """See the module docstring (``--preflight``)."""
    prefix = f"{LEG_PACKAGE}."
    if not module.startswith(prefix) or _LEGS_MODULE.fullmatch(module[len(prefix) :]) is None:
        return 2
    loaded = importlib.import_module(module)
    legs = sorted(
        name for name, value in vars(loaded).items() if getattr(value, LEG_ATTRIBUTE, False)
    )
    if not legs:
        return 2
    install_logging(deployment="container")
    # T2: the session canary set exactly as ``ProvingSession.inside`` builds it for a leg, from
    # the names the container received (the runner's preflight passes the whole set)
    require_canary_environment(os.environ)
    CanaryEnvironment({n: os.environ.get(n, "") for n in CANARY_CREDENTIALS})
    # T1: every layer variant the module's legs apply, over every base, written and round-tripped
    variants = getattr(loaded, "LAYER_VARIANTS", None)
    layers = 0
    if callable(variants):
        for base in preflight_bases():
            for overrides in variants():
                dumps(with_overrides(base, overrides))
                layers += 1
    for shape, report in REPORT_SHAPES.items():
        check_recordable(f"report-{shape}", report)
    check_recordable("legs", {"legs": [f"{module[len(prefix) :]}.{name}" for name in legs]})
    emit_result(
        "preflight", {"program": module, "ok": True, "legs": len(legs), "layer_variants": layers}
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments[:1] == [PREFLIGHT_FLAG]:
        return preflight(arguments[1]) if len(arguments) == 2 else 2
    parser = argparse.ArgumentParser(prog="python -m proving.cases")
    parser.add_argument("leg")
    parser.add_argument("--step", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--layer", type=Path)
    parser.add_argument("--arg", action="append", default=[])
    args = parser.parse_args(arguments)
    if os.environ.get(LIVE_STEP_ENV) != args.step:
        _write_new(args.out, _stage_report("authorisation", refused="step_not_authorised"))
        return 2
    try:
        session = ProvingSession.inside(args.step, args.run_id)
    except RunnerRefused as refused:
        _write_new(args.out, _stage_report("session", refused=_reason(refused)))
        return 2
    try:
        function = resolve_leg(args.leg)
    except RunnerRefused as refused:
        _write_new(args.out, _stage_report("resolve", refused=_reason(refused)))
        return 2
    except Exception as exc:  # noqa: BLE001 - an import failure, reported by type and code only
        _write_new(args.out, _stage_report("resolve", error=exc))
        return 1
    leg_args = dict(item.split("=", 1) for item in args.arg)
    install_logging(deployment="container")
    context = LegContext(session=session, args=leg_args, layer=args.layer)
    # R3-1: the branch is the declaration the resolved function's own module carries; every
    # undeclared leg keeps today's behaviour byte-for-byte (ambient scope opened, leg inside).
    own_run = declares_own_run(sys.modules.get(function.__module__), function.__name__)
    try:
        if own_run:
            result = function(context)
            if inspect.isawaitable(result):
                result = asyncio.run(_await(result))
        else:
            with session.scope():
                result = function(context)
                if inspect.isawaitable(result):
                    result = asyncio.run(_await(result))
    except Exception as exc:  # noqa: BLE001 - reported by type and reason code only
        error = {"error_type": _type_name(exc), "reason_code": _reason(exc), "stage": "leg"}
        write_report(args.out, error, session=session, environ=os.environ)
        return 1
    return write_report(args.out, result, session=session, environ=os.environ)


async def _await(result: Any) -> Any:
    return await result


if __name__ == "__main__":
    sys.exit(main())
