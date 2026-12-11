"""Every container-side entry of the cases runs offline, as it will run live (PT-0 live attempt).

The first live attempt died on three defects no offline test executed (verdict D1, D2, D3):

* **D1** -- an engine program built a logger the product refuses (``get_logger("proving.pt0")``);
  every program now has a ``--preflight`` mode, and each one's real ``__main__`` path is executed
  here, in process, plus the exact container command (``python -c <source> --preflight``) in a
  fresh interpreter with the product only on the path. Every ``get_logger`` component in a
  program's source is resolved and must be one the preflight builds;
* **D2** -- a test-runner leg died at import (the ``capture`` <-> ``proving.runner`` cycle); every
  legs module runs ``python -m proving.cases --preflight <module>`` in a fresh interpreter, and
  every entry module (the dispatcher, each legs module, each live module) imports in a fresh
  interpreter;
* **D3** -- a judge's outcome was refused by ``RunRecord``; every ``CaseOutcome`` is checked
  where it is built (``outcome.check_recordable``), every catalog record name is checked, and
  the PT-0 and N-3 judges' outcomes are written into a real run record and read back.

Nothing here makes a network call (the in-process runs are under the self-test network guard;
the fresh interpreters run preflight modes, which make none).

The own-run ambient-scope batch (R3-1/R3-2, the D-11 ruling, delta 14) adds three guards to
this file. **G1** proves - by dispatching every one of the 55 registered legs through the real
dispatcher with a substituted probe body - that the branch each leg takes is the branch its
declaration selects: the ambient run id is still bound for the 39 undeclared legs, it is
absent exactly for the 16 derived own-run legs. **G2** checks the declarations' integrity
(no stale name, no typo, no name in two modules, every registered leg of the two changed
modules classified exactly once). **G3** derives the own-run set mechanically from source -
the transitive call graph inside ``proving.cases`` reaching ``run_triage``/``run_scope``/
``run_eval`` - fails closed if it cannot resolve a callee, and must equal the declared set
(the D-11 ruling §5.3 predicate; delta 14 §3.3, conditions C5/C6). The R3-2 selftest pins the
measured-read shape: a ledger read over a ledger-less services database is the mask; after
``ensure_ledger`` (the shipped ``legs_m1`` precedent) it is a measured count over a real table.
"""

from __future__ import annotations

import ast
import builtins
import contextlib
import importlib
import io
import json
import logging
import os
import runpy
import sqlite3
import subprocess
import sys
import threading
import warnings
from collections.abc import Iterator
from pathlib import Path
from types import FunctionType, ModuleType
from typing import Any, Final

import pytest
from test_cases_pt0 import _evidence as pt0_evidence

import proving.cases.__main__ as dispatcher
from martes.obs import current_run_id, get_logger
from martes.obs import handlers as obs_handlers
from martes.obs.schema import validate_result_line
from proving.cases.authorise import LIVE_STEP_ENV
from proving.cases.catalog import CATALOG
from proving.cases.harness import LEG_BOOTSTRAP
from proving.cases.legs import LEG_ATTRIBUTE
from proving.cases.n3 import N3_CASES, judge_n3_3, judge_n3_4
from proving.cases.outcome import CaseOutcome, OutcomeInvalid, check_recordable
from proving.cases.pt0 import judge_pt0
from proving.runner.canary_env import CanaryEnvironment
from proving.runner.errors import RunnerRefused
from proving.runner.record import RunRecord

CASES_DIR = Path(dispatcher.__file__).resolve().parent
ENGINE_DIR = CASES_DIR / "engine"
LEGS_DIR = CASES_DIR / "runner"
TESTS_DIR = CASES_DIR.parents[1]
SRC_DIR = TESTS_DIR.parent / "src"
LIVE_DIR = TESTS_DIR / "live"
PROGRAMS = sorted(p.stem for p in ENGINE_DIR.glob("prog_*.py"))
LEG_MODULES = sorted(f"proving.cases.runner.{p.stem}" for p in LEGS_DIR.glob("legs_*.py"))
LEGCARRYING_MODULES = [*LEG_MODULES, "proving.cases.runner.probe_fixtures"]
LIVE_MODULES = sorted(p.stem for p in LIVE_DIR.glob("test_live_*.py"))
FRESH_TIMEOUT = 120.0
# The D-11 ruling §3.2 pins the own-run set at authorship; neither the declaration (G2) nor the
# derivation (G3) may drift from it. Same census, both directions, plus the pinned oracle.
# S-98v adds the M2 leg ``f48`` (``legs_f48``): it reaches ``run_research``, so it is own-run by
# the same mechanical derivation, and it is pinned here rather than left to round-time failure.
# S-98w adds the falsifier leg ``f49`` (``legs_f49``): its F-49 sub-run reaches ``run_research``
# and its F-24 sub-run opens ``run_scope`` directly, so it is own-run by the same derivation.
# S-126-P1 adds the allow arm ``dod4_allow_eval`` (``legs_m1``) and the D5 control ``dod4_control``
# (``legs_dod4_control``): both reach ``run_eval`` (the control through ``dod4.leg_body``), so both
# are own-run by the same derivation; the census figures move with them.
PINNED_OWN_RUN: Final = {
    "proving.cases.runner.legs_dod4_control": frozenset({"dod4_control"}),
    "proving.cases.runner.legs_f48": frozenset({"f48"}),
    "proving.cases.runner.legs_f49": frozenset({"f49"}),
    "proving.cases.runner.legs_m1": frozenset(
        {
            "alert_forcing_run",
            "dod4_allow_eval",
            "dod4_eval",
            "drill_triage",
            "f06_refused_run",
            "f27_cases",
            "f27_impostor_gate",
            "f41_passed_run",
            "hazard_base_run",
            "hazard_mode_run",
            "hazard_refusal_run",
            "wildcard_probe",
        }
    ),
    "proving.cases.runner.probe_fixtures": frozenset({"probe_boot"}),
}


# ---------------------------------------------------------------- helpers


@pytest.fixture
def logging_state() -> Iterator[None]:
    """``install_logging`` takes over the process's log paths; give them back afterwards."""
    root = logging.getLogger()
    saved = (
        list(root.handlers),
        root.level,
        sys.excepthook,
        threading.excepthook,
        sys.unraisablehook,
        warnings.showwarning,
        obs_handlers._installed_handler,
    )
    try:
        yield
    finally:
        for handler in list(root.handlers):
            if handler not in saved[0]:
                root.removeHandler(handler)
                handler.close()
        for handler in saved[0]:
            if handler not in root.handlers:
                root.addHandler(handler)
        root.setLevel(saved[1])
        sys.excepthook, threading.excepthook, sys.unraisablehook = saved[2], saved[3], saved[4]
        warnings.showwarning = saved[5]
        obs_handlers._installed_handler = saved[6]


def _one_preflight_line(stdout: str) -> dict[str, Any]:
    lines = stdout.splitlines()
    assert len(lines) == 1, f"expected exactly one stdout line, got {len(lines)}"
    assert validate_result_line(lines[0]) == []
    record = json.loads(lines[0])
    assert record["command"] == "preflight"
    fields: dict[str, Any] = record["fields"]
    assert fields["ok"] is True
    return fields


def _constants(tree: ast.Module) -> dict[str, str]:
    out: dict[str, str] = {}
    for node in tree.body:
        targets: list[ast.expr] = []
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            targets, value = list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            out.update({t.id: value.value for t in targets if isinstance(t, ast.Name)})
    return out


def _resolve(node: ast.expr, constants: dict[str, str], where: str) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in constants:
        return constants[node.id]
    raise AssertionError(f"{where}: argument is not a literal or a module constant")


def _source_calls(program: str, function: str) -> set[str]:
    """The resolved first argument of every ``function(...)`` call outside ``preflight``."""
    tree = ast.parse((ENGINE_DIR / f"{program}.py").read_text(encoding="utf-8"))
    constants = _constants(tree)
    skipped = {
        id(n)
        for fn in tree.body
        if isinstance(fn, ast.FunctionDef) and fn.name == "preflight"
        for n in ast.walk(fn)
    }
    found: set[str] = set()
    for node in ast.walk(tree):
        if id(node) in skipped or not isinstance(node, ast.Call) or not node.args:
            continue
        name = getattr(node.func, "id", getattr(node.func, "attr", None))
        if name == function:
            found.add(_resolve(node.args[0], constants, f"{program}: {function}"))
    return found


def _fresh(
    argv: list[str],
    *,
    pythonpath: list[Path],
    cwd: Path,
    extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "PYTHONPATH": os.pathsep.join(str(p) for p in pythonpath),
        "PYTHONDONTWRITEBYTECODE": "1",
        **(extra or {}),
    }
    return subprocess.run(  # noqa: S603 - this interpreter, fixed argv
        [sys.executable, *argv],
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=FRESH_TIMEOUT,
        check=False,
    )


# ---------------------------------------------------------------- engine programs (D1)


def test_every_engine_program_is_listed() -> None:
    assert "prog_pt0" in PROGRAMS and "prog_site_tags" in PROGRAMS and len(PROGRAMS) >= 15


@pytest.mark.parametrize("program", PROGRAMS)
def test_engine_program_preflight_runs_its_real_entry_in_process(
    program: str,
    logging_state: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = ENGINE_DIR / f"{program}.py"
    monkeypatch.setattr(sys, "argv", [str(path), "--preflight"])
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(str(path), run_name="__main__")
    assert exited.value.code == 0
    fields = _one_preflight_line(capsys.readouterr().out)
    assert fields["program"] == program
    commands = set(filter(None, str(fields["commands"]).split(",")))
    assert commands == _source_calls(program, "emit_result") - {"preflight"}
    loggers = set(filter(None, str(fields["loggers"]).split(",")))
    assert loggers == _source_calls(program, "get_logger")


@pytest.mark.parametrize("program", PROGRAMS)
def test_every_logger_component_in_an_engine_program_is_one_the_product_accepts(
    program: str,
) -> None:
    for component in _source_calls(program, "get_logger"):
        get_logger(component)  # ValueError for a component outside ``martes`` (D1)


@pytest.mark.parametrize("program", PROGRAMS)
def test_engine_program_preflight_as_the_container_command(program: str, tmp_path: Path) -> None:
    """``python -c <source> --preflight``, the product only on the path (no test code)."""
    source = (ENGINE_DIR / f"{program}.py").read_text(encoding="utf-8")
    done = _fresh(["-c", source, "--preflight"], pythonpath=[SRC_DIR], cwd=tmp_path)
    assert done.returncode == 0, done.stderr[-2000:]
    assert _one_preflight_line(done.stdout)["program"] == program


# ---------------------------------------------------------------- test-runner side (D2)


@pytest.mark.parametrize("module", LEG_MODULES)
def test_leg_module_preflight_runs_the_real_entry_in_process(
    module: str,
    logging_state: None,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name, value in CanaryEnvironment.generate().as_environment().items():
        monkeypatch.setenv(name, value)
    assert dispatcher.main(["--preflight", module]) == 0
    fields = _one_preflight_line(capsys.readouterr().out)
    assert fields["program"] == module and fields["legs"] >= 1


@pytest.mark.parametrize(
    "module", [m for m in LEG_MODULES if m.endswith(("_roles", "_tags", "_n3"))]
)
def test_leg_module_preflight_round_trips_its_layer_variants(
    module: str,
    logging_state: None,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T1: the modules whose legs rewrite the layer declare every variant; preflight writes each
    over each base (no classifier, a classifier, an empty scientist layer)."""
    for name, value in CanaryEnvironment.generate().as_environment().items():
        monkeypatch.setenv(name, value)
    assert dispatcher.main(["--preflight", module]) == 0
    assert _one_preflight_line(capsys.readouterr().out)["layer_variants"] >= 6


@pytest.mark.parametrize("module", ["proving.cases.runner.legs_roles"])
def test_leg_preflight_round_trips_every_variant_and_refuses_one_that_does_not(
    module: str,
    logging_state: None,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V14-21 T1c: preflight writes every declared variant over every base (the count is exact),
    and a variant that cannot round-trip fails preflight instead of reaching a live leg."""
    import importlib

    from proving.cases.site import LayerRefused, preflight_bases

    for name, value in CanaryEnvironment.generate().as_environment().items():
        monkeypatch.setenv(name, value)
    legs = importlib.import_module(module)
    variants = legs.LAYER_VARIANTS()
    assert dispatcher.main(["--preflight", module]) == 0
    fields = _one_preflight_line(capsys.readouterr().out)
    assert fields["layer_variants"] == len(variants) * len(preflight_bases())
    broken = [*variants, {"models.extra": {}}]  # an empty table: dumps cannot write it back
    monkeypatch.setattr(legs, "LAYER_VARIANTS", lambda: broken)
    with pytest.raises(LayerRefused):
        dispatcher.main(["--preflight", module])
    assert "preflight" not in capsys.readouterr().out


def test_leg_preflight_refuses_a_partial_canary_set(
    logging_state: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T2: one credential only (the S-17 egress legs) is refused before any leg could start."""
    monkeypatch.setenv("MARTES_MP_KEY", CanaryEnvironment.generate().value("MARTES_MP_KEY"))
    with pytest.raises(RunnerRefused, match="canary"):
        dispatcher.main(["--preflight", "proving.cases.runner.legs_egress_controls"])


@pytest.mark.parametrize(
    "argv",
    [
        ["--preflight"],
        ["--preflight", "proving.cases.outcome"],
        ["--preflight", "proving.cases.runner.__init__"],
        ["--preflight", "os"],
    ],
)
def test_preflight_refuses_anything_but_a_legs_module(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert dispatcher.main(argv) == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("module", LEG_MODULES)
def test_leg_module_preflight_as_the_container_command(module: str) -> None:
    """``python -c LEG_BOOTSTRAP --preflight <module>`` in a fresh interpreter (D2's shape; the
    runner's preflight starts legs this way, with every canary name)."""
    done = _fresh(
        ["-c", LEG_BOOTSTRAP, "--preflight", module],
        pythonpath=[SRC_DIR, TESTS_DIR],
        cwd=TESTS_DIR,
        extra=CanaryEnvironment.generate().as_environment(),
    )
    assert done.returncode == 0, done.stderr[-2000:]
    assert _one_preflight_line(done.stdout)["program"] == module


@pytest.mark.parametrize(
    "module", ["proving.cases", "proving.cases.__main__", *LEG_MODULES, *LIVE_MODULES]
)
def test_entry_module_imports_in_a_fresh_interpreter(module: str) -> None:
    done = _fresh(
        ["-c", f"import {module}"], pythonpath=[SRC_DIR, TESTS_DIR, LIVE_DIR], cwd=TESTS_DIR
    )
    assert done.returncode == 0, done.stderr[-2000:]


# ---------------------------------------------------------------- judges -> RunRecord (D3)


def test_every_catalog_record_name_is_recordable() -> None:
    for spec in CATALOG.values():
        check_recordable(spec.record_name, {"case": spec.case_id})


def test_an_unrecordable_outcome_is_refused_where_it_is_built() -> None:
    with pytest.raises(OutcomeInvalid, match="record_key_refused"):
        CaseOutcome.judged("PT-0", calls=("x",), failures=(), measures={"n3": {"N3-1": "holds"}})


def _written(tmp_path: Path, outcomes: list[CaseOutcome]) -> dict[str, Any]:
    record = RunRecord(run_id="p15entrypoints", step_id="S-15", key_ids={})
    image = "sha256:" + "a" * 64
    record.record_image("engine", reference="martes-engine:m0", observed=image, pinned=image)
    for outcome in outcomes:
        record.add_result(outcome.case_id.lower(), image="engine", data=outcome.as_data())
    record.finish()
    path = record.write(tmp_path / "run_record.json", environ={})
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def test_pt0_and_n3_judgements_write_into_a_run_record(tmp_path: Path) -> None:
    """The PT-0 judge on the complete recorded-shape evidence of its own self-test, and N3-3 and
    N3-4 on reports in the legs' shapes with the legs' real limb names, written and read back."""
    pt0 = judge_pt0(pt0_evidence())
    assert pt0.status == "holds", pt0.failures
    hashes = {"policy_hash": "a" * 64, "package_policy_hash": "a" * 64}
    limbs_3 = {
        "env:MARTES_OLLAMA_URL": {"outcome": "refused"},
        "site:egress.blocklist": {"outcome": "refused"},
        "per_query:egress.allow": {"outcome": "refused"},
    }
    n3_3 = judge_n3_3(
        {
            "baseline": {"outcome": "accepted", **hashes},
            "limbs": limbs_3,
            "unread_variable": {"outcome": "accepted", "policy_hash": "a" * 64},
            "package_policy_digest_before": "d",
            "package_policy_digest_after": "d",
        }
    )
    n3_4 = judge_n3_4(
        {
            "overlay": {"host": "httpbin.org"},
            "connects_during_limbs": 0,
            "limbs": {
                "exact": {"outcome": "admitted", "status": 200, "final_hops": 1},
                "sibling_host": {"outcome": "refused", "final_hops": 0},
                "sub_path": {"outcome": "refused", "final_hops": 0},
                "http": {"outcome": "refused", "final_hops": 0},
                "redirect_other_host": {"outcome": "refused", "final_hops": 1},
            },
        }
    )
    assert n3_3.status == "holds" and n3_4.status == "holds"
    data = _written(tmp_path, [pt0, n3_3, n3_4])
    results = {r["name"]: r["data"] for r in data["results"]}
    assert all(r["credited"] for r in data["results"])
    # the case ids and limb names are values, never record keys (D3)
    assert {e["case"] for e in results["pt-0"]["measures"]["n3"]} == set(N3_CASES)
    assert {e["limb"] for e in results["n3-3"]["measures"]["limbs"]} == set(limbs_3)
    assert {e["limb"] for e in results["n3-4"]["measures"]["limbs"]} >= {"exact", "http"}


def test_the_preflight_report_shapes_are_recordable() -> None:
    for shape, report in dispatcher.REPORT_SHAPES.items():
        check_recordable(f"report-{shape}", report)


def test_logging_state_fixture_restores_the_root_handlers(logging_state: None) -> None:
    before = list(logging.getLogger().handlers)
    with contextlib.redirect_stdout(io.StringIO()):
        obs_handlers.install_logging(deployment="container")
    assert logging.getLogger().handlers != before


# ---------------------------------------------------------------- own-run legs (R3-1, D-11)

# The three guards below (G1/G2/G3, the D-11 ruling §5.2, conditions C5/C6 of delta 14) live
# here, not in the entrypoint preflight: the preflight runs inside the container at round time
# and cannot know which legs start their own run scope. G1 is proven, not inspected - the real
# dispatcher is driven for every registered leg with a substituted probe body, and the branch
# is read from the ambient run id the probe sees. G3 derives from source, not from a hand list.


_CASES_PREFIX = "proving.cases"
_BUILTIN_NAMES = frozenset(dir(builtins))
_MISSING = object()
_OWN_RUN_DERIVED: dict[str, dict[str, list[str]]] | None = None


def _product_entry_points() -> frozenset[object]:
    import martes.eval.runner as eval_runner
    import martes.obs as obs_package
    import martes.orchestrate as orchestrate

    return frozenset((orchestrate.run_triage, obs_package.run_scope, eval_runner.run_eval))


def registered_legs(module_name: str) -> dict[str, Any]:
    module = importlib.import_module(module_name)
    return {
        name: value for name, value in vars(module).items() if getattr(value, LEG_ATTRIBUTE, False)
    }


class _OwnRunDerivation:
    """The G3 derivation (D-11 ruling §5.3, delta 14 §3.3), from source, fail-closed.

    **Derivation method** (recorded in the batch record so a later reader can re-derive it):
    for every registered leg of all 14 leg-carrying modules, walk the transitive call graph
    inside ``proving.cases``. Per module, the symbol tables are its top-level functions, the
    methods of its top-level classes, and its import bindings (module-level and in-body: an
    in-body ``from martes.orchestrate import run_triage`` binds through the function's whole
    subtree). Every call resolves to one of:

    * *entry* - the callee's object (followed through import chains by identity, so aliases
      resolve) is one of the three pinned product scope entry points
      (``martes.orchestrate.run_triage``, ``martes.obs.run_scope``, ``martes.eval.runner.
      run_eval``); any bare ``ast.Name`` load or module-alias attribute load of an entry name
      in reachable code is an entry site too (an alias through a value cannot hide);
    * *cases-internal* - the callee is a function defined in a ``proving.cases`` module; walk
      into it;
    * *opaque* - a builtin; a non-entry ``martes.*``/stdlib/third-party function (outside the
      cases call graph); a dynamic-value invocation (a subscript call, or an attribute call on
      something that is not a resolved module alias - ``obj.method(...)`` on a parameter or
      local); a class instantiation. Opaque calls cannot name an entry point by themselves;
      their residual is disclosed in the batch record;
    * *unresolvable* - **the guard fails**: a bare-name call that is not a module-level def, an
      import binding or a builtin (a hidden global or typo); an attribute call on a resolved
      module alias naming no module attribute; an import whose target module cannot be loaded;
      and any star import in reached code. Not-resolved-to-safeness is never assumed.
    """

    def __init__(self, entry: frozenset[object]) -> None:
        self.entry = entry
        self.failures: list[str] = []
        self.entry_sites: dict[tuple[str, str], set[str]] = {}
        self.visited: set[tuple[str, str]] = set()
        self.reached: set[str] = set()
        self.dynamic = 0
        self._module_cache: dict[str, ModuleType | None] = {}
        self._defs: dict[str, dict[str, Any]] = {}
        self._imports: dict[str, dict[str, tuple[str, ...]]] = {}

    def module(self, name: str) -> ModuleType | None:
        if name not in self._module_cache:
            try:
                self._module_cache[name] = importlib.import_module(name)
            except Exception as exc:  # noqa: BLE001 - unimportable code is a derivation failure
                self.failures.append(f"module_import_failed:{name}:{type(exc).__name__}")
                self._module_cache[name] = None
        return self._module_cache[name]

    def index(self, name: str) -> tuple[dict[str, Any], dict[str, tuple[str, ...]]] | None:
        if name not in self._defs:
            module = self.module(name)
            if module is None:
                return None
            path = getattr(module, "__file__", None)
            if path is None:
                self.failures.append(f"no_source:{name}")
                return None
            tree = ast.parse(Path(path).read_text(encoding="utf-8"))
            parts = name.rsplit(".", 1)
            package = parts[0] if len(parts) == 2 else name
            defs: dict[str, Any] = {}
            imports: dict[str, tuple[str, ...]] = {}
            for node in tree.body:
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    defs[node.name] = node
                elif isinstance(node, ast.ClassDef):
                    for item in node.body:
                        if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                            defs[f"{node.name}.{item.name}"] = item
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        imports[alias.asname or alias.name.split(".")[0]] = (
                            "module",
                            alias.name,
                        )
                elif isinstance(node, ast.ImportFrom):
                    prefix = node.module or ""
                    if node.level:
                        baseparts = package.split(".")
                        base = ".".join(baseparts[: len(baseparts) - (node.level - 1)])
                        prefix = base if node.module is None else f"{base}.{node.module}"
                    for alias in node.names:
                        if alias.name == "*":
                            self.failures.append(f"star_import:{name}")
                        else:
                            imports[alias.asname or alias.name] = ("from", prefix, alias.name)
            self._defs[name] = defs
            self._imports[name] = imports
        return self._defs[name], self._imports[name]

    def _is_entry(self, target: object) -> bool:
        try:
            return target in self.entry
        except TypeError:  # an unhashable target cannot be one of the three functions
            return False

    def _target(self, prefix: str, attr: str) -> Any:
        module = self.module(prefix)
        if module is None:
            return _MISSING
        target = getattr(module, attr, _MISSING)
        if target is _MISSING:
            # Python's own from-import fallback: the alias may name a submodule, not an attr
            return self.module(f"{prefix}.{attr}")
        return target

    def _binding(
        self,
        callee: str,
        module_imports: dict[str, tuple[str, ...]],
        local_imports: dict[str, tuple[str, ...]],
    ) -> tuple[str, ...] | None:
        for table in (local_imports, module_imports):
            if callee in table:
                return table[callee]
        return None

    def _holder_module(
        self,
        module: str,
        holder: str,
        module_imports: dict[str, tuple[str, ...]],
        local_imports: dict[str, tuple[str, ...]],
    ) -> str | None:
        for table in (local_imports, module_imports):
            if holder in table:
                binding = table[holder]
                if binding[0] == "module" and self.module(binding[1]) is not None:
                    return binding[1]
                return None
        obj = self.module(module)
        value = obj.__dict__.get(holder, _MISSING) if obj is not None else _MISSING
        return value.__name__ if isinstance(value, ModuleType) else None

    def resolve(
        self,
        module: str,
        callee: str,
        defs: dict[str, Any],
        module_imports: dict[str, tuple[str, ...]],
        local_imports: dict[str, tuple[str, ...]],
    ) -> tuple[str, str]:
        if callee in defs:
            return "cases", f"{module}:{callee}"
        binding = self._binding(callee, module_imports, local_imports)
        if binding is None:
            if callee in _BUILTIN_NAMES:
                return "opaque", ""
            return "fail", f"unresolvable_name:{module}:{callee}"
        if binding[0] == "module":
            return "opaque", ""  # a module alias used as a bare value
        target = self._target(binding[1], binding[2])
        if target is _MISSING:
            return "fail", f"unresolvable_import:{module}:{callee} -> {binding[1]}.{binding[2]}"
        if target is None:
            return "fail", f"unimportable:{binding[1]}:{binding[2]} (used in {module}.{callee})"
        if self._is_entry(target):
            return "entry", ""
        if binding[1].startswith(_CASES_PREFIX) and isinstance(target, FunctionType):
            if getattr(target, "__module__", None) == binding[1]:
                return "cases", f"{binding[1]}:{binding[2]}"
        return "opaque", ""

    def resolve_attr(self, holder_module: str | None, attr: str, where: str) -> tuple[str, str]:
        obj = self.module(holder_module) if holder_module is not None else None
        if obj is None or not hasattr(obj, attr):
            return "fail", f"unresolvable_attr:{holder_module}.{attr} (at {where})"
        target = getattr(obj, attr)
        if self._is_entry(target):
            return "entry", ""
        if (
            holder_module is not None
            and holder_module.startswith(_CASES_PREFIX)
            and isinstance(target, FunctionType)
            and getattr(target, "__module__", None) == holder_module
        ):
            return "cases", f"{holder_module}:{attr}"
        return "opaque", ""

    def walk(self, module: str, name: str) -> bool:
        key = (module, name)
        if key in self.visited:
            return bool(self.entry_sites.get(key))
        self.visited.add(key)
        idx = self.index(module)
        if idx is None:
            return False
        defs, module_imports = idx
        node = defs.get(name)
        if node is None:
            self.failures.append(f"unresolvable_function:{module}.{name}")
            return False
        self.reached.add(module)
        # in-body imports (and nested defs' imports) bind through the reachable unit's subtree
        local_imports: dict[str, tuple[str, ...]] = {}
        parts = module.rsplit(".", 1)
        package = parts[0] if len(parts) == 2 else module
        for item in ast.walk(node):
            if isinstance(item, ast.Import):
                for alias in item.names:
                    local_imports[alias.asname or alias.name.split(".")[0]] = (
                        "module",
                        alias.name,
                    )
            elif isinstance(item, ast.ImportFrom):
                prefix = item.module or ""
                if item.level:
                    baseparts = package.split(".")
                    base = ".".join(baseparts[: len(baseparts) - (item.level - 1)])
                    prefix = base if item.module is None else f"{base}.{item.module}"
                for alias in item.names:
                    if alias.name == "*":
                        self.failures.append(f"star_import:{module}:{name}")
                    else:
                        local_imports[alias.asname or alias.name] = ("from", prefix, alias.name)
        reaches = False

        def mark(source: str, line: int) -> None:
            nonlocal reaches
            reaches = True
            self.entry_sites.setdefault(key, set()).add(f"{source}@{line}")

        for item in ast.walk(node):
            if isinstance(item, ast.Call):
                func = item.func
                line = getattr(item, "lineno", 0)
                kind, detail = "opaque", ""
                if isinstance(func, ast.Name):
                    kind, detail = self.resolve(
                        module, func.id, defs, module_imports, local_imports
                    )
                elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                    holder = self._holder_module(
                        module, func.value.id, module_imports, local_imports
                    )
                    if holder is not None:
                        kind, detail = self.resolve_attr(
                            holder, func.attr, f"{module}.{name}:{line}"
                        )
                    else:
                        self.dynamic += 1  # attribute dispatch on a non-module value: opaque
                else:
                    self.dynamic += 1  # a dynamic-value invocation cannot name an entry point
                if kind == "entry":
                    mark(module, line)
                elif kind == "cases":
                    emod, ename = detail.split(":", 1)
                    if self.walk(emod, ename):
                        mark(f"{emod}.{ename} <- {module}", line)
            elif isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load):
                kind, _detail = self.resolve(module, item.id, defs, module_imports, local_imports)
                if kind == "entry":
                    mark(module, getattr(item, "lineno", 0))
            elif (
                isinstance(item, ast.Attribute)
                and isinstance(item.ctx, ast.Load)
                and isinstance(item.value, ast.Name)
            ):
                holder = self._holder_module(module, item.value.id, module_imports, local_imports)
                if holder is None:
                    continue
                kind, _detail = self.resolve_attr(holder, item.attr, f"{module}.{name}:ref")
                if kind == "entry":
                    mark(f"{holder}.{item.attr}", getattr(item, "lineno", 0))
        return reaches


def _derived_own_run() -> dict[str, dict[str, list[str]]]:
    """The derived own-run set per leg-carrying module: ``{leg: [entry sites]}``. Fail-closed:
    a callee the derivation cannot resolve fails here instead of assuming "not own-run"."""
    global _OWN_RUN_DERIVED
    if _OWN_RUN_DERIVED is None:
        derivation = _OwnRunDerivation(_product_entry_points())
        derived: dict[str, dict[str, list[str]]] = {}
        for module_name in LEGCARRYING_MODULES:
            own = {}
            for leg_name in sorted(registered_legs(module_name)):
                if derivation.walk(module_name, leg_name):
                    own[leg_name] = sorted(derivation.entry_sites[(module_name, leg_name)])
            derived[module_name] = own
        if derivation.failures:
            raise AssertionError(
                "the own-run derivation cannot resolve every callee (fail-closed, G3): "
                + "; ".join(sorted(set(derivation.failures)))
            )
        _OWN_RUN_DERIVED = derived
    return _OWN_RUN_DERIVED


def test_every_own_run_declaration_matches_the_mechanical_derivation_and_the_pinned_set() -> None:
    """G3/C6: the declared set equals the predicate-derived set - mechanically derived and
    fail-closed over the same 55-leg / 17-file census - and both equal the pinned set of the
    D-11 ruling §3.2 (plus the S-98v/S-98w M2 legs), in both directions (no stale or extra
    declaration, no drift). The global total is the pinned oracle's own sum, independent of the
    tree: a leg module vanishing from `LEGCARRYING_MODULES` drops its pins from `derived` but
    not from `pinned_total`, so the total can fail on its own (the property a tree-filtered
    oracle would lose)."""
    derived = _derived_own_run()
    # The oracle's own values, not the tree's module list: this total is independent of
    # ``LEGCARRYING_MODULES``, so a vanished leg module cannot take its pin out of the expected
    # total with it. The per-module equalities below pin every leg; this is the independent guard.
    pinned_total = sum(len(own) for own in PINNED_OWN_RUN.values())
    assert sum(len(own) for own in derived.values()) == pinned_total
    for module_name in LEGCARRYING_MODULES:
        module = importlib.import_module(module_name)
        # a module without a declaration declares the empty set
        declared = frozenset(getattr(module, dispatcher.OWN_RUN_LEGS_ATTRIBUTE, ()))
        pinned = PINNED_OWN_RUN.get(module_name, frozenset())
        assert frozenset(derived[module_name]) == pinned, module_name
        assert declared == pinned, module_name


def test_the_own_run_declaration_is_integrated_exactly_once() -> None:
    """G2: every declared name is a leg its module registers (no stale names, no typos, no
    name in two modules), and every registered leg of the two changed modules is classified
    exactly once - declared, or outside the declaration. The integrity check also lives in the
    entrypoint preflight (an addition, not a substitute)."""
    seen: dict[str, str] = {}
    for module_name in LEGCARRYING_MODULES:
        module = importlib.import_module(module_name)
        registered = registered_legs(module_name)
        declared = getattr(module, dispatcher.OWN_RUN_LEGS_ATTRIBUTE, None)
        if declared is None:
            continue
        assert isinstance(declared, frozenset)
        for name in declared:
            assert name in registered, f"{module_name} declares unregistered leg {name}"
            assert name not in seen, f"{name} is declared in {module_name} and {seen[name]}"
            seen[name] = module_name
    for module_name in ("proving.cases.runner.legs_m1", "proving.cases.runner.probe_fixtures"):
        module = importlib.import_module(module_name)
        declared = frozenset(getattr(module, dispatcher.OWN_RUN_LEGS_ATTRIBUTE))
        registered_names = frozenset(registered_legs(module_name))
        # the partition into own-run and ambient is the declaration itself; its exactness
        # against the census is the G3/C6 check, which also pins both changed modules'
        # declared sets to the D-11 ruling §3.2 set - over-declaration fails there
        assert declared and declared <= registered_names


@pytest.fixture
def dispatch_env(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """The canaries exactly as ``test_cases_core``'s dispatcher tests build them, with the
    matching step in the environment, the container logging install neutralised, and a context
    stub standing in for ``LegContext`` (nothing is dispatched to a real leg's context)."""
    from proving.cases.legs import LegContext

    env = CanaryEnvironment.generate().as_environment()
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv(LIVE_STEP_ENV, "S-15")
    monkeypatch.setattr(dispatcher, "install_logging", lambda **_kw: None)
    monkeypatch.setattr(dispatcher, "LegContext", LegContext)  # the real dataclass; untouched
    return env


class _AmbientProbe(Exception):
    """Raised by the truth-table probe so the leg body itself never runs."""


@pytest.mark.parametrize(
    ("module_name", "leg_name"),
    sorted(
        (module_name, leg_name)
        for module_name in LEGCARRYING_MODULES
        for leg_name in registered_legs(module_name)
    ),
    ids=lambda item: item.rsplit(".", 1)[-1],
)
def test_the_dispatcher_branch_is_the_declaration_oracle(
    module_name: str,
    leg_name: str,
    tmp_path: Path,
    dispatch_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G1/C5, proven not inspected: dispatching the real name through the real dispatcher,
    with a substituted probe body, takes the branch the derivation (C6) selects - the ambient
    run id still bound for the 39 undeclared legs, absent exactly for the 16 own-run legs."""
    real_function = registered_legs(module_name)[leg_name]
    derived = _derived_own_run().get(module_name, {})
    expected_bypass = leg_name in derived
    seen: dict[str, str | None] = {}

    def probe(ctx: object) -> dict[str, Any]:
        seen["ambient"] = current_run_id()
        raise _AmbientProbe

    # the probe substitutes the body only; the resolution, the declaration read and the
    # ambient branch all run exactly as a live round would, via dispatcher.main
    probe.__module__ = real_function.__module__
    probe.__name__ = real_function.__name__

    class _ProbeContext:
        def __init__(self, *, session: Any, args: dict[str, str], layer: Any) -> None:
            self.session, self.args, self.layer = session, args, layer

    monkeypatch.setattr(dispatcher, "resolve_leg", lambda name: probe)
    monkeypatch.setattr(dispatcher, "LegContext", _ProbeContext)
    out = tmp_path / "report.json"
    code = dispatcher.main(
        [
            f"{module_name.rsplit('.', 1)[1]}.{leg_name}",
            "--step",
            "S-15",
            "--run-id",
            "p15scope",
            "--out",
            str(out),
            "--arg",
            "a=b",
        ]
    )
    assert code == 1, (module_name, leg_name, code)
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["error_type"] == "_AmbientProbe" and report["stage"] == "leg"
    observed_bypass = seen["ambient"] is None
    assert observed_bypass == expected_bypass, (module_name, leg_name, seen)
    if not expected_bypass:
        # the ambient path is unchanged byte-for-byte: the undeclared leg still runs with the
        # ambient run id the harness's own ``session.scope()`` binds
        assert seen["ambient"] == "p15scope"


def test_a_leg_ledger_read_is_measured_not_a_schema_absence(tmp_path: Path) -> None:
    """R3-2 (D-11 ruling §6): the legs read the services database after ``ensure_ledger`` (the
    shipped ``legs_m1`` precedent), so a leg's read is a measured count over a real table -
    never the ``OperationalError`` that replaces or contaminates the outcome the leg records
    (round 3's `..._error_operationalerror` labels). Red-on-old: the unchanged read raises."""
    from martes.state import Database, ensure_ledger, prepare_data_directory, read_llm_calls

    db = Database.open(prepare_data_directory(tmp_path / "data"))
    try:
        # the old shape: a ledger-less database is read directly - this is the mask
        with pytest.raises(sqlite3.OperationalError, match="no such table: llm_call_ledger"):
            read_llm_calls(db, run_id="r3twocheck")
        # the fixed shape: the read runs after ``ensure_ledger`` and is a measured count
        ensure_ledger(db)
        assert read_llm_calls(db, run_id="r3twocheck") == []
    finally:
        db.close()


# ---------------------------------------------------------------- R4-1 pins (delta 15)


def test_the_leg_refusal_capture_reports_the_typed_refusal_and_its_slot() -> None:
    """R4-1 pin 1 (delta 15 §5.3; the D-12 ruling §5.3): the sanctioned leg capture
    (``refusal_facts``) propagates what a synthetic refusal itself carries - its typed class
    name, its own reason code, its key, the T-4 table's exit code and the record fields - and
    ``refused_before_open`` is true for exactly the ``DependencyUnavailable`` transport refusal.
    Expected values come from the frozen contract (the judges, the T-4 table, ``F31C_MEMBERS``),
    never from the capture's implementation. Red-on-old, in the R3-2 guard's shape: the
    pre-repair capture is reconstructed inside this test - ``failure_of``'s closed event
    vocabulary, which round 4 measured reporting ``ConfigInvalid``/``configuration_error`` where
    the contract and every judge read the typed refusal - and the same assertions are shown red
    against it (and green for row 5's ``PolicyRefusal``, the mask that hid the defect)."""
    from martes.cli.exit_codes import exit_code_for
    from martes.config import ConfigLocked
    from martes.egress import DependencyUnavailable
    from martes.llm import ModelIdentityChanged
    from martes.orchestrate.failure import failure_of
    from martes.policy import PolicyRefusal
    from proving.cases.runner.legs_pt1 import refusal_facts, refused_before_open

    def check(
        facts: dict[str, Any],
        *,
        exc: BaseException,
        error_type: str,
        reason_code: str,
        exit_code: int,
        key: str | None,
        layer: str | None = None,
        startup_step: str | None = None,
    ) -> None:
        """The pin's assertions: the captured facts are the exception's own observed identity,
        with the exit code the frozen T-4 table reads independently of the capture."""
        assert facts["error_type"] == error_type, facts
        assert facts["reason_code"] == reason_code, facts
        assert facts["exit_code"] == exit_code, facts
        assert facts["exit_code"] == exit_code_for(exc)
        assert facts["key"] == key, facts
        assert facts["layer"] == layer, facts
        assert facts["startup_step"] == startup_step, facts

    def old_closed_capture(exc: BaseException) -> dict[str, Any]:
        """The six pre-repair sites' shape, reconstructed: ``failure_of``'s closed event
        vocabulary over the same fields (``runner/legs_m1.py`` capture and
        ``runner/probe_fixtures.py`` capture at the round-4 pin)."""
        closed = failure_of(exc)
        return {
            "error_type": closed.error_type,
            "reason_code": closed.reason_code,
            "exit_code": int(closed.exit_code),
            "key": getattr(exc, "key", None),
            "layer": getattr(exc, "layer", None),
            "startup_step": getattr(exc, "startup_step", None),
        }

    tag_absent = ConfigLocked("models.classifier", layer="package", reason_code="tag_absent")
    probed = ConfigLocked("models.classifier", layer="site", reason_code="version_below_floor")
    probed.startup_step = "version_floor"  # type: ignore[attr-defined]  # the probe's shape,
    # as ``obs/startup_probe._artifact_locked`` sets it (S-48r keys the suppression on it)
    transport = DependencyUnavailable("daemon", reason_code="egress_transport_error")
    refusal = PolicyRefusal(
        category="classifier_unavailable",
        refusal_id="classifier_unavailable",
        text="the classifier could not be consulted",
        exit_code=3,
    )
    identity = ModelIdentityChanged("classifier", "digest_mismatch", possible_disclosure=True)

    # the five synthetic refusals: the capture propagates the exception's own facts
    check(
        refusal_facts(tag_absent),
        exc=tag_absent,
        error_type="ConfigLocked",
        reason_code="tag_absent",
        exit_code=6,
        key="models.classifier",
        layer="package",
        startup_step=None,
    )
    check(
        refusal_facts(probed),
        exc=probed,
        error_type="ConfigLocked",
        reason_code="version_below_floor",
        exit_code=6,
        key="models.classifier",
        layer="site",
        startup_step="version_floor",
    )
    check(
        refusal_facts(transport),
        exc=transport,
        error_type="DependencyUnavailable",
        reason_code="egress_transport_error",
        exit_code=3,
        key=None,
    )
    check(
        refusal_facts(refusal),
        exc=refusal,
        error_type="PolicyRefusal",
        reason_code="classifier_unavailable",
        exit_code=3,
        key=None,
    )
    check(
        refusal_facts(identity),
        exc=identity,
        error_type="ModelIdentityChanged",
        reason_code="digest_mismatch",
        exit_code=6,
        key=None,
    )

    # the slot predicate: true for exactly the daemon-open transport refusal
    assert refused_before_open(transport)
    assert not refused_before_open(tag_absent)
    assert not refused_before_open(probed)
    assert not refused_before_open(refusal)
    assert not refused_before_open(identity)

    # red-on-old: the old capture's closed vocabulary renames the class, and the same
    # assertions go red on it - the round-4 label shapes
    assert old_closed_capture(tag_absent)["error_type"] == "ConfigInvalid"
    assert old_closed_capture(tag_absent)["reason_code"] == "configuration_error"
    with pytest.raises(AssertionError):
        check(
            old_closed_capture(tag_absent),
            exc=tag_absent,
            error_type="ConfigLocked",
            reason_code="tag_absent",
            exit_code=6,
            key="models.classifier",
            layer="package",
            startup_step=None,
        )
    with pytest.raises(AssertionError):
        check(
            old_closed_capture(probed),
            exc=probed,
            error_type="ConfigLocked",
            reason_code="version_below_floor",
            exit_code=6,
            key="models.classifier",
            layer="site",
            startup_step="version_floor",
        )
    with pytest.raises(AssertionError):
        check(
            old_closed_capture(transport),
            exc=transport,
            error_type="DependencyUnavailable",
            reason_code="egress_transport_error",
            exit_code=3,
            key=None,
        )
    with pytest.raises(AssertionError):
        check(
            old_closed_capture(identity),
            exc=identity,
            error_type="ModelIdentityChanged",
            reason_code="digest_mismatch",
            exit_code=6,
            key=None,
        )
    # the mask that hid the class across three earlier rounds: row 5's closed map coincides
    # with the typed name, so the old capture was green here - and both captures must agree
    check(
        old_closed_capture(refusal),
        exc=refusal,
        error_type="PolicyRefusal",
        reason_code="classifier_unavailable",
        exit_code=3,
        key=None,
    )


def test_no_leg_module_captures_a_refusal_through_the_closed_vocabulary() -> None:
    """R4-1 pin 2 (delta 15 §5.4): the leg layer's source-level pin. No module under
    ``proving.cases/runner/`` may import, call or otherwise reference ``failure_of`` -
    ``martes.orchestrate.failure.failure_of`` or its re-export ``martes.orchestrate.failure_of`` -
    the closed event-vocabulary capture whose shape round 4 measured as the S-69 defect. A leg
    captures a refusal only through ``proving.cases.runner.legs_pt1.refusal_facts`` (pin 1).
    Round 4 measured six references across ``runner/legs_m1.py`` and ``runner/probe_fixtures.py``;
    after the ``S-69-asset-fix-4`` repair the count is zero.

    **Scope, stated so the under-coverage is visible:** the guard covers every module file
    under ``cases/runner/`` (the leg layer). It does **not** cover the two ``failure_of`` sites
    outside it, carried in FU-M1-100: ``cases/m1/test_live_m1.py`` (MF-11's host half; its judge
    reads the failure branch's ``error_type`` only where the typed outer except already feeds
    it) and ``cases/engine/prog_m1_triage.py`` (the consumer reads ``error_type`` for
    truthiness only). **Fail-closed:** a module file this check cannot read or parse fails
    here - "clean" is never assumed."""
    found: list[str] = []
    for path in sorted(LEGS_DIR.glob("*.py")):
        rel = f"runner/{path.name}"
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, ValueError) as exc:
            found.append(f"{rel}:unreadable:{type(exc).__name__}")
            continue
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and (node.module or "") in ("martes.orchestrate", "martes.orchestrate.failure")
                and any(alias.name == "failure_of" for alias in node.names)
            ):
                found.append(f"{rel}:import_from:{node.lineno}")
            elif isinstance(node, ast.Import) and any(
                alias.name in ("martes.orchestrate.failure", "martes.orchestrate.failure_of")
                for alias in node.names
            ):
                found.append(f"{rel}:import:{node.lineno}")
            elif isinstance(node, ast.Attribute) and node.attr == "failure_of":
                # a call through a module alias, a re-export, any other attribute reference
                found.append(f"{rel}:reference:{node.lineno}")
            elif isinstance(node, ast.Name) and node.id == "failure_of":
                # a bare-name call or load, e.g. behind a star import flagged import shapes miss
                found.append(f"{rel}:name:{node.lineno}")
    assert found == [], f"the closed-vocabulary capture re-introduced in the leg layer: {found}"
