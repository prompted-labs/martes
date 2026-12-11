"""S28-12 offline fence: what an engine program may not do inside the engine container.

Engine programs (``proving/cases/engine/prog_*.py``, ``proving/runner/engine/prog_*.py``) are test
code passed to the engine as ``python -c <source>``. The S-13 self-test fences their imports.
This file extends the fence with an AST rule forbidding, in any program:

* ``register_kind_extension``, under any name, attribute, import alias or string;
* a test-kind string (``scans.code.product_scans.TEST_KINDS``). A docstring is not code, so it
  is exempt. Reading rows of that kind is allowed, as the ``kind=`` keyword of a ``read_rows``
  call, and so is the count field named exactly ``<kind>_rows``. ``prog_pt0`` uses both to
  count ``test_overlay_active`` rows and show there are none;
* any reference to ``HostRule``, ``ServiceZonePolicy`` or ``EgressPolicy``, which covers their
  construction;
* ``dataclasses.replace`` and ``copy.replace``, under any alias, and ``__replace__``. These are
  the ways a policy is rebuilt.

**Label: pattern-dependent for engine programs, not mechanical.** The rule matches source
patterns. Indirection it does not model is not caught: a computed attribute name, ``exec`` of
built-up text, a string assembled from pieces, or ``importlib``. The engine-side refusal of a
test kind or overlay policy is therefore pattern-dependent for engine programs. Only the product
scans (CS-TESTKIND) and the image scan are mechanical, and they cover product code and the
image, not this test code.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from scans.code.product_scans import TEST_KINDS

TESTS_ROOT = Path(__file__).resolve().parents[2]
PROGRAM_DIRS = (
    TESTS_ROOT / "proving" / "cases" / "engine",
    TESTS_ROOT / "proving" / "runner" / "engine",
    TESTS_ROOT / "proving" / "runner" / "programs",  # test-runner side (L2b probe), same fence
)
FORBIDDEN_NAMES = frozenset(
    {"register_kind_extension", "HostRule", "ServiceZonePolicy", "EgressPolicy", "__replace__"}
)
REPLACE_MODULES = frozenset({"dataclasses", "copy"})


def _docstrings(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                ids.add(id(body[0].value))
    return ids


def _read_rows_kinds(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name == "read_rows":
                ids |= {id(k.value) for k in node.keywords if k.arg == "kind"}
    return ids


def fence_findings(source: str) -> list[str]:
    """Each forbidden pattern in ``source``, as a short rule label with a line number."""
    tree = ast.parse(source)
    exempt = _docstrings(tree) | _read_rows_kinds(tree)
    replace_aliases: set[str] = set()
    findings: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in REPLACE_MODULES:
                    replace_aliases.add(alias.asname or alias.name)
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            findings.append(f"name:{node.id}:{line}")
        elif isinstance(node, ast.Attribute):
            if node.attr in FORBIDDEN_NAMES:
                findings.append(f"attribute:{node.attr}:{line}")
            if (
                node.attr == "replace"
                and isinstance(node.value, ast.Name)
                and node.value.id in replace_aliases
            ):
                findings.append(f"policy_replace:{node.value.id}:{line}")
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name in FORBIDDEN_NAMES or alias.asname in FORBIDDEN_NAMES:
                    findings.append(f"import:{alias.name}:{line}")
                if (node.module or "") in REPLACE_MODULES and alias.name in {"replace", "*"}:
                    findings.append(f"policy_replace:{node.module}:{line}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) in exempt:
                continue
            if "register_kind_extension" in node.value:
                findings.append(f"string:register_kind_extension:{line}")
            for kind in TEST_KINDS:
                if kind in node.value and node.value != f"{kind}_rows":
                    findings.append(f"test_kind:{kind}:{line}")
    return findings


def _programs() -> list[Path]:
    return sorted(p for d in PROGRAM_DIRS for p in d.glob("prog_*.py"))


def test_both_program_directories_are_fenced() -> None:
    programs = _programs()
    assert any(p.parent == PROGRAM_DIRS[0] for p in programs)
    assert (PROGRAM_DIRS[1] / "prog_real_key_count.py") in programs
    assert (PROGRAM_DIRS[2] / "prog_receiver_ready.py") in programs
    assert (PROGRAM_DIRS[2] / "prog_qdrant_ready.py") in programs


@pytest.mark.parametrize("program", _programs(), ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_engine_program_passes_the_fence(program: Path) -> None:
    assert fence_findings(program.read_text(encoding="utf-8")) == []


PLANTED = {
    "register_call": "AuditWriter.register_kind_extension(spec)\n",
    "register_alias": "from martes.audit.chain import register_kind_extension as r\n",
    "register_getattr": "getattr(writer, 'register_kind_extension')(spec)\n",
    "test_kind_write": "audit.write('test_overlay_active', host='h')\n",
    "test_kind_fstring": "kind = f'test_tag_created{1}'\n",
    "test_kind_other_keyword": "read_rows(db, key, other='test_tag_repointed')\n",
    "test_kind_near_count_name": "x = {'test_overlay_active_rows_extra': 1}\n",
    "host_rule": "from martes.egress import HostRule\nHostRule(host='httpbin.org')\n",
    "host_rule_alias": "from martes.egress import HostRule as H\n",
    "service_policy_attr": "import martes.egress as e\ne.ServiceZonePolicy(rules=())\n",
    "egress_policy": "from martes.egress.policy import EgressPolicy\n",
    "dataclasses_replace": "import dataclasses\ndataclasses.replace(policy, service=x)\n",
    "dataclasses_alias": "import dataclasses as dc\ndc.replace(policy, service=x)\n",
    "from_dataclasses": "from dataclasses import replace\nreplace(policy, service=x)\n",
    "copy_replace": "import copy\ncopy.replace(policy, service=x)\n",
    "dunder_replace": "policy.__replace__(service=x)\n",
}


@pytest.mark.parametrize("name", sorted(PLANTED))
def test_planted_program_fails_the_fence(name: str) -> None:
    assert fence_findings(PLANTED[name]), name


def test_allowed_patterns_pass() -> None:
    source = (
        '"""Mentions test_overlay_active and register_kind_extension in a docstring."""\n'
        "rows = read_rows(db, key, kind='test_overlay_active')\n"
        "fields = {'test_overlay_active_rows': len(rows)}\n"
        "name = case.replace(':', '_')\n"
        "from martes.egress import ServiceZone, load_package_policy\n"
    )
    assert fence_findings(source) == []
