"""M4 static scans: F-SPARQL, F-OB4, the M4 placeholder scan, the A-TD double boundary.

Authored from the design record and the falsifiers **before** the M4 code exists. The scans are a
verdict instrument: they say what they saw, and
this module records their verdict on the tree at the branch point. Every rule is proven
two ways, which is what makes a green run mean anything:

* a **planted violation** makes it red, with the exact rule and path (``test_*_fires_*``);
* a **clean case** that exercises the allowances the design declares leaves it silent
  (``test_*_passes_*``), including the SQL/SPARQL distinction F-SPARQL depends on.

The shipped idiom is followed: findings carry a rule and a path only, never matched content
(C5), and planted sources live as ``*.fx`` templates under ``fixtures/m4_planted/`` which no
scanner, linter or collector reads. Most violations are planted inline under pytest's
``tmp_path``; the ``m4_ports`` module shapes are kept as ``.fx`` files because they are whole
module shapes worth pinning. The real-tree scans never target the fixtures directory.

Run from ``martes/``::

    uv run --offline pytest tests/scans/test_m4_scans.py -q
"""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

HERE = Path(__file__).resolve().parent
MARTES_ROOT = HERE.parents[1]  # martes/
PLANTED = HERE / "fixtures" / "m4_planted"
_PLANTED_REL = "tests/scans/fixtures/m4_planted/"

# ---------------------------------------------------------------------------------------------
# Rule scope, from the design record and the A-TD constraints.
# ---------------------------------------------------------------------------------------------

# F-SPARQL (design §4.3): no SPARQL keyword string literal in these packages.
SPARQL_PACKAGES: tuple[str, ...] = ("fusion", "retract", "review", "orchestrate")

# The M4-owned paths the placeholder scan watches (the plan's write sets). Everything else in
# ``src/`` is M3 code and is outside this step's verdict.
M4_DIRS: tuple[str, ...] = (
    "src/martes/fusion/",
    "src/martes/retract/",
    "src/martes/review/",
)
M4_FILES: frozenset[str] = frozenset(
    {
        "src/martes/orchestrate/m4_ports.py",
        "src/martes/orchestrate/errors_m4.py",
        "src/martes/orchestrate/ask.py",
        "src/martes/orchestrate/research_wait.py",
        "src/martes/orchestrate/nested_ingest.py",
        "src/martes/contracts/coverage.py",
        "src/martes/contracts/paper_evidence.py",
        "src/martes/contracts/fusion_policy.py",
        "src/martes/contracts/dossier_v2.py",
        "src/martes/contracts/answer.py",
        "src/martes/contracts/store_query.py",
        "src/martes/contracts/doi_outcome.py",
        "src/martes/contracts/retraction.py",
        "src/martes/contracts/review_decision.py",
        "src/martes/contracts/eval_verdict.py",
        "src/martes/contracts/result_v3.py",
        "src/martes/contracts/nomination.py",
        "src/martes/contracts/query_spec.py",
        "src/martes/state/retraction_schema.py",
        "src/martes/state/review_schema.py",
        "src/martes/state/fusion_schema.py",
        "src/martes/prompts/profile_catalog.py",
        "src/martes/cli/ask.py",
        "src/martes/cli/retract.py",
        "src/martes/cli/review.py",
        "src/martes/dossier/build.py",
        "src/martes/dossier/errors.py",
        "src/martes/rank/candidates.py",
        "src/martes/validate/writeup.py",
        "src/martes/validate/numbers.py",
        "src/martes/validate/errors.py",
        "src/martes/validate/briefs.py",
        "src/martes/render/engine.py",
        "src/martes/render/assemble.py",
        "src/martes/render/view.py",
        "src/martes/eval/judge_m4.py",
    }
)

# A-TD: every double lives under ``tests/``; ``m4_ports`` holds Protocols only.
DOUBLE_MODULE_STEMS: frozenset[str] = frozenset(
    {"doubles", "fakes", "stubs", "test_doubles", "m4_doubles"}
)
DOUBLE_CLASS_NAME = re.compile(r"^(?:Fake|Stub|Mock|Dummy)[A-Z_0-9]")
M4_PORTS = "src/martes/orchestrate/m4_ports.py"
TEST_IMPORT_ROOTS: frozenset[str] = frozenset({"tests", "proving"})
_NON_RUNTIME_TEST_SWITCH = re.compile(r"\b(__debug__|TESTING|testing|sys\.modules)\b")


# ---------------------------------------------------------------------------------------------
# Findings: a rule and a path only; no field can hold matched content.
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    rule: str
    path: str


# A SPARQL query literal, not merely a word that SPARQL also uses. This distinction is the whole
# point: ``orchestrate/ingest.py`` legitimately carries a *SQL* string (``SELECT job_id FROM
# inbox_job WHERE doi = ?``), and a scan that flagged it would be red on a correct branch. A
# SPARQL literal opens a query, names a variable inside a group, or is a graph/data operation.
SPARQL_TEXT = re.compile(
    r"(?is)"
    r"(?:PREFIX\s+[A-Za-z][\w-]*:\s*<|BASE\s*<)"
    r"|(?:SELECT|ASK|CONSTRUCT|DESCRIBE)\b[^{}]*\{[^{}]*\?\w+"
    r"|(?:INSERT|DELETE)\s+DATA\b"
    r"|DELETE\s+WHERE\b"
    r"|(?:DROP|CLEAR)\s+(?:SILENT\s+)?GRAPH\b"
    r"|WITH\s*<[^>]+>\s*DELETE\b"
)


def iter_python(root: Path) -> Iterator[tuple[str, str, ast.Module | None]]:
    """Every ``.py`` under ``root`` as ``(relative path, text, parsed tree)``.

    The planted-fixture directory is never a scan target, on the real tree or on a planted one:
    a fixture that could redden the scan it plants for would make the proof circular.
    """
    if not root.is_dir():
        return
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        if PLANTED in path.parents or rel.startswith(_PLANTED_REL):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree: ast.Module | None = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            tree = None
        yield rel, text, tree


def _call_name(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def _chain_idents(node: ast.AST) -> list[str]:
    out: list[str] = []
    cur: ast.AST = node
    while True:
        if isinstance(cur, ast.Attribute):
            out.append(cur.attr)
            cur = cur.value
        elif isinstance(cur, ast.Name):
            out.append(cur.id)
            return out
        elif isinstance(cur, ast.Call):
            cur = cur.func
        elif isinstance(cur, ast.Subscript):
            cur = cur.value
        else:
            return out


# ---------------------------------------------------------------------------------------------
# F-SPARQL: an AST/regex scan finds no SPARQL keyword string literal (design §4.3).
# ---------------------------------------------------------------------------------------------


def scan_f_sparql(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for rel, _text, tree in iter_python(root):
        if not any(rel.startswith(f"src/martes/{package}/") for package in SPARQL_PACKAGES):
            continue
        if tree is None:
            findings.append(Finding("unparseable", rel))
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if SPARQL_TEXT.search(node.value):
                    findings.append(Finding("sparql-text-literal", rel))
    return findings


# ---------------------------------------------------------------------------------------------
# F-OB4: no call to ``research_from_config`` outside ``cli/`` and ``tests/`` (design §4.17.5).
# ---------------------------------------------------------------------------------------------


def scan_f_ob4(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for rel, _text, tree in iter_python(root):
        if tree is None:
            findings.append(Finding("unparseable", rel))
            continue
        allowed = rel.startswith("src/martes/cli/") or rel.startswith("tests/")
        if allowed:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _call_name(node) == "research_from_config":
                findings.append(Finding("research-from-config-call", rel))
    return findings


# ---------------------------------------------------------------------------------------------
# The M4 placeholder scan: no stub, fake or placeholder body on an M4 path (design §4.8, §4.12).
# The rule is the shipped CS-PLACEHOLDER scan, filtered to the M4 paths.
# ---------------------------------------------------------------------------------------------


def _load_product_scans() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "martes_product_scans_m4", HERE / "code" / "product_scans.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["martes_product_scans_m4"] = module
    spec.loader.exec_module(module)
    return module


_PS: Any = _load_product_scans()


def is_m4_path(rel: str) -> bool:
    return rel in M4_FILES or rel.startswith(M4_DIRS)


def scan_placeholders_m4(root: Path) -> list[Finding]:
    tree = _PS.ProductTree(root)
    [result] = _PS.run_scans(tree, ["CS-PLACEHOLDER"])
    return [
        Finding(str(finding.rule), str(finding.path))
        for finding in result.findings
        if is_m4_path(str(finding.path))
    ]


# ---------------------------------------------------------------------------------------------
# A-TD: no test double is importable from ``src/``.
# ---------------------------------------------------------------------------------------------


def _runtime_imports(tree: ast.Module) -> Iterator[tuple[ast.stmt, list[str]]]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield node, [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module is not None:
            yield node, [node.module]


def _is_stub(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    body = list(func.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    if not body:
        return True
    for stmt in body:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            if stmt.value.value is Ellipsis:
                continue
        if isinstance(stmt, ast.Raise) and isinstance(stmt.exc, ast.Name):
            if stmt.exc.id == "NotImplementedError":
                continue
        return False
    return True


def _scan_m4_ports(rel: str, tree: ast.Module) -> list[Finding]:
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            if not _is_stub(node):
                findings.append(Finding("m4_ports-concrete-implementation", rel))
        elif isinstance(node, ast.ClassDef):
            bases = {ident for base in node.bases for ident in _chain_idents(base)}
            if "Protocol" not in bases:
                findings.append(Finding("m4_ports-non-protocol-class", rel))
        elif isinstance(node, ast.If) and _NON_RUNTIME_TEST_SWITCH.search(ast.unparse(node.test)):
            findings.append(Finding("m4_ports-test-switch", rel))
    return findings


def scan_test_double_boundary(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for rel, _text, tree in iter_python(root):
        if not rel.startswith("src/martes/"):
            continue
        if tree is None:
            findings.append(Finding("unparseable", rel))
            continue
        if Path(rel).stem in DOUBLE_MODULE_STEMS:
            findings.append(Finding("double-module-in-src", rel))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and DOUBLE_CLASS_NAME.match(node.name):
                findings.append(Finding("double-class-in-src", rel))
        for _stmt, candidates in _runtime_imports(tree):
            if any(name.split(".")[0] in TEST_IMPORT_ROOTS for name in candidates):
                findings.append(Finding("src-imports-tests", rel))
        if rel == M4_PORTS:
            findings.extend(_scan_m4_ports(rel, tree))
    return findings


# ---------------------------------------------------------------------------------------------
# Planting helpers: a ``martes/``-rooted tree under pytest's ``tmp_path``.
# ---------------------------------------------------------------------------------------------


def _plant(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return root


def _materialise_fx(dest: Path, name: str, rel: str) -> Path:
    source = PLANTED / name
    text = source.read_text(encoding="utf-8")
    target = dest / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def _rules(findings: list[Finding]) -> set[tuple[str, str]]:
    return {(finding.rule, finding.path) for finding in findings}


# ---------------------------------------------------------------------------------------------
# F-SPARQL could-fail.
# ---------------------------------------------------------------------------------------------

SPARQL_VIOLATION = '''
QUERY = """
PREFIX m4: <urn:martes:m4:>
SELECT ?value WHERE { ?value m4:property ?property } LIMIT 10
"""
'''


def test_f_sparql_fires_on_a_planted_literal(tmp_path: Path) -> None:
    root = _plant(
        tmp_path,
        {
            "src/martes/fusion/reads.py": SPARQL_VIOLATION,
            "src/martes/retract/store.py": 'TEXT = "ASK { ?s ?p ?o }"\n',
        },
    )
    assert _rules(scan_f_sparql(root)) == {
        ("sparql-text-literal", "src/martes/fusion/reads.py"),
        ("sparql-text-literal", "src/martes/retract/store.py"),
    }


def test_f_sparql_passes_a_clean_tree_including_sql(tmp_path: Path) -> None:
    """A SQL literal and template ids are not SPARQL; the shipped SQL in ``ingest.py`` is green."""
    root = _plant(
        tmp_path,
        {
            "src/martes/fusion/reads.py": (
                'TEMPLATE = "m4.values_by_property"\n'
                'REASON = "graph"\n'
                'SQL = "SELECT job_id FROM inbox_job WHERE doi = ? ORDER BY created_at"\n'
            ),
            "src/martes/orchestrate/planted.py": (
                'def pick(name: str) -> str:\n    return f"{name}"\n'
            ),
        },
    )
    assert scan_f_sparql(root) == []


# ---------------------------------------------------------------------------------------------
# F-OB4 could-fail.
# ---------------------------------------------------------------------------------------------

RESEARCH_CALL = "from martes.orchestrate.research import research_from_config\n"


def test_f_ob4_fires_on_a_planted_call(tmp_path: Path) -> None:
    root = _plant(
        tmp_path,
        {
            "src/martes/orchestrate/wait.py": (
                RESEARCH_CALL
                + "async def go(request: str, config: object) -> object:\n"
                "    return await research_from_config(request, config)  # type: ignore[arg-type]\n"
            )
        },
    )
    assert _rules(scan_f_ob4(root)) == {
        ("research-from-config-call", "src/martes/orchestrate/wait.py")
    }


def test_f_ob4_passes_cli_and_tests(tmp_path: Path) -> None:
    root = _plant(
        tmp_path,
        {
            "src/martes/cli/research.py": (
                RESEARCH_CALL
                + "async def go(request: str, config: object) -> object:\n"
                "    return await research_from_config(request, config)  # type: ignore[arg-type]\n"
            ),
            "tests/unit/test_research.py": RESEARCH_CALL + "call = research_from_config\n",
            "src/martes/orchestrate/research.py": (
                RESEARCH_CALL.replace("from martes.orchestrate.research ", "")
                + "async def research_from_config(request: str, config: object) -> object:\n"
                "    return None\n"
                '__all__ = ["research_from_config"]\n'
            ),
        },
    )
    assert scan_f_ob4(root) == []


# ---------------------------------------------------------------------------------------------
# Placeholder scan could-fail (CS-PLACEHOLDER, filtered to M4 paths).
# ---------------------------------------------------------------------------------------------


def test_placeholder_scan_fires_on_an_m4_planted_stub(tmp_path: Path) -> None:
    root = _plant(
        tmp_path,
        {
            "src/martes/fusion/reads.py": (
                "def read(store: object) -> None:\n"
                "    pass\n"
            ),
            "src/martes/orchestrate/m4_ports.py": (
                "from typing import Protocol\n\n"
                "class Meter(Protocol):\n"
                "    def add(self, cents: int) -> None:\n"
                "        ...\n"
            ),
        },
    )
    assert _rules(scan_placeholders_m4(root)) == {
        ("placeholder-body", "src/martes/fusion/reads.py")
    }


def test_placeholder_scan_ignores_non_m4_paths(tmp_path: Path) -> None:
    """The M3 ``NotImplementedError`` template method is not this step's finding."""
    root = _plant(
        tmp_path,
        {
            "src/martes/markdown/stage.py": (
                "class Stage:\n"
                "    async def _work(self) -> str:\n"
                "        raise NotImplementedError\n"
            ),
            "src/martes/fusion/reads.py": (
                "def read(store: object) -> int:\n    return 1\n"
            ),
        },
    )
    assert scan_placeholders_m4(root) == []


# ---------------------------------------------------------------------------------------------
# A-TD double boundary could-fail.
# ---------------------------------------------------------------------------------------------


def test_double_boundary_fires_on_all_four_shapes(tmp_path: Path) -> None:
    root = _plant(
        tmp_path,
        {
            "src/martes/fusion/fakes.py": "VALUE = 1\n",
            "src/martes/rank/table.py": "class FakeRanker:\n    pass\n",
            "src/martes/orchestrate/ask.py": "import tests.doubles\n",
        },
    )
    _materialise_fx(root, "m4_ports_violation.py.fx", M4_PORTS)
    assert _rules(scan_test_double_boundary(root)) == {
        ("double-module-in-src", "src/martes/fusion/fakes.py"),
        ("double-class-in-src", "src/martes/rank/table.py"),
        ("src-imports-tests", "src/martes/orchestrate/ask.py"),
        ("m4_ports-non-protocol-class", M4_PORTS),
        ("m4_ports-concrete-implementation", M4_PORTS),
        ("m4_ports-test-switch", M4_PORTS),
    }


def test_double_boundary_passes_a_protocol_only_ports_module(tmp_path: Path) -> None:
    root = _plant(tmp_path, {"src/martes/rank/table.py": "class Ranker:\n    pass\n"})
    _materialise_fx(root, "m4_ports_clean.py.fx", M4_PORTS)
    assert scan_test_double_boundary(root) == []


def test_double_boundary_unparseable_file_fails_closed(tmp_path: Path) -> None:
    root = _plant(tmp_path, {"src/martes/fusion/broken.py": "def oops(:\n"})
    assert _rules(scan_test_double_boundary(root)) == {
        ("unparseable", "src/martes/fusion/broken.py")
    }


# ---------------------------------------------------------------------------------------------
# The fixtures directory is never a scan target (so the planted proof cannot be circular).
# ---------------------------------------------------------------------------------------------


def test_planted_fixtures_dir_is_excluded_from_every_scan(tmp_path: Path) -> None:
    root = _plant(
        tmp_path,
        {
            "tests/scans/fixtures/m4_planted/reads.py": SPARQL_VIOLATION,
            "src/martes/fusion/reads.py": 'TEMPLATE = "m4.values_by_property"\n',
        },
    )
    assert scan_f_sparql(root) == []
    assert all(
        "fixtures/m4_planted" not in rel for rel, _text, _tree in iter_python(root)
    )


# ---------------------------------------------------------------------------------------------
# The scans' verdict on the tree at the branch point. M4 paths do not exist yet, so the
# placeholder verdict is inert until the skeletons land.
# ---------------------------------------------------------------------------------------------


def test_f_sparql_clean_on_the_real_tree() -> None:
    assert scan_f_sparql(MARTES_ROOT) == []


def test_f_ob4_clean_on_the_real_tree() -> None:
    assert scan_f_ob4(MARTES_ROOT) == []


def test_placeholder_scan_clean_on_the_real_m4_paths() -> None:
    assert scan_placeholders_m4(MARTES_ROOT) == []


def test_no_test_double_in_the_real_src_tree() -> None:
    assert scan_test_double_boundary(MARTES_ROOT) == []
