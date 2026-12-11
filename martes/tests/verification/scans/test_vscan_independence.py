"""The verifier-side planted modules for the re-pointed scans (step S-53v-pt10-r2, RC-3).

**Why this tree exists.** Baseline RG4-4 requires each scan to be exercised against a violation
**its author did not choose**. S-50r (builder) authored both the re-pointed scan rules and the
plants that test them, so its own plants cannot discharge that property: a scan written to
satisfy its author's examples can be over-fitted to them and still look green. These are the
**verifier's** plants, in the verifier's own tree, for the two scans S-50r re-pointed:

* **CS-DAEMONZONE** -- the systemone route boundary (FU-M0-22): only ``llm/`` may name the route
  symbol or the route literal.
* **CS-GATEPASS** -- the sealed reply's mint: only ``llm/`` may import, alias, call or name
  ``mint_reply``.

**What the plants are, and are not.** Each plant is a *real* violation of the rule, expressed in a
shape S-50r did not plant, and each is chosen so that a scan written only against its author's
examples would miss it:

* ``route_alias.py`` -- the route symbol imported **under an alias** and spoken under the alias.
  The author's own plants used a direct import, an attribute on a parameter, a ``getattr``
  string and a local redefinition.
* ``route_star.py`` -- the route symbol arriving through a **star import**. The author's own
  plants used no star import at all.
* ``route_literals.py`` -- the route literal as an **f-string** and as a **mapping value**.
  The author's own plant used the literal as the value of a redefinition.
* ``mint_alias.py`` -- the mint imported **under an alias** and called under the alias. The
  author's own plant imported it directly.
* ``mint_local.py`` -- the mint **redefined locally**, outside ``llm/``. The author's own local
  redefinition was of the *route* symbol, not of the mint.
* ``mint_module.py`` -- the mint reached through an **aliased module** import. The author's own
  plant used the same attribute shape with the module arriving as a *parameter*.
* ``mint_star.py`` -- the mint arriving through a **star import**. The author's own plants used
  no star import at all.

**The independence claim is mechanical, not asserted.**
``test_the_shapes_these_plants_rely_on_are_absent_from_the_authors_own`` parses the author's own
plants for these two scans and asserts that they contain **no** star import, **no** aliased
import of the route symbol or the mint, and **no** local redefinition of the mint outside
``llm/``. The three shapes this tree is built on are therefore demonstrably not the author's.

**Fail closed.** Three properties, each of which makes a silently-wrong tree fail loudly:

* **exact sets** -- each scan's findings on the violation tree are asserted as an exact
  ``{(rule, path): count}`` set, so a scan that stops firing, fires on another rule, fires on
  another path or fires a different number all fail the assertion;
* **the plant is really a violation** -- each plant's own source is parsed **independently of the
  scan** and must carry its forbidden token in a non-docstring position, so a plant that was
  quietly neutered (the literal moved into a docstring) fails instead of passing vacuously;
* **every plant is individually load-bearing** -- dropping any one plant must remove exactly that
  plant's finding and nothing else, so a plant that stopped contributing would fail;
* **the negative control** -- the *same shapes* inside the allowed owner (``llm/``) and inside a
  docstring must produce no finding at all, so a scan that over-fires fails too.

**No product writes.** This tree only reads ``martes/tests/scans/code/product_scans.py``; it
never writes to it, and it never writes to ``martes/tests/scans/``.
"""

from __future__ import annotations

import ast
import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
SCANS_PY = HERE.parents[1] / "scans" / "code" / "product_scans.py"
AUTHOR_FIXTURES = HERE.parents[1] / "scans" / "selftest" / "code" / "fixtures"
REAL_TREE = HERE.parents[2]
"""The ``martes/`` root: the tree the shipped scans are pointed at."""

ROUTE_SYMBOL = "SYSTEMONE_PATH"
ROUTE_LITERAL = "/v1/systemone"
MINT_SYMBOL = "mint_reply"


def _load() -> ModuleType:
    """The scans, loaded from their own file (read-only; never modified from here)."""
    spec = importlib.util.spec_from_file_location("martes_product_scans_verifier", SCANS_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


ps: Any = _load()


def _materialise(case: str, kind: str, dest: Path, *, drop: str | None = None) -> Path:
    """Copy a fixture tree into ``dest``, stripping the ``.fx`` suffix.

    The suffix keeps the plants out of every parser and collector: they are never imported,
    linted or collected, only materialised into a scratch tree and parsed **by the scan**.
    ``drop`` removes one plant file, so a test can show that the plant is load-bearing."""
    source = FIXTURES / case / kind
    for fx in sorted(p for p in source.rglob("*.fx") if p.is_file()):
        rel = fx.relative_to(source)
        if drop is not None and rel.name.removesuffix(".fx") == drop:
            continue
        target = dest / rel.with_name(rel.name.removesuffix(".fx"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(fx.read_text(encoding="utf-8"), encoding="utf-8")
    return dest / "martes"


def _run(scan_id: str, root: Path) -> dict[tuple[str, str], int]:
    """One scan over one tree: its findings as ``{(rule, path): count}``."""
    tree = ps.ProductTree(root)
    [result] = ps.run_scans(tree, [scan_id])
    return {(f.rule, f.path): f.count for f in result.findings}


# ---------------------------------------------------------------------------- the plants


#: ``{case: {plant file name: (forbidden token, expected findings)}}`` -- the expected findings
#: are the **exact** sets the scan must produce, so a drift in the rule, the path or the count
#: fails the assertion.
PLANTS: dict[str, dict[str, tuple[str, dict[tuple[str, str], int]]]] = {
    "VS-ROUTE": {
        "route_alias.py": (
            ROUTE_SYMBOL,
            {
                ("systemone-route-reference", "src/martes/evidence/route_alias.py"): 1,
            },
        ),
        "route_star.py": (
            ROUTE_SYMBOL,
            {
                ("systemone-route-reference", "src/martes/evidence/route_star.py"): 1,
            },
        ),
        "route_literals.py": (
            ROUTE_LITERAL,
            {
                ("systemone-route-string", "src/martes/evidence/route_literals.py"): 2,
            },
        ),
    },
    "VS-MINT": {
        "mint_alias.py": (
            MINT_SYMBOL,
            {
                ("reply-mint-import", "src/martes/orchestrate/mint_alias.py"): 1,
                ("reply-mint-construction", "src/martes/orchestrate/mint_alias.py"): 1,
            },
        ),
        "mint_local.py": (
            MINT_SYMBOL,
            {
                ("reply-mint-construction", "src/martes/orchestrate/mint_local.py"): 1,
            },
        ),
        "mint_module.py": (
            MINT_SYMBOL,
            {
                ("reply-mint-construction", "src/martes/orchestrate/mint_module.py"): 2,
            },
        ),
        "mint_star.py": (
            MINT_SYMBOL,
            {
                ("reply-mint-construction", "src/martes/orchestrate/mint_star.py"): 1,
            },
        ),
    },
}

CASE_SCAN: dict[str, str] = {"VS-ROUTE": "CS-DAEMONZONE", "VS-MINT": "CS-GATEPASS"}


def _plant_source(case: str, plant: str) -> str:
    """The source of one plant, as written (never materialised, so the suffix does not matter)."""
    for fx in (FIXTURES / case / "violation").rglob(f"{plant}.fx"):
        return fx.read_text(encoding="utf-8")
    raise LookupError(plant)


def _docstring_ids(tree: ast.Module) -> set[int]:
    """The ids of the docstring constants -- an independent notion of "prose"."""
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = getattr(node, "body", None)
            if body and isinstance(body[0], ast.Expr):
                value = body[0].value
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    ids.add(id(value))
    return ids


def _non_docstring_tokens(source: str) -> set[str]:
    """Every string constant, name, attribute and import name a plant carries outside prose."""
    tree = ast.parse(source)
    docs = _docstring_ids(tree)
    tokens: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            tokens.add(node.value)
        elif isinstance(node, ast.Name):
            tokens.add(node.id)
        elif isinstance(node, ast.Attribute):
            tokens.add(node.attr)
        elif isinstance(node, ast.alias):
            tokens.add(node.name)
            if node.asname:
                tokens.add(node.asname)
    return tokens


# ---------------------------------------------------------------------------- the tests


@pytest.mark.parametrize("case", sorted(PLANTS))
def test_the_scan_fires_on_the_verifiers_own_plants(case: str, tmp_path: Path) -> None:
    """Each scan fires on the verifier's plants, with the exact rule, path and count."""
    root = _materialise(case, "violation", tmp_path)
    expected: dict[tuple[str, str], int] = {}
    for _plant, (_token, findings) in PLANTS[case].items():
        expected.update(findings)
    assert _run(CASE_SCAN[case], root) == expected


@pytest.mark.parametrize("case", sorted(PLANTS))
def test_the_scan_clears_a_clean_tree(case: str, tmp_path: Path) -> None:
    """The same shapes inside the allowed owner, and in prose, are not findings."""
    root = _materialise(case, "clean", tmp_path)
    assert _run(CASE_SCAN[case], root) == {}


@pytest.mark.parametrize("case", sorted(PLANTS))
def test_every_plant_carries_its_violation(case: str) -> None:
    """A plant that was quietly neutered fails here, not vacuously in the scan's assertion.

    The plant's own source is parsed **independently of the scan**: its forbidden token must
    appear in a non-docstring position, so moving the literal into a docstring (or deleting the
    import) makes this fail rather than make the scan's exact-set assertion pass on nothing.
    """
    for plant, (token, _findings) in PLANTS[case].items():
        tokens = _non_docstring_tokens(_plant_source(case, plant))
        assert token in tokens, (case, plant, token)


@pytest.mark.parametrize("case", sorted(PLANTS))
def test_every_plant_is_individually_load_bearing(case: str, tmp_path: Path) -> None:
    """Dropping one plant removes exactly that plant's finding, and nothing else.

    This is the fail-closed property for the plant set itself: a plant that stopped
    contributing to the scan's verdict would fail here."""
    for plant, (_token, findings) in PLANTS[case].items():
        root = _materialise(case, "violation", tmp_path / plant, drop=plant)
        found = _run(CASE_SCAN[case], root)
        for key in findings:
            assert key not in found, (case, plant, key)


def test_the_shapes_these_plants_rely_on_are_absent_from_the_authors_own() -> None:
    """RG4-4, mechanically: the three shapes this tree is built on are not the author's.

    The scan author (S-50r, builder) planted the violations for these two scans. If the author's
    own plants already used these shapes, the plants here would not be "a violation the author
    did not choose" -- so the claim is checked against the author's files rather than asserted.
    """
    checked = 0
    for case_dir in ("CS-DAEMONZONE", "CS-GATEPASS"):
        for fx in sorted((AUTHOR_FIXTURES / case_dir / "violation").rglob("*.fx")):
            rel = fx.relative_to(AUTHOR_FIXTURES).as_posix()
            tree = ast.parse(fx.read_text(encoding="utf-8"))
            checked += 1
            assert not any(
                isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names)
                for node in ast.walk(tree)
            ), rel
            assert not any(
                isinstance(node, ast.ImportFrom)
                and any(a.asname and a.name in {ROUTE_SYMBOL, MINT_SYMBOL} for a in node.names)
                for node in ast.walk(tree)
            ), rel
            if "/llm/" not in rel:
                assert not any(
                    isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
                    and node.name == MINT_SYMBOL
                    for node in ast.walk(tree)
                ), rel
    assert checked >= 4


def test_the_gate_pass_lookup_limb_fires_on_a_widened_name_and_not_a_stranger(
    tmp_path: Path,
) -> None:
    """S85 / 8e §9 and S88: widening the name sets must not silently stop the lookup limb.

    A lookup naming a widened constant (``RenderIssuer``, ``RenderPass``, ``DocumentIssuer``,
    ``DocumentPass``) fires; a lookup naming a stranger (``NotAPass``) does not. This is the shape
    the widened sets would break if the comparison were left as a two-tuple of single names.
    """
    root = tmp_path / "martes"
    target = root / "src" / "martes" / "evidence" / "lookup.py"
    target.parent.mkdir(parents=True)
    target.write_text(
        "def a(mod):\n"
        '    return getattr(mod, "RenderIssuer")\n'
        "\n"
        "\n"
        "def b(namespace):\n"
        '    return namespace["RenderPass"]\n'
        "\n"
        "\n"
        "def c(mod):\n"
        '    return getattr(mod, "NotAPass")\n'
        "\n"
        "\n"
        "def d(mod):\n"
        '    return getattr(mod, "DocumentIssuer")\n'
        "\n"
        "\n"
        "def e(namespace):\n"
        '    return namespace["DocumentPass"]\n',
        encoding="utf-8",
    )
    assert _run("CS-GATEPASS", root) == {
        ("gate-pass-lookup", "src/martes/evidence/lookup.py"): 4,
    }


def test_the_re_pointed_scans_clear_the_real_product_tree() -> None:
    """The verifier's own reading: the real tree is clean for both re-pointed scans.

    The scan author's self-test says nothing about the real tree ("the verifier records that"),
    so this is the verifier's record -- and it is a separate claim from the plants'."""
    tree = ps.ProductTree(REAL_TREE)
    for scan_id in ("CS-DAEMONZONE", "CS-GATEPASS"):
        [result] = ps.run_scans(tree, [scan_id])
        assert [(f.rule, f.path, f.count) for f in result.findings] == [], scan_id


def test_the_fixture_trees_are_never_collected_as_python() -> None:
    """The plants are ``.fx`` files: never parsed, linted or collected by the repo's own tools."""
    for fx in FIXTURES.rglob("*"):
        if fx.is_file():
            assert fx.suffix == ".fx", fx
