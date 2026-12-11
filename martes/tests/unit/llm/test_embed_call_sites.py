"""The embedding calls are reachable only from a fixed set of production sites.

``DaemonClient.embed_text`` takes any plain ``str``, so the type system cannot keep a revealed
request string out of it, and ``embed``/``VocabularyQuery`` are the second route for query text.
The mechanical control is this scan, in the style of ``test_llm_classifier_call_sites``: it walks
every module of the package and asserts the **exact** set of places that call (or take a
reference to) the embedding entries, build a ``VocabularyQuery`` or unwrap one. A new call site
fails here, and the failure names it, so adding one is a reviewable edit of ``EXPECTED``. The set
is compared for equality, not as a subset, so a scan that silently finds nothing fails too.

The scan is static and pattern-limited, and says so: it reads names, not data flow. It catches a
call (``x.embed_text(...)``), a reference that is not a call (``f = x.embed_text``), a
``getattr(x, "embed_text")`` string, an import of ``VocabularyQuery`` under any alias, and a
string equal to a watched name. A second scan checks that no ``.reveal()`` result reaches an
embedding call, directly or through a local name in the same function, and that ``vector/`` and
the wrapper module neither call ``.reveal()`` nor mention ``RequestDerived``. It does not follow a
revealed string through a second function, a container or an attribute; those are the review's
and the wire canary's job (``test_embed_vocabulary_query``).

Each scan function is also run on synthetic sources that must be flagged, so a scan that stopped
looking is a red test here and not a silent pass.
"""

from __future__ import annotations

import ast
from importlib.resources import files
from pathlib import Path
from typing import Final

import pytest

SRC: Final = Path(str(files("martes")))

CALLABLE_NAMES: Final = frozenset(
    {"embed", "embed_text", "embed_image", "composed_text", "_embed_inputs", "VocabularyQuery"}
)
# A bare name is watched only when it is the wrapper's: ``embed`` and the others are common
# attribute names and local variables, and a method is reached through an attribute anyway.
BARE_NAMES: Final = frozenset({"VocabularyQuery"})
EMBED_ENTRIES: Final = frozenset({"embed", "embed_text", "embed_image", "VocabularyQuery"})
UNAMBIGUOUS_STRINGS: Final = CALLABLE_NAMES - {"embed"}
DYNAMIC_LOOKUPS: Final = frozenset({"getattr", "hasattr", "methodcaller", "attrgetter"})

# (path under ``martes/``, name, "call" | "reference") -- the exact set.
EXPECTED: Final = frozenset(
    {
        # The embedding client: the wrapper is imported and admitted by exact type, unwrapped
        # once, and the three entries share one request sink.
        ("llm/client.py", "VocabularyQuery", "reference"),
        ("llm/client.py", "composed_text", "call"),
        ("llm/client.py", "_embed_inputs", "call"),
        # The class's own module names itself only in ``__all__``; it never builds one.
        ("contracts/vocabulary_query.py", "VocabularyQuery", "reference"),
        # The claims channel of the query path: the one production module that builds a
        # ``VocabularyQuery`` (from registry names and provider-record formulas) and embeds it.
        ("fusion/claims_read.py", "VocabularyQuery", "call"),
        ("fusion/claims_read.py", "VocabularyQuery", "reference"),
        ("fusion/claims_read.py", "embed", "call"),
        # The ingest stage embeds claim statements and crops.
        ("orchestrate/ingest.py", "embed_text", "call"),
        ("orchestrate/ingest.py", "embed_image", "call"),
        # The boot identity check embeds one fixed text and one fixed image.
        ("vector/identity.py", "embed_text", "call"),
        ("vector/identity.py", "embed_image", "call"),
    }
)


def _callee(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def embedding_sites(source: str) -> set[tuple[str, str]]:
    """``(name, "call" | "reference")`` for every watched name in ``source``."""
    tree = ast.parse(source)
    called: set[int] = set()
    sites: set[tuple[str, str]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _callee(node)
            if name in CALLABLE_NAMES and (
                isinstance(node.func, ast.Attribute) or name in BARE_NAMES
            ):
                called.add(id(node.func))
                sites.add((name, "call"))
    for node in ast.walk(tree):
        if id(node) in called:
            continue
        if isinstance(node, ast.Attribute) and node.attr in CALLABLE_NAMES:
            sites.add((node.attr, "reference"))
        elif isinstance(node, ast.Name) and node.id in BARE_NAMES:
            sites.add((node.id, "reference"))
        elif isinstance(node, ast.alias) and node.name in CALLABLE_NAMES:
            sites.add((node.name, "reference"))
        elif isinstance(node, ast.Constant) and node.value in UNAMBIGUOUS_STRINGS:
            sites.add((str(node.value), "reference"))
        elif isinstance(node, ast.Call) and _callee(node) in DYNAMIC_LOOKUPS:
            # ``"embed"`` is also a ledger call kind and a role name, so a bare string of it is
            # not a reference; it is one only as the name handed to a dynamic attribute lookup.
            sites.update(
                ("embed", "reference")
                for argument in node.args
                if isinstance(argument, ast.Constant) and argument.value == "embed"
            )
    return sites


def _modules() -> list[tuple[str, str]]:
    return [
        (path.relative_to(SRC).as_posix(), path.read_text(encoding="utf-8"))
        for path in sorted(SRC.rglob("*.py"))
    ]


def _all_sites() -> set[tuple[str, str, str]]:
    return {
        (relative, name, kind)
        for relative, source in _modules()
        for name, kind in embedding_sites(source)
    }


def test_embed_the_embedding_entries_have_exactly_the_expected_call_sites() -> None:
    sites = _all_sites()
    assert sites == EXPECTED, sorted(sites.symmetric_difference(EXPECTED))


# ---------------------------------------------------------------- no revealed text reaches an embed


def _is_reveal(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "reveal"
    )


def _contains_reveal(node: ast.AST, revealed: set[str]) -> bool:
    return any(
        _is_reveal(child) or (isinstance(child, ast.Name) and child.id in revealed)
        for child in ast.walk(node)
    )


def revealed_into_embed(source: str) -> set[str]:
    """Names of the embedding entries given a ``.reveal()`` result in the same function."""
    flagged: set[str] = set()
    for function in ast.walk(ast.parse(source)):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        revealed: set[str] = set()
        for node in ast.walk(function):  # names assigned from an expression holding a reveal
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value:
                if _contains_reveal(node.value, revealed):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    revealed.update(
                        t.id
                        for target in targets
                        for t in ast.walk(target)
                        if isinstance(t, ast.Name)
                    )
        for node in ast.walk(function):
            if isinstance(node, ast.Call) and _callee(node) in EMBED_ENTRIES:
                arguments = [*node.args, *(keyword.value for keyword in node.keywords)]
                if any(_contains_reveal(argument, revealed) for argument in arguments):
                    flagged.add(str(_callee(node)))
    return flagged


def test_embed_no_reveal_result_is_passed_to_an_embedding_entry() -> None:
    flagged = {(relative, name) for relative, source in _modules()
               for name in revealed_into_embed(source)}  # fmt: skip
    assert flagged == set(), sorted(flagged)


def request_text_mentions(source: str) -> set[str]:
    """What a module that must stay clear of request text mentions: ``reveal``, the wrapper."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Attribute) and node.attr in {"RequestDerived", "reveal"}:
            found.add(node.attr)
        elif isinstance(node, ast.Name) and node.id in {"RequestDerived", "reveal"}:
            found.add(node.id)
        elif isinstance(node, ast.alias) and node.name in {"RequestDerived", "reveal"}:
            found.add(node.name)
        elif isinstance(node, ast.Constant) and node.value in {"RequestDerived", "reveal"}:
            found.add(str(node.value))
    return found


def _clear_of_request_text() -> list[tuple[str, str]]:
    return [
        (relative, source)
        for relative, source in _modules()
        if relative.startswith("vector/") or relative == "contracts/vocabulary_query.py"
    ]


def test_embed_the_vector_package_and_the_wrapper_never_touch_request_text() -> None:
    modules = _clear_of_request_text()
    # The scope itself is pinned, so an emptied or renamed package cannot pass for clean.
    assert "vector/store.py" in {relative for relative, _ in modules}
    assert "contracts/vocabulary_query.py" in {relative for relative, _ in modules}
    flagged = {(relative, found) for relative, source in modules
               for found in request_text_mentions(source)}  # fmt: skip
    assert flagged == set(), sorted(flagged)


# ---------------------------------------------------------------- the scans can fail


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("async def f(c, s):\n    return await c.embed_text(s)\n", {("embed_text", "call")}),
        ("async def f(c, s):\n    return await c.embed([s])\n", {("embed", "call")}),
        ("def f(c):\n    g = c.embed_text\n    return g\n", {("embed_text", "reference")}),
        ("def f(c):\n    return getattr(c, 'embed_image')\n", {("embed_image", "reference")}),
        ("def f(c):\n    return getattr(c, 'embed')\n", {("embed", "reference")}),
        ("def f(c):\n    return {'call_kind': 'embed'}\n", set()),
        (
            "from martes.contracts.vocabulary_query import VocabularyQuery as Q\n",
            {("VocabularyQuery", "reference")},
        ),
        ("def f():\n    return VocabularyQuery(names=['x'])\n", {("VocabularyQuery", "call")}),
        ("def f(q):\n    return q.composed_text()\n", {("composed_text", "call")}),
        ("def f(c):\n    return c._embed_inputs(['x'])\n", {("_embed_inputs", "call")}),
    ],
)
def test_embed_the_site_scan_flags_each_way_of_reaching_an_entry(
    source: str, expected: set[tuple[str, str]]
) -> None:
    assert embedding_sites(source) == expected


def test_embed_the_site_scan_ignores_a_definition_and_unrelated_calls() -> None:
    source = (
        "class P:\n    async def embed_text(self, text): ...\n"
        "    async def embed(self, parts): ...\n"
        "def f(x):\n    return x.embedding(1) + embed_text_count\n"
    )
    assert embedding_sites(source) == set()


def test_embed_a_new_call_site_in_a_new_module_changes_the_set() -> None:
    """The exact-set test fails for an added caller: the symmetric difference names it."""
    added = embedding_sites("async def f(c, t):\n    return await c.embed_text(t)\n")
    sites = {("orchestrate/new_module.py", name, kind) for name, kind in added}
    assert (EXPECTED | sites) != EXPECTED
    assert sites <= (EXPECTED | sites) - EXPECTED


@pytest.mark.parametrize(
    "source",
    [
        "async def f(c, d):\n    return await c.embed_text(d.reveal())\n",
        "async def f(c, d):\n    t = d.reveal()\n    return await c.embed_text(t)\n",
        "async def f(c, d):\n    t = d.reveal().strip()\n    return await c.embed_text(t)\n",
        "async def f(c, d):\n    t = d.reveal()\n    u = t + 'x'\n    return await c.embed_text(u)\n",  # noqa: E501
        "async def f(c, d):\n    return await c.embed_text(text=d.reveal())\n",
        "async def f(c, d):\n    return await c.embed([d.reveal()])\n",
        "def f(d):\n    return VocabularyQuery(formulas=[d.reveal()])\n",
    ],
)
def test_embed_the_reveal_scan_flags_a_revealed_value_reaching_an_entry(source: str) -> None:
    assert revealed_into_embed(source) != set()


def test_embed_the_reveal_scan_passes_a_clean_function() -> None:
    clean = (
        "async def f(c, d, s):\n    t = d.reveal()\n    log(t)\n    return await c.embed_text(s)\n"
    )
    assert revealed_into_embed(clean) == set()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("def f(d):\n    return d.reveal()\n", {"reveal"}),
        ("from martes.contracts import RequestDerived\n", {"RequestDerived"}),
        ("def f(x: RequestDerived):\n    ...\n", {"RequestDerived"}),
        ("import martes.contracts as c\nx = c.RequestDerived\n", {"RequestDerived"}),
        ("x = 'reveal'\n", {"reveal"}),
        ("def f(x):\n    return x\n", set()),
    ],
)
def test_embed_the_request_text_scan_flags_what_it_claims_to(
    source: str, expected: set[str]
) -> None:
    assert request_text_mentions(source) == expected
