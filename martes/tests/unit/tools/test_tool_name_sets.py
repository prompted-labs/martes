"""``S-99u``: the helper tool-name set is declared once (``S-99p`` F2).

The registry's eval-refused set and the minted child set must be the *same object* as
``HELPER_TOOL_NAMES``, so a fourth helper tool cannot be added to the role while one guard or
the minting path keeps the old three.

What each assertion detects, and what it does not:

* ``CHILD_TOOL_NAMES is HELPER_TOOL_NAMES`` — **red before the alias**; the red-before
  carrier. Two module-level tuple literals are distinct objects, so this can only pass once
  ``mint`` aliases the registry's set.
* ``EVAL_REFUSED_TOOLS is HELPER_TOOL_NAMES`` — **green today by CPython constant folding**:
  the two identical tuple literals in ``registry.py`` fold to one object, so this assertion
  cannot tell an alias from a duplicate literal. It is recorded as a drift guard, not as
  red-before evidence: a value change on one side stops the folding and reddens it.
* registry equality and the ``TOOL_DESCRIPTIONS`` key set — green today; they redden under
  the mutation check when a fourth name reaches the role but not the description map.
* the AST assertion — catches a *re-introduced identical tuple literal* for
  ``EVAL_REFUSED_TOOLS`` in ``registry.py``, which the folding leaves invisible at runtime.
  It reads only ``registry.py``'s source and does not detect a differing literal's value (the
  identity test does) or any other module's declaration.
"""

from __future__ import annotations

import ast
from pathlib import Path

from martes.agents.helpers import mint
from martes.agents.helpers.tools import TOOL_DESCRIPTIONS
from martes.tools import registry
from martes.tools.registry import EVAL_REFUSED_TOOLS, HELPER_TOOL_NAMES, REGISTRY


def test_the_child_set_is_the_helper_set() -> None:
    assert mint.CHILD_TOOL_NAMES is HELPER_TOOL_NAMES


def test_the_eval_refused_set_is_the_helper_set() -> None:
    # Green by constant folding today; after S-99u it is green by aliasing.
    assert EVAL_REFUSED_TOOLS is HELPER_TOOL_NAMES


def test_the_registry_helper_role_is_the_helper_set() -> None:
    assert tuple(spec.name for spec in REGISTRY.tools("helpers")) == HELPER_TOOL_NAMES


def test_the_description_key_set_is_the_helper_set() -> None:
    assert tuple(TOOL_DESCRIPTIONS) == HELPER_TOOL_NAMES


def test_the_registry_source_aliases_the_helper_set_rather_than_repeating_it() -> None:
    """A re-introduced identical literal is invisible at runtime; the source is not."""
    tree = ast.parse(Path(registry.__file__).read_text(encoding="utf-8"))
    assignment: ast.AnnAssign | ast.Assign | None = None
    for node in tree.body:
        if isinstance(node, ast.AnnAssign):
            target = node.target
            if isinstance(target, ast.Name) and target.id == "EVAL_REFUSED_TOOLS":
                assignment = node
        elif isinstance(node, ast.Assign):
            if any(
                isinstance(target, ast.Name) and target.id == "EVAL_REFUSED_TOOLS"
                for target in node.targets
            ):
                assignment = node
    assert assignment is not None, "EVAL_REFUSED_TOOLS is not assigned at module level"
    value = assignment.value
    assert isinstance(value, ast.Name) and value.id == "HELPER_TOOL_NAMES", (
        "EVAL_REFUSED_TOOLS must alias HELPER_TOOL_NAMES, not duplicate its tuple literal"
    )
