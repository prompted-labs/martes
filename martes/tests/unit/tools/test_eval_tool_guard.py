"""The eval-run tool guard (plan S-94; Brave ruling §3.3; amendment 2 §6).

At M2 no eval run calls the live search provider, and no provider result feeds an eval or a
judgment. The C-03 registry refuses the helper tools for an eval run: the run's kind is
declared in the registry's scope, and refusing the binding is the binding's own act, proven
here. Offline: no registry edit, no provider, no eval set — the guard is exercised directly,
and the pinned M1 surface is shown unchanged inside the scope.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import cast

import pytest

from martes.tools.registry import (
    EVAL_REFUSED_TOOLS,
    ToolRefused,
    eval_run,
    eval_run_scope,
    refuse_eval_run_tools,
)


def test_the_refused_set_is_exactly_the_helper_tools() -> None:
    # The guard refuses the three helper tools by name; no other tool name is governed here.
    assert EVAL_REFUSED_TOOLS == ("web_search", "fetch_page", "scholarly_search")


def test_eval_run_defaults_to_false_and_the_guard_is_inert_outside() -> None:
    assert eval_run() is False
    refuse_eval_run_tools(["web_search", "fetch_page", "scholarly_search"])
    refuse_eval_run_tools(["final_result"])


def test_an_eval_run_scope_refuses_every_helper_tool() -> None:
    with eval_run_scope():
        for names in (
            ["web_search"],
            ["fetch_page"],
            ["scholarly_search"],
            ["scholarly_search", "web_search", "fetch_page"],
        ):
            with pytest.raises(ToolRefused) as caught:
                refuse_eval_run_tools(names)
            assert caught.value.reason_code == "eval_run_tool_refused"


def test_a_refusal_never_carries_the_name_it_was_given() -> None:
    for name in EVAL_REFUSED_TOOLS:
        with eval_run_scope(), pytest.raises(ToolRefused) as caught:
            refuse_eval_run_tools([name])
        assert name not in str(caught.value)
        assert name not in repr(caught.value.args)


def test_a_scope_ends_and_nested_scopes_hold_their_own_fact() -> None:
    with eval_run_scope():
        assert eval_run() is True
        with eval_run_scope():
            assert eval_run() is True
        assert eval_run() is True
    assert eval_run() is False
    refuse_eval_run_tools(["web_search"])  # inert again


def test_a_non_helper_tool_is_not_refused_inside_the_scope() -> None:
    with eval_run_scope():
        refuse_eval_run_tools(["lookup_extra", "final_result"])


def test_a_non_string_name_is_ignored() -> None:
    # A non-string token is not a name: it is ignored, and no name it could carry is refused.
    with eval_run_scope():
        for bad in (7, None, ["web_search"]):
            refuse_eval_run_tools(cast(Iterable[str], [bad]))
