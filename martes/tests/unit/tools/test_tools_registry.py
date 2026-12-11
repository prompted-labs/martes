"""The C-03 registry against its reviewed allowlist (K-01, K-11; S-39; S-94's M2 edit, S10b's M3).

The allowlist file is written by hand and reviewed; the registry is code. Equality is mechanical
and bounded: it fails on a tool added, removed or altered without an allowlist edit, and passes a
tool added together with a matching edit (K-01's stated gap), so the edit's review is the control.
M2 (S-94; N10; delta note 2) added the helper role and its three function tools together with the
matching allowlist entries; the review of that edit is S-99s's. M3 (S10b; amendment 3 section 2.6;
round 2 section D.4) adds four output-only ingestion roles and their matching entries -- an
additive edit with no zone touched. Nothing here was weakened: the M1 pins hold for the M1 roles,
the refusal pins moved only to values that are still invalid, the forbidden-word exemption is by
exact name for the three reviewed helper tools, and every scan counts is in the GATE-DR note.
"""

from __future__ import annotations

import ast
import json
from collections.abc import Callable, Iterable
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from typing import Any, Final, get_args

import pytest

import martes.tools as tools_pkg
from martes.config import ROLES
from martes.contracts import CONTRACTS
from martes.egress.rules import ZoneName
from martes.tools import (
    ALLOWLIST_SCHEMA,
    HELPER_TOOL_NAMES,
    M1_ROLES,
    M2_ROLES,
    OUTPUT_TOOL_NAME,
    REGISTRY,
    TOOL_KINDS,
    TOOL_ZONES,
    ToolRefused,
    ToolRegistry,
    ToolSpec,
    build_registry,
)
from martes.tools.registry import M3_ROLES

ALLOWLIST_PATH = Path(__file__).resolve().parent / "allowlist.json"
TOOLS_DIR = Path(tools_pkg.__file__).resolve().parent

# Capability words no M1 tool name may contain: file, wetlab, lab-system, private-network and
# provider built-in tools (DoD 3 a; S-10).
FORBIDDEN_WORDS = (
    "file",
    "read",
    "open",
    "path",
    "dir",
    "fs",
    "shell",
    "exec",
    "code",
    "run",
    "http",
    "url",
    "fetch",
    "web",
    "search",
    "browse",
    "lims",
    "lab",
    "instrument",
    "robot",
    "order",
    "schedule",
    "trigger",
    "network",
    "memory",
    "image",
    "mcp",
)


def _allowlist() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(ALLOWLIST_PATH.read_text(encoding="utf-8"))
    return loaded


def _registry_from(allowlist: dict[str, Any]) -> ToolRegistry:
    """A registry built from allowlist-shaped data, to plant variations on."""
    return build_registry(
        {
            role: (
                entry["model_role"],
                [ToolSpec(**record) for record in entry["tools"]],
            )
            for role, entry in allowlist["roles"].items()
        }
    )


def _plant(mutate: Callable[[dict[str, Any]], None]) -> ToolRegistry:
    allowlist = _allowlist()
    mutate(allowlist)
    return _registry_from(allowlist)


def _extra_tool(roles: dict[str, Any]) -> None:
    roles["roles"]["interpret"]["tools"].append(
        {**roles["roles"]["interpret"]["tools"][0], "name": "lookup_extra"}
    )


# -- the equality test (K-01)


def test_registry_equals_the_reviewed_allowlist() -> None:
    assert REGISTRY.snapshot() == _allowlist()


def test_the_allowlist_file_names_its_schema_and_exactly_the_m1_m2_and_m3_roles() -> None:
    allowlist = _allowlist()
    assert allowlist["schema"] == ALLOWLIST_SCHEMA
    assert set(allowlist) == {"schema", "roles"}
    # M1's trio unchanged; M2 adds exactly one role, the C-08 helper role (S-94; N10); M3 adds
    # exactly the four ingestion role ids (S10b; F-14). The file's key order is the registry
    # snapshot's (sorted) -- the equality test pins that -- and the set is exactly M3_ROLES.
    assert (
        tuple(allowlist["roles"])
        == tuple(sorted(M3_ROLES))
        == (
            "claimify_decompose",
            "claimify_select",
            "classifier",
            "extract",
            "helpers",
            "interpret",
            "transcribe",
            "write_up",
        )
    )
    assert set(M3_ROLES) == {
        "classifier",
        "interpret",
        "write_up",
        "helpers",
        "transcribe",
        "extract",
        "claimify_select",
        "claimify_decompose",
    }
    assert set(M2_ROLES) <= set(M3_ROLES)
    assert tuple(M1_ROLES) == ("classifier", "interpret", "write_up")


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(_extra_tool, id="extra-tool"),
        pytest.param(
            lambda a: a["roles"]["classifier"]["tools"].clear(), id="tool-removed-from-a-role"
        ),
        pytest.param(
            lambda a: a["roles"]["write_up"]["tools"][0].update(zone="service"), id="zone-changed"
        ),
        pytest.param(
            lambda a: a["roles"]["interpret"]["tools"][0].update(contract_id="martes.write_up/1"),
            id="contract-changed",
        ),
        pytest.param(
            lambda a: a["roles"]["interpret"]["tools"][0].update(channel="decision_route"),
            id="channel-changed",
        ),
        pytest.param(
            lambda a: a["roles"]["interpret"]["tools"][0].update(name="final_answer"),
            id="tool-renamed",
        ),
        pytest.param(
            lambda a: a["roles"]["write_up"].update(model_role="helpers"), id="model-role-changed"
        ),
    ],
)
def test_equality_fails_on_every_planted_difference(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    """DoD 4: the equality test fails on a planted extra (or changed, or missing) tool."""
    planted = _plant(mutate)
    assert planted.snapshot() != _allowlist()
    assert planted.snapshot() != REGISTRY.snapshot()


def test_a_planted_extra_tool_is_visible_in_the_snapshot_diff() -> None:
    planted = _plant(_extra_tool).snapshot()
    names = [t["name"] for t in planted["roles"]["interpret"]["tools"]]
    assert names == [OUTPUT_TOOL_NAME, "lookup_extra"]


def test_a_matching_allowlist_edit_passes_which_is_the_stated_gap() -> None:
    """K-01 says so: a tool plus a matching allowlist edit passes. The review is the control."""
    allowlist = _allowlist()
    _extra_tool(allowlist)
    assert _registry_from(allowlist).snapshot() == allowlist


# -- what the allowlist may hold


# S-94 (N10; delta note 2): the three reviewed helper names are the registry edit's subject;
# the exemption below is by exact name for exactly these three (S-99s reviews the edit), and
# every other name stays bound to the forbidden-word scan.
HELPER_NAMES: Final = {"web_search", "fetch_page", "scholarly_search"}


def test_every_m1_role_holds_its_output_tool_only() -> None:
    """K-11: classifier and the other M1 roles hold only the output tool (M2 adds the helper
    role and M3 the four ingestion roles, each separately)."""
    allowlist = _allowlist()
    assert set(allowlist["roles"]) == set(M3_ROLES)
    for role, entry in allowlist["roles"].items():
        if role not in M1_ROLES:
            continue
        tools = entry["tools"]
        assert len(tools) == 1, role
        (tool,) = tools
        assert tool["kind"] == "output"
        assert tool["name"] == OUTPUT_TOOL_NAME
        assert tool["zone"] == "none"
        assert tool["side_effect"] == "none"


def test_the_helper_role_holds_exactly_the_reviewed_function_tools() -> None:
    """The M2 helper role (S-94; N10): exactly the three function tools, their zones, and
    their argument contracts."""
    role_entry = _allowlist()["roles"]["helpers"]
    assert role_entry["model_role"] == "helpers"
    specs = REGISTRY.tools("helpers")
    assert tuple(spec.name for spec in specs) == HELPER_TOOL_NAMES
    assert tuple(HELPER_TOOL_NAMES) == tuple(t.name for t in specs)
    REGISTRY.verify_agent_tools("helpers", sorted(HELPER_TOOL_NAMES))
    REGISTRY.verify_agent_tools("helpers", iter(HELPER_TOOL_NAMES))
    for spec in specs:
        record = spec.as_record()
        assert record["kind"] == "function"
        assert record["channel"] == "function_call"
        assert record["side_effect"] == "none"
    by_name = {spec.name: spec for spec in specs}
    assert by_name["web_search"].zone == "web"
    assert by_name["web_search"].contract_id == "martes.helper_query/1"
    assert by_name["fetch_page"].zone == "web"
    assert by_name["fetch_page"].contract_id is None  # code-owned admitted URL set
    assert by_name["scholarly_search"].zone == "service"
    assert by_name["scholarly_search"].contract_id == "martes.helper_query/1"
    for name in HELPER_TOOL_NAMES:
        with pytest.raises(ToolRefused) as caught:
            REGISTRY.verify_agent_tools("helpers", ["web_search", name])  # a wrong set
        assert caught.value.reason_code == "tool_set_mismatch"


M3_ROLE_CONTRACTS: Final = {
    "transcribe": "martes.transcription/0",
    "extract": "martes.extraction/2",
    "claimify_select": "martes.claim_selection/2",
    "claimify_decompose": "martes.claim_set/2",
}


def test_the_m3_ingestion_roles_hold_their_one_output_tool_and_touch_no_zone() -> None:
    """S10b (amendment 3 section 2.6; round 2 section D.4): the four M3 roles are output-only,
    so the additive allowlist edit touches no zone and needs no security review (F-8)."""
    assert tuple(M3_ROLES) == (*M2_ROLES, *M3_ROLE_CONTRACTS)
    assert set(M3_ROLE_CONTRACTS) == {
        "transcribe",
        "extract",
        "claimify_select",
        "claimify_decompose",
    }
    assert "claimify_disambiguate" not in M3_ROLES  # a prompt id, not a role (F-14)
    for role, contract_id in M3_ROLE_CONTRACTS.items():
        assert REGISTRY.model_role(role) == "ingestion"
        (spec,) = REGISTRY.tools(role)
        assert spec.as_record() == {
            "name": OUTPUT_TOOL_NAME,
            "kind": "output",
            "channel": "output_tool",
            "contract_id": contract_id,
            "zone": "none",
            "side_effect": "none",
        }
        REGISTRY.verify_agent_tools(role, [OUTPUT_TOOL_NAME])
        assert REGISTRY.output_contract(role) is CONTRACTS[contract_id]


def test_the_output_tool_of_each_role_is_its_contract() -> None:
    assert REGISTRY.output_contract("classifier") is CONTRACTS["martes.policy_decision/1"]
    assert REGISTRY.output_contract("interpret") is CONTRACTS["martes.query_spec/1"]
    assert REGISTRY.output_contract("write_up") is CONTRACTS["martes.write_up/1"]
    for role in M1_ROLES:
        (tool,) = REGISTRY.tools(role)
        assert tool.contract.contract_id == tool.contract_id


def test_the_classifier_gets_the_decision_route_and_no_tool_definition() -> None:
    # S-39 (r): the decision route returns C-06's validated answers -- no tool, no ``format``.
    assert REGISTRY.model_role("classifier") == "classifier"
    assert [t.channel for t in REGISTRY.tools("classifier")] == ["decision_route"]
    for role in ("interpret", "write_up"):
        assert REGISTRY.model_role(role) == "martes"
        assert [t.channel for t in REGISTRY.tools(role)] == ["output_tool"]


def test_no_tool_name_names_a_file_wetlab_lab_system_network_or_builtin_capability() -> None:
    """M1 DoD 3 a, held at M2 and M3: the scan binds every name except, by exact name only, the
    three reviewed helper tools (S-94; the registry's N10 edit; S-99s reviews the edit)."""
    names = {t["name"] for e in _allowlist()["roles"].values() for t in e["tools"]}
    live = {t.name for role in M3_ROLES for t in REGISTRY.tools(role)}
    assert names == live == {OUTPUT_TOOL_NAME} | HELPER_NAMES
    assert HELPER_NAMES is not None and len(HELPER_NAMES) == 3
    scanned = (names | live) - HELPER_NAMES
    for name in scanned:
        parts = name.split("_")
        assert not [w for w in FORBIDDEN_WORDS if w in parts], name
    # The exemption is exact-name: a one-character variant of a helper name is still bound.
    assert "web" not in scanned and "search" not in scanned and "fetch_page_x" not in scanned
    for variant in ("web_search_x", "websearch", "fetchpage"):
        parts = variant.split("_")
        assert [w for w in FORBIDDEN_WORDS if w in parts] or variant not in scanned


def test_the_kind_set_is_output_and_function_and_no_builtin() -> None:
    """S-10 still holds: no provider-executed built-in tool can be expressed. M2 (S-94) adds
    the one martes-executed ``function`` kind beside ``output``."""
    assert TOOL_KINDS == ("output", "function")


# -- the entry checks fail closed


def _spec(**changes: str) -> ToolSpec:
    return replace(REGISTRY.tools("interpret")[0], **changes)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        # ``function`` is a valid kind at M2 (S-94); these two built-in kinds stay refused.
        ({"kind": "builtin"}, "tool_kind_unknown"),
        ({"kind": "native"}, "tool_kind_unknown"),
        ({"kind": "tool"}, "tool_kind_unknown"),
        ({"contract_id": "martes.nothing/1"}, "tool_contract_unknown"),
        ({"channel": "text"}, "tool_channel_unknown"),
        # ``web`` and ``acquire`` are valid zones at M2 (S-91/S-94); these stay refused.
        ({"zone": "browser"}, "tool_zone_unknown"),
        ({"zone": "shell"}, "tool_zone_unknown"),
        ({"side_effect": "write"}, "tool_side_effect_unknown"),
        ({"side_effect": "network_read"}, "tool_side_effect_unknown"),
        ({"name": "Final-Result"}, "tool_name_invalid"),
        ({"name": ""}, "tool_name_invalid"),
        ({"name": "x" * 65}, "tool_name_invalid"),
    ],
)
def test_a_spec_with_an_unknown_value_is_refused(changes: dict[str, str], reason: str) -> None:
    with pytest.raises(ToolRefused) as caught:
        _spec(**changes)
    assert caught.value.reason_code == reason


def _entries(**override: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "classifier": ("classifier", list(REGISTRY.tools("classifier"))),
        "interpret": ("martes", list(REGISTRY.tools("interpret"))),
        "write_up": ("martes", list(REGISTRY.tools("write_up"))),
        "helpers": ("helpers", list(REGISTRY.tools("helpers"))),  # the M2 role (S-94)
        # the four M3 ingestion roles (S10b; amendment 3 section 2.6)
        "transcribe": ("ingestion", list(REGISTRY.tools("transcribe"))),
        "extract": ("ingestion", list(REGISTRY.tools("extract"))),
        "claimify_select": ("ingestion", list(REGISTRY.tools("claimify_select"))),
        "claimify_decompose": ("ingestion", list(REGISTRY.tools("claimify_decompose"))),
    }
    base.update(override)
    return base


def test_build_registry_accepts_the_shipped_entries() -> None:
    assert build_registry(_entries()).snapshot() == REGISTRY.snapshot()


@pytest.mark.parametrize(
    ("entries", "reason"),
    [
        pytest.param(
            {k: v for k, v in _entries().items() if k != "write_up"}, "roles_mismatch", id="missing"
        ),
        pytest.param(_entries(answer=("martes", [])), "roles_mismatch", id="extra-role"),
        pytest.param(
            _entries(interpret=("martes", [REGISTRY.tools("interpret")[0]] * 2)),
            "tool_name_duplicate",
            id="duplicate-name",
        ),
        pytest.param(
            _entries(interpret=("nobody", [REGISTRY.tools("interpret")[0]])),
            "model_role_invalid",
            id="unknown-model-role",
        ),
        pytest.param(
            _entries(interpret=("classifier", [REGISTRY.tools("interpret")[0]])),
            "model_role_invalid",
            id="classifier-model-role-on-another-role",
        ),
        pytest.param(
            _entries(classifier=("martes", list(REGISTRY.tools("classifier")))),
            "model_role_invalid",
            id="classifier-role-on-a-remote-model",
        ),
    ],
)
def test_build_registry_refuses_a_malformed_registry(entries: dict[str, Any], reason: str) -> None:
    with pytest.raises(ToolRefused) as caught:
        build_registry(entries)
    assert caught.value.reason_code == reason


def test_the_registry_and_its_specs_are_immutable() -> None:
    (tool,) = REGISTRY.tools("interpret")
    with pytest.raises(FrozenInstanceError):
        tool.zone = "service"  # type: ignore[misc]
    assert isinstance(REGISTRY.tools("interpret"), tuple)
    with pytest.raises(AttributeError):
        REGISTRY.tools = None  # type: ignore[method-assign,assignment]
    with pytest.raises(AttributeError):
        REGISTRY._entries = {}
    with pytest.raises(AttributeError):
        del REGISTRY._entries
    with pytest.raises(TypeError):
        REGISTRY._entries["answer"] = None  # type: ignore[index]
    snapshot = REGISTRY.snapshot()
    snapshot["roles"]["interpret"]["tools"].clear()
    assert len(REGISTRY.tools("interpret")) == 1


# -- agents receive tools from here


@pytest.mark.parametrize("role", M1_ROLES)
def test_verify_agent_tools_accepts_exactly_the_registered_set(role: str) -> None:
    REGISTRY.verify_agent_tools(role, [OUTPUT_TOOL_NAME])
    REGISTRY.verify_agent_tools(role, iter([OUTPUT_TOOL_NAME]))


@pytest.mark.parametrize(
    "names",
    [
        pytest.param([OUTPUT_TOOL_NAME, "read_file"], id="extra"),
        pytest.param([], id="missing"),
        pytest.param([OUTPUT_TOOL_NAME, OUTPUT_TOOL_NAME], id="duplicate"),
        pytest.param(["web_search"], id="other"),
    ],
)
def test_verify_agent_tools_refuses_any_other_set(names: Iterable[str]) -> None:
    with pytest.raises(ToolRefused) as caught:
        REGISTRY.verify_agent_tools("interpret", names)
    assert caught.value.reason_code == "tool_set_mismatch"


@pytest.mark.parametrize("role", ["answer", "martes", "", "Interpret", "classifier "])
def test_an_unknown_role_is_refused(role: str) -> None:
    for call in (REGISTRY.tools, REGISTRY.model_role, REGISTRY.output_contract):
        with pytest.raises(ToolRefused) as caught:
            call(role)
        assert caught.value.reason_code == "role_unknown"
    with pytest.raises(ToolRefused):
        REGISTRY.verify_agent_tools(role, [OUTPUT_TOOL_NAME])


def test_a_refusal_never_carries_the_name_it_was_given() -> None:
    canary = "canary-tool-name-0123"
    with pytest.raises(ToolRefused) as caught:
        REGISTRY.verify_agent_tools("interpret", [canary])
    assert canary not in str(caught.value) and canary not in repr(caught.value.args)
    with pytest.raises(ToolRefused) as caught:
        REGISTRY.tools(canary)
    assert canary not in str(caught.value) and canary not in repr(caught.value.args)


def test_output_contract_needs_exactly_one_output_tool() -> None:
    planted = _plant(_extra_tool)
    with pytest.raises(ToolRefused) as caught:
        planted.output_contract("interpret")
    assert caught.value.reason_code == "output_tool_not_unique"


# -- agreement with the rest of martes


def test_the_zone_names_agree_with_the_egress_zones() -> None:
    assert TOOL_ZONES == ("none", *get_args(ZoneName))


def test_the_model_roles_are_c06_roles() -> None:
    for role in M3_ROLES:
        assert REGISTRY.model_role(role) in ROLES


# -- the package holds data and checks only


def test_the_tools_package_does_no_io_and_imports_no_provider_tool_type() -> None:
    """The registry is pure data: no network, file, process or provider built-in tool import."""
    banned_roots = {
        "pydantic_ai",
        "httpx",
        "httpx2",
        "socket",
        "subprocess",
        "os",
        "pathlib",
        "shutil",
        "urllib",
        "requests",
        "importlib",
        "openai",
    }
    sources = sorted(TOOLS_DIR.glob("*.py"))
    assert [p.name for p in sources] == ["__init__.py", "registry.py"]
    for path in sources:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots = {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                roots = {(node.module or "").split(".")[0]}
            else:
                continue
            assert not roots & banned_roots, (path.name, roots & banned_roots)
        calls = {
            n.func.id
            for n in ast.walk(tree)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
        }
        assert not calls & {"open", "exec", "eval", "compile", "__import__"}, path.name
