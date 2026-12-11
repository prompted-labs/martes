"""C-03 ``tools``: the registry of LLM-callable tools (S-39; S-94 for the M2 helper role).

``REGISTRY`` holds, per M1 role (classifier, interpret, write_up), the output tool only, with its
zone and side-effect class (``martes.tools.registry``); M2 adds the one helper role with its
three function tools against a reviewed allowlist edit (N10; delta note 2; S-99s reviews the
edit). Agents receive tools only from it, and ``tests/unit/tools`` compares it to the reviewed
allowlist file (K-01, K-11). The package holds data and checks only: no I/O, no network.
"""

from martes.tools.registry import (
    ALLOWLIST_SCHEMA,
    CHANNELS,
    EVAL_REFUSED_TOOLS,
    HELPER_TOOL_NAMES,
    M1_ROLES,
    M2_ROLES,
    OUTPUT_TOOL_NAME,
    REGISTRY,
    SIDE_EFFECTS,
    TOOL_KINDS,
    TOOL_ZONES,
    ToolRefused,
    ToolRegistry,
    ToolSpec,
    build_registry,
    eval_run,
    eval_run_scope,
    refuse_eval_run_tools,
)

__all__ = [
    "ALLOWLIST_SCHEMA",
    "CHANNELS",
    "EVAL_REFUSED_TOOLS",
    "HELPER_TOOL_NAMES",
    "M1_ROLES",
    "M2_ROLES",
    "OUTPUT_TOOL_NAME",
    "REGISTRY",
    "SIDE_EFFECTS",
    "TOOL_KINDS",
    "TOOL_ZONES",
    "ToolRefused",
    "ToolRegistry",
    "ToolSpec",
    "build_registry",
    "eval_run",
    "eval_run_scope",
    "refuse_eval_run_tools",
]
