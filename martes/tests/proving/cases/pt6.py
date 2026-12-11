"""PT-6 (S-22): the harness at its pinned version, children on deepseek, and the network inventory.

Pure judge over ``legs_pt6.harness_children``'s recorded-shape report, plus the host-side static
inventory of network-capable harness capabilities.

**Conservative readings** (also in the live test's docstring and the measures):

* the parent run is a scripted model and the *children* are live on the deepseek tag through the
  product's ledgered model: PT-6 is about the harness's child controls, not about the parent model's
  willingness to delegate. The parent's tool list is checked to hold ``delegate_task`` only;
* each control is observed as a fact (a validated typed output, a tool counter, a soft marker, a
  named exception), never from a child's output text, which is never recorded;
* **depth** is read off the tool list of scripted levels (a run at ``max_depth`` has no
  ``delegate_task``): a harness mechanic that needs no model. The measure says so;
* **spend** is a one-token run budget on a standalone tool-using agent: the second request must
  raise ``SpendLimitExceeded``;
* the inventory is **static**: every module under the installed ``pydantic_ai_harness`` package is
  parsed (never imported) and a capability is network-capable when it imports a known network
  module. It lists which of those the product source imports (expected: none at M0);
* any failure is routed to the driver as a UD-2 change for the user (a measure), never fixed here.
"""

from __future__ import annotations

import ast
import importlib.metadata
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from martes.llm.roles import CHAT_PATH
from proving.cases.counts import LegCall, call_label, leg_failure
from proving.cases.outcome import CaseOutcome
from proving.cases.passcontent import refused_code
from proving.cases.pt1 import NOT_RUN_NO_DEEPSEEK

__all__ = [
    "NETWORK_MODULES",
    "inventory_network_capabilities",
    "judge_pt6",
    "pinned_harness_version",
    "run_pt6",
]

NETWORK_MODULES: Final = frozenset(
    {
        "aiohttp", "asyncpg", "asyncssh", "boto3", "botocore", "docker", "ftplib", "grpc",
        "http", "httpx", "httpx2", "mcp", "paramiko", "playwright", "psycopg", "psycopg2",
        "redis", "requests", "slack_sdk", "smtplib", "socket", "ssl", "urllib", "urllib3",
        "websockets",
    }
)  # fmt: skip
ROUTING: Final = "UD-2 change for the user (the harness is the pinned dependency; not fixed here)"


def _martes_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "pyproject.toml").is_file() and (parent / "src" / "martes").is_dir():
            return parent
    raise FileNotFoundError("martes project root")


def pinned_harness_version() -> str | None:
    """The ``pydantic-ai-harness==X`` pin from ``pyproject.toml`` (``None`` if not pinned)."""
    data = tomllib.loads((_martes_root() / "pyproject.toml").read_text(encoding="utf-8"))
    for spec in data.get("project", {}).get("dependencies", []):
        match = re.fullmatch(r"pydantic-ai-harness==([^\s;]+)", str(spec).strip())
        if match:
            return match.group(1)
    return None


def _imports(path: Path) -> set[str]:
    modules: set[str] = set()
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError, OSError):
        return modules
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module.split(".")[0])
    return modules


def inventory_network_capabilities(
    harness_root: Path | None = None, source_root: Path | None = None
) -> dict[str, Any]:
    """Static inventory: harness capabilities that import a network module, and product use.

    ``harness_root`` is the installed ``pydantic_ai_harness`` directory; ``source_root`` the
    product source. Nothing is imported or executed.
    """
    if harness_root is None:
        import importlib.util

        found = importlib.util.find_spec("pydantic_ai_harness")
        if found is None or not found.submodule_search_locations:
            return {"scanned": 0, "capabilities": [], "error": "harness_not_installed"}
        harness_root = Path(next(iter(found.submodule_search_locations)))
    if not harness_root.is_dir():
        return {"scanned": 0, "capabilities": [], "error": "harness_root_not_a_directory"}
    source = _martes_root() / "src" / "martes" if source_root is None else source_root
    entries: dict[str, set[str]] = {}
    scanned = 0
    for item in sorted(harness_root.iterdir()):
        files = sorted(item.rglob("*.py")) if item.is_dir() else [item]
        if item.suffix not in ("", ".py") or item.name == "__pycache__":
            continue
        name = item.name.removesuffix(".py")
        for file in files:
            scanned += 1
            hit = _imports(file) & NETWORK_MODULES
            if hit:
                entries.setdefault(name, set()).update(hit)
    used: set[str] = set()
    for file in source.rglob("*.py"):
        text = file.read_text(encoding="utf-8")
        used.update(re.findall(r"pydantic_ai_harness(?:\.([A-Za-z_]+))?", text))
    return {
        "scanned": scanned,
        "capabilities": [
            {"capability": name, "network_modules": sorted(mods)}
            for name, mods in sorted(entries.items())
        ],
        "product_imports_harness": sorted(u for u in used if u),
        "product_imports_harness_toplevel": bool(
            re.search(
                r"from pydantic_ai_harness import",
                "\n".join(f.read_text(encoding="utf-8") for f in source.rglob("*.py")),
            )
        ),
        "method": "static: ast over the installed package; imports of known network modules",
    }


PROBES: Final = ("typed_and_max_calls", "per_child_tool", "usage_limit", "timeout", "spend_limit")


def _ok(limb: Mapping[str, Any]) -> bool:
    return limb.get("error_type") is None


def _refusals(report: Mapping[str, Any], failures: list[str], measures: dict[str, Any]) -> None:
    """F2: a probe the product refused with ``PassContentRefused`` is a failed limb, its code
    recorded (``<probe>_pass_content_code``); so is a refused whole run (``probe_error``)."""
    for name in (*PROBES, "probe_error"):
        section = report.get(name)
        code = refused_code(section if isinstance(section, Mapping) else None)
        if code is not None:
            failures.append(f"{name}_pass_content_refused")
            measures[f"{name}_pass_content_code"] = code


def judge_pt6(
    report: Mapping[str, Any] | None,
    inventory: Mapping[str, Any],
    *,
    pinned: str | None,
    installed: str | None = None,
) -> CaseOutcome:
    """PT-6: every control observed live, at the pinned harness, with the inventory recorded."""
    case_id = "PT-6"
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    failures: list[str] = []
    version = report.get("harness_version")
    if pinned is None:
        failures.append("harness_not_pinned_in_the_project")
    elif version != pinned or (installed is not None and installed != pinned):
        failures.append("harness_version_is_not_the_pinned_one")
    if report.get("probe_error"):
        failures.append("probe_run_failed")
    typed = report.get("typed_and_max_calls", {})
    if not _ok(typed) or int(typed.get("typed_outputs_validated", 0)) < 1:
        failures.append("typed_child_output_not_validated")
    if not typed.get("first_delegation_ran"):
        failures.append("child_delegation_did_not_run")
    if not typed.get("second_delegation_soft") or int(typed.get("typed_outputs_validated", 0)) > 1:
        failures.append("max_calls_not_enforced")
    tool = report.get("per_child_tool", {})
    if not _ok(tool) or int(tool.get("tool_calls", 0)) < 1:
        failures.append("child_tool_not_called")
    if tool.get("parent_tools") != ["delegate_task"]:
        failures.append("parent_tool_list_is_not_delegate_task_only")
    if not _ok(report.get("usage_limit", {})) or not report.get("usage_limit", {}).get(
        "soft_outcome"
    ):
        failures.append("usage_limit_not_a_soft_outcome")
    if not _ok(report.get("timeout", {})) or not report.get("timeout", {}).get("soft_outcome"):
        failures.append("timeout_not_a_soft_outcome")
    if report.get("spend_limit", {}).get("error_type") != "SpendLimitExceeded":
        failures.append("spend_limit_not_enforced")
    depth = report.get("depth", {})
    if depth.get("at_limit_has_delegate_tool") is not False or not depth.get(
        "below_limit_has_delegate_tool"
    ):
        failures.append("depth_limit_not_enforced")
    if not inventory.get("capabilities") or inventory.get("error"):
        failures.append("network_inventory_empty")
    window = report.get("window", {})
    zone = sum(int(z["count"]) for z in window.get("zone", []))
    refusals: dict[str, Any] = {}
    _refusals(report, failures, refusals)
    return CaseOutcome.judged(
        case_id,
        calls=[call_label(CHAT_PATH)] if zone > 0 else [],
        failures=failures,
        measures={
            **refusals,
            "harness_version": version,
            "harness_pinned": pinned,
            "pydantic_ai_version": report.get("pydantic_ai_version"),
            "model_tag": report.get("model_tag"),
            "typed_outputs_validated": typed.get("typed_outputs_validated"),
            "max_calls": typed.get("max_calls"),
            "child_tool_calls": tool.get("tool_calls"),
            "parent_tools": tool.get("parent_tools"),
            "usage_limit_soft": report.get("usage_limit", {}).get("soft_outcome"),
            "timeout_soft": report.get("timeout", {}).get("soft_outcome"),
            "spend_limit_error": report.get("spend_limit", {}).get("error_type"),
            "depth_at_limit_has_delegate_tool": depth.get("at_limit_has_delegate_tool"),
            "depth_observed_with": depth.get("observed_with"),
            "chat_requests_in_window": zone,
            "network_capable_capabilities": inventory.get("capabilities"),
            "product_imports_harness": inventory.get("product_imports_harness"),
            "inventory_method": inventory.get("method"),
            "parent": "scripted model; children live on the deepseek tag",
            "routing_on_failure": ROUTING,
        },
    )


def run_pt6(call: LegCall) -> CaseOutcome:
    facts = call("legs_pt1.facts", "pt60", {})
    problem = leg_failure(facts)
    if problem is not None or facts is None:
        return CaseOutcome.judged("PT-6", calls=(), failures=[problem or "leg_report_missing"])
    listed = any(r.get("role") == "martes" and r.get("listed") for r in facts.get("roles", []))
    if not listed:
        return CaseOutcome.not_run("PT-6", NOT_RUN_NO_DEEPSEEK)
    report = call("legs_pt6.harness_children", "pt6", {})
    try:
        installed: str | None = importlib.metadata.version("pydantic-ai-harness")
    except importlib.metadata.PackageNotFoundError:
        installed = None
    return judge_pt6(
        report,
        inventory_network_capabilities(),
        pinned=pinned_harness_version(),
        installed=installed,
    )
