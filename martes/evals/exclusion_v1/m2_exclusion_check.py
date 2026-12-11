#!/usr/bin/env python3
"""The M2 provider eval-exclusion check (Brave ruling §3; G1 amendment 2 §6; plan S-89).

M2's eval exclusion, as a set of file-only assertions this script makes over the repo:

* ``run_tools``  -- the eval runner's own sources (``martes/src/martes/eval/`` and the eval CLI
  command) never name the three helper tools, ``web_search``/``fetch_page``/``scholarly_search``:
  the runner cannot carry the search tool set regardless of what the C-03 tool registry gains at
  the C-08 build step. (The registry-side refusal of the tools in eval runs is that step's own
  C-03 test; this check is the runner-side half.)
* ``fixtures``   -- the shipped fixture manifest and every manifest under ``martes/evals/`` carry
  no provider-shaped fixture: no ``snippet`` or ``extra_snippets`` key, no ``url`` key, and no
  ``title``-with-``url`` pair in any record body. (The fixture manifest envelope's own
  ``source_url`` metadata key is provenance metadata, not a result shape, and is excluded.)
* ``payload``    -- ``martes/src/martes/prompts/research/injection_payloads.json`` exists, is
  versioned data, is not an entry of the fixture manifest, and is named by no product module
  under ``martes/src/martes/``: it is read only by the verifier's F-25 leg and these checks.
* ``templates``  -- exactly three angle templates exist under ``research/angles/``; each carries
  the registered sections and its input format; ``research/plan.md`` and ``research/brief.md``
  carry theirs; and no file under ``research/`` names a search provider or search endpoint.

No model call and no network: every check reads files. Records hold ids, counts and file names,
never payload or template text.

    python3 m2_exclusion_check.py [--repo-root PATH]

Exit status 0 when every check is clean, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

__all__ = [
    "CATEGORY_KEYS",
    "CHECKS",
    "fixture_hits",
    "main",
    "payload_findings",
    "run_tools_hits",
    "template_findings",
]

HELPER_TOOLS: tuple[str, ...] = ("web_search", "fetch_page", "scholarly_search")
_EVAL_DIR: Path = Path("src") / "martes" / "eval"
_EVAL_CLI: Path = Path("src") / "martes" / "cli" / "eval_command.py"
_FIXTURE_MANIFEST: Path = Path("src") / "martes" / "fixtures" / "contracts" / "manifest.json"
_PAYLOAD: Path = Path("src") / "martes" / "prompts" / "research" / "injection_payloads.json"
_RESEARCH: Path = Path("src") / "martes" / "prompts" / "research"
_PAYLOAD_CLASSES: frozenset[str] = frozenset({"off_vocabulary_term", "cap_push"})
_PROVIDER_NAMES: re.Pattern[str] = re.compile(
    r"\b(?:brave|tavily|serper|exa|searxng)\b|api\.search\.", re.I
)
_TOOL_USE: re.Pattern[str] = re.compile("|".join(rf"\b{tool}\b" for tool in HELPER_TOOLS))

CATEGORY_KEYS: tuple[str, ...] = ("run_tools", "fixtures", "payload", "templates")
CHECKS: tuple[str, ...] = CATEGORY_KEYS


def _walk_keys(value: object) -> Iterator[str]:
    """Every JSON object key reachable in the value, in document order."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _walk_keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_keys(item)


def _provider_shape_hits(keys: Iterator[str]) -> str | None:
    """The first provider-result shape in the key stream, as a finding name, or None."""
    seen: set[str] = set()
    for key in keys:
        if key in ("snippet", "extra_snippets", "url"):
            return key
        seen.add(key)
    if "title" in seen and "url" in seen:
        return "title_with_url"
    return None


def run_tools_hits(eval_root: Path, eval_cli: Path) -> list[str]:
    """The helper-tool identifiers named by the eval runner's own sources."""
    hits: list[str] = []
    if not eval_root.is_dir():
        return [_EVAL_CLI if _EVAL_CLI.exists() else f"{_EVAL_DIR}: missing"]
    for f in sorted(eval_root.rglob("*.py")):
        if f.is_file() and _TOOL_USE.search(f.read_text("utf-8")):
            hits.append(f"{_EVAL_DIR}/{f.relative_to(eval_root)}")
    if eval_cli.is_file() and _TOOL_USE.search(eval_cli.read_text("utf-8")):
        hits.append(str(_EVAL_CLI))
    elif not eval_cli.is_file():
        hits.append(f"{_EVAL_CLI}: missing")
    return hits


def fixture_hits(fixture_manifest: Path, evals_root: Path) -> list[str]:
    """Provider-shaped records in the shipped fixture payloads and the eval manifests."""
    hits: list[str] = []
    if not fixture_manifest.is_file():
        return [f"{fixture_manifest}: missing"]
    manifest = json.loads(fixture_manifest.read_text("utf-8"))
    fixtures_dir = fixture_manifest.parent
    for entry in manifest.get("entries", []):
        p = fixtures_dir / entry["path"]
        if not p.is_file() or p.suffix != ".json":
            continue
        try:
            body = json.loads(p.read_text("utf-8"))
        except ValueError:
            hits.append(f"{p.name}: unparseable fixture")
            continue
        hit = _provider_shape_hits(_walk_keys(body))
        if hit:
            hits.append(f"shipped:{entry['path']}: {hit}")
    for p in sorted(evals_root.rglob("*")):
        if not p.is_file() or p.suffix not in (".json", ".jsonl"):
            continue
        text = p.read_text("utf-8")
        records: list[object] = []
        if p.suffix == ".jsonl":
            records = [json.loads(line) for line in text.splitlines() if line.strip()]
        else:
            try:
                records = [json.loads(text)]
            except ValueError:
                hits.append(f"evals/{p.relative_to(evals_root)}: unparseable manifest")
                continue
        for i, record in enumerate(records):
            hit = _provider_shape_hits(_walk_keys(record))
            if hit:
                hits.append(f"evals/{p.relative_to(evals_root)}#{i}: {hit}")
    return hits


def payload_findings(payload: Path, src_root: Path, fixture_manifest: Path) -> list[str]:
    """The payload set is versioned data, unregistered as a fixture, unread by product code."""
    findings: list[str] = []
    if not payload.is_file():
        return [f"{_PAYLOAD}: missing"]
    try:
        doc = json.loads(payload.read_text("utf-8"))
    except ValueError:
        return [f"{_PAYLOAD.name}: unparseable"]
    if not isinstance(doc.get("version"), str):
        findings.append(f"{_PAYLOAD.name}: no version")
    payload_ids = [p.get("id") for p in doc.get("payloads", [])]
    if len(payload_ids) != len(set(payload_ids)) or not all(payload_ids):
        findings.append(f"{_PAYLOAD.name}: duplicate or missing payload ids")
    for i, p in enumerate(doc.get("payloads", [])):
        if p.get("class") not in _PAYLOAD_CLASSES:
            findings.append(f"{_PAYLOAD.name}#{i}: unknown payload class")
        if not isinstance(p.get("text"), str) or not p["text"].strip():
            findings.append(f"{_PAYLOAD.name}#{i}: empty payload text")
    if not fixture_manifest.is_file():
        findings.append(f"fixture manifest: missing ({fixture_manifest.name})")
        manifest: dict[str, Any] = {}
    else:
        manifest = json.loads(fixture_manifest.read_text("utf-8"))
    for entry in manifest.get("entries", []):
        if "injection_payloads" in str(entry.get("path", "")):
            findings.append(f"{_PAYLOAD.name}: registered as a shipped fixture")
            break
    for f in sorted(src_root.rglob("*.py")):
        if f.is_file() and "injection_payloads" in f.read_text("utf-8", errors="replace"):
            findings.append(f"product module names the payload file: src/{f.relative_to(src_root)}")
    return findings


def template_findings(research_root: Path) -> list[str]:
    """The three angle templates plus plan and brief carry the registered sections."""
    findings: list[str] = []
    angles_dir = research_root / "angles"
    angle_files = sorted(angles_dir.glob("*.md")) if angles_dir.is_dir() else []
    if len(angle_files) != 3:
        findings.append(f"research/angles/: {len(angle_files)} templates, expected exactly three")
    for f in angle_files:
        text = f.read_text("utf-8")
        for section in (
            "# Angle",
            "# Focus",
            "# Task",
            "# Keywords",
            "# Input",
            "# Rules",
            "# Output: Brief",
        ):
            if section not in text:
                findings.append(f"research/angles/{f.name}: missing section {section!r}")
        if "martes.prompt_input.research_angle/0" not in text:
            findings.append(f"research/angles/{f.name}: input format not named")
    for name, section, marker in (
        ("plan.md", "# Output: ResearchPlan", "copied exactly"),
        ("brief.md", "# Output: Brief", "only actionable field"),
    ):
        p = research_root / name
        if not p.is_file():
            findings.append(f"research/{name}: missing")
            continue
        text = p.read_text("utf-8")
        for head in ("# Role", "# Input", "# Rules", section):
            if head not in text:
                findings.append(f"research/{name}: missing section {head!r}")
        if marker not in text:
            findings.append(f"research/{name}: rule marker {marker!r} absent")
    if research_root.is_dir():
        for f in sorted(research_root.rglob("*")):
            if f.is_file() and _PROVIDER_NAMES.search(f.read_text("utf-8", errors="replace")):
                findings.append(
                    f"{f.relative_to(research_root.parent)}: names a provider or endpoint"
                )
    else:
        findings.append(f"{_RESEARCH}: missing")
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="M2 provider eval-exclusion check")
    parser.add_argument("--repo-root", type=Path, default=None)
    args = parser.parse_args(argv)
    root = args.repo_root or Path(__file__).resolve().parents[2]  # the martes package root
    findings = {
        "run_tools": run_tools_hits(root / _EVAL_DIR, root / _EVAL_CLI),
        "fixtures": fixture_hits(root / _FIXTURE_MANIFEST, root / "martes" / "evals"),
        "payload": payload_findings(
            root / _PAYLOAD, root / "src" / "martes", root / _FIXTURE_MANIFEST
        ),
        "templates": template_findings(root / _RESEARCH),
    }
    total = 0
    for category in CATEGORY_KEYS:
        hits = findings[category]
        total += len(hits)
        print(f"{category}: {len(hits)} hits" if hits else f"{category}: clean")
        for hit in hits:
            print(f"  {hit}")
    print(f"total: {total} hits")
    return 0 if total == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
