"""The probe-only seams are reachable only from the startup probe (S-62a-r F-02).

``DaemonClient.classify_fixed`` skips ``classify``'s ``RequestDerived`` type check and its
around-call identity check, and ``build_probe_body`` sends caller-supplied ``state`` and
``questions``. Round-3 design section 3 promises the probe entry is reachable only from the
startup probe, "asserted by a test with no other call site". This is that test, static and
pattern-limited: a new ``.classify_fixed(...)`` call outside ``obs/startup_probe.py``, or a new
``build_probe_body(...)`` call outside ``llm/client.py``, fails here.

``wrapper_for_pin`` (S-70-r1, the digest-keyed classifier wrapper resolver) is pinned the same
way: called only from ``llm/client.py`` and ``obs/startup_probe.py``; a new call site for it
fails here too.

A definition (``def classify_fixed``) is not a call site and is ignored: the protocols in
``orchestrate/triage.py`` and ``obs/startup_probe.py`` declare the client's shape, they do not
use the probe lane.
"""

from __future__ import annotations

import ast
from importlib.resources import files
from pathlib import Path
from typing import Final

SRC: Final = Path(str(files("martes")))

# (path under ``martes/``, callee name) -- the exact call-site set the design pins.
EXPECTED: Final = frozenset(
    {
        ("obs/startup_probe.py", "classify_fixed"),
        ("llm/client.py", "build_probe_body"),
        ("llm/client.py", "wrapper_for_pin"),
        ("obs/startup_probe.py", "wrapper_for_pin"),
    }
)


def _call_sites() -> set[tuple[str, str]]:
    sites: set[tuple[str, str]] = set()
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        relative = path.relative_to(SRC).as_posix()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "classify_fixed":
                sites.add((relative, "classify_fixed"))
            elif isinstance(func, ast.Name) and func.id == "build_probe_body":
                sites.add((relative, "build_probe_body"))
            elif isinstance(func, ast.Name) and func.id == "wrapper_for_pin":
                sites.add((relative, "wrapper_for_pin"))
    return sites


def test_llm_the_probe_only_entries_are_called_only_from_the_probe() -> None:
    sites = _call_sites()
    # The exact set is asserted, not a subset: a scan that silently found nothing (a broken
    # instrument) fails here just as a new out-of-probe caller does.
    assert sites == EXPECTED, sites.symmetric_difference(EXPECTED)
