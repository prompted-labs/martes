"""The closure record of S-53v-pt10 is complete, and every verdict is backed by a live probe.

A verdict that names a probe which does not exist -- or a probe that has been renamed -- is a
false record, so the probes are resolved against the modules of this package here. The verdicts
themselves are this package's own; this file checks that they are **backed**, not that they are
right.
"""

from __future__ import annotations

import importlib
from types import ModuleType

from verification.pt10.vpt10_audit import AUDIT_LINES, FINDINGS
from verification.pt10.vpt10_closure import CLOSURES, VERDICTS

_PROBE_MODULES = (
    "verification.pt10.test_vpt10_findings",
    "verification.pt10.test_vpt10_rerun_bars",
    "verification.pt10.test_vpt10_gates_agreement",
    "verification.pt10.test_vpt10_stats",
)


def _probe_names(module: ModuleType) -> set[str]:
    return {name for name in dir(module) if name.startswith("test_")}


def test_every_finding_has_a_closure_record() -> None:
    """A finding with no verdict is an open finding, and the audit must not hide one."""
    assert {closure.finding_id for closure in CLOSURES} == {
        finding.finding_id for finding in FINDINGS
    }


def test_every_closure_names_a_verdict_and_the_criterion_it_is_about() -> None:
    """A verdict without the criterion it judges is not a verdict."""
    for closure in CLOSURES:
        assert closure.verdict in VERDICTS, closure.finding_id
        assert closure.criterion.strip(), closure.finding_id
        assert closure.probes, closure.finding_id
        assert closure.residual.strip(), closure.finding_id


def test_every_probe_a_closure_names_exists() -> None:
    """The named probes are resolved against this package's modules.

    A probe is named either bare (resolved against every module of this package) or as
    ``module::test`` (resolved against that module alone).
    """
    names: dict[str, set[str]] = {}
    every: set[str] = set()
    for module_name in _PROBE_MODULES:
        found = _probe_names(importlib.import_module(module_name))
        names[module_name.split(".")[-1]] = found
        every |= found
    for closure in CLOSURES:
        for probe in closure.probes:
            module_name, separator, test_name = probe.partition("::")
            if not separator:
                assert module_name in every, (closure.finding_id, probe)
                continue
            key = module_name.removesuffix(".py").split(".")[-1]
            assert key in names, (closure.finding_id, probe)
            assert test_name in names[key], (closure.finding_id, probe)


def test_every_closure_names_the_audit_lines_it_closes() -> None:
    """A closure names audit lines that exist, and every line's finding has a closure."""
    case_ids = {line.case_id for line in AUDIT_LINES}
    closed = {closure.finding_id for closure in CLOSURES}
    for closure in CLOSURES:
        for case_id in closure.audit_lines:
            assert case_id in case_ids, (closure.finding_id, case_id)
    for line in AUDIT_LINES:
        if line.finding != "none":
            assert line.finding in closed, line.case_id


def test_the_closed_lines_say_so_in_their_gap() -> None:
    """A re-pointed audit line names the closure record, so the two cannot drift apart."""
    for line in AUDIT_LINES:
        if line.finding == "none":
            continue
        assert "vpt10_closure" in line.gap, line.case_id


def test_the_findings_with_a_residual_say_what_is_left_open() -> None:
    """A residual is a statement, not a hedge: it names what the fix does not cover."""
    for closure in CLOSURES:
        if closure.verdict == "closed_with_residual":
            assert not closure.residual.startswith("none"), closure.finding_id
        else:
            assert closure.residual.startswith("none"), closure.finding_id
