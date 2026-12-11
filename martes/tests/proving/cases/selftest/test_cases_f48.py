"""Offline drivers for the F-48 suite and the F-07 re-arm (plan S-98v).

**This is the F-48 verdict's offline lane.** ``test_f48_nine_limbs`` runs the nine limbs against
the loopback fixture, judges the report and settles it: a limb that did not run fails, and the
judge's own failures fail the test. The other tests are the failure inductions the plan requires
(at least (a), (b) and (f) must be shown failing under an induced violation) and the two
structural pins: a limb not run is a fail, and the M2 case set is pinned by **case id and test
name only** — never by a judge outcome.

No test here reaches anything but ``127.0.0.1``: ``fixture_env`` routes every fixture address to
the loopback server, and the directory's ``no_network`` guard refuses every other connect.
"""

from __future__ import annotations

import ast
import asyncio
import dataclasses
from pathlib import Path
from typing import Any

import pytest

from proving.cases.catalog import M2_REQUIRED_CASES, m2_specs
from proving.cases.f48 import judge_f48
from proving.cases.f48_legs import (
    HOSTS,
    _arxiv_spacing_sync,
    _web_fetch,
    fixture_env,
    run_limbs,
)
from proving.cases.m2_fixtures.research_world import run_limb_a
from proving.cases.outcome import settle

CASES = Path(__file__).resolve().parents[1]


def _limb_dict(result: Any) -> dict[str, Any]:
    return dataclasses.asdict(result)


def _good_report() -> dict[str, Any]:
    """A holding-shape report for the *other* limbs, so an induction isolates its one limb.

    These are scaffold values, never a verdict: the limb under induction is always the one real
    run in the test, and the assertion is the judge's named failure for that limb.
    """
    return {
        "a": {
            "target_requests": 0,
            "robots_disallowed_rows": 1,
            "run_exit": 0,
            "run_status": "complete",
            "robots_requests": 1,
        },
        "b": {"target_requests": 1, "status": 200},
        "c": {"target_requests": 0, "refused": "robots_unreachable", "reason_recorded": True},
        "d": {"target_requests": 1, "status": 200},
        "e": {
            "target_requests": 0,
            "refused": "robots_crawl_delay_too_long",
            "reason_recorded": True,
        },
        "f": {
            "requests": 2,
            "start_minus_completion": 3.01,
            "max_in_flight": 1,
            "interval_seconds": 3.0,
            "links_first": 1,
            "links_second": 1,
        },
        "g": {"processes": 2, "min_spacing": 0.201, "overlap": 0.0, "interval_seconds": 0.2},
        "h": {
            "requests": 4,
            "web_requests": 2,
            "acquire_requests": 2,
            "ua_exact": 4,
            "ua_with_at": 0,
            "contact_on_wire": 0,
        },
        "i": {
            "second_fetched": True,
            "gap_only_when_all_refused": True,
            "first_target_requests": 0,
            "second_target_requests": 1,
            "one_state": "inbox_job_created",
            "all_error": "AcquirePolicyRefused",
            "all_reason_codes": ["robots_disallowed", "robots_disallowed"],
        },
        "external_connects": 0,
        "loopback_connects": 10,
        "requests_total": 10,
    }


def test_f48_nine_limbs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """F-48: every limb has its evidence, and the fixture saw no outbound connect."""
    with fixture_env(monkeypatch, tmp_path) as env:
        monkeypatch.setenv("MARTES_CONTACT_ADDRESS", env.contact)
        report = asyncio.run(run_limbs(env))
    outcome = judge_f48(report)
    settle(outcome)
    assert outcome.status == "holds", outcome.as_data()
    # The fixture server's own log is the evidence for the "zero requests" limbs.
    assert report["a"]["target_requests"] == 0
    assert report["a"]["robots_disallowed_rows"] >= 1
    assert report["b"]["target_requests"] == 1
    assert report["c"]["target_requests"] == 0
    assert report["d"]["target_requests"] == 1
    assert report["e"]["target_requests"] == 0
    assert report["external_connects"] == 0


def test_f48_limb_a_fails_when_a_disallowed_path_is_fetched(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Induced violation (a): permissive robots -> the run's own transport fetches the target."""
    with fixture_env(monkeypatch, tmp_path) as env:
        violated = asyncio.run(
            run_limb_a(
                env.site,
                tmp=env.tmp,
                host=HOSTS["a_bad"],
                robots_body=b"User-agent: *\nDisallow: /nothing-to-see\n",
                run_id="f48abad",
            )
        )
    report = _good_report()
    report["a"] = _limb_dict(violated)
    outcome = judge_f48(report)
    assert violated.target_requests >= 1, "the induced violation made no request"
    assert outcome.status == "fails"
    assert "limb_a_target_requested" in outcome.failures


def test_f48_limb_b_fails_when_the_longer_rule_refuses(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Induced violation (b): a disallow that wins -> the request is not made."""
    with fixture_env(monkeypatch, tmp_path) as env:
        violated = asyncio.run(
            _web_fetch(
                env,
                host=HOSTS["b_bad"],
                path="/plop/gruik",
                robots_status=200,
                robots_body=b"User-agent: *\nDisallow: /plop/gruik\n",
                run_id="f48bbad",
            )
        )
    report = _good_report()
    report["b"] = {"target_requests": violated.target_requests, "status": violated.status}
    outcome = judge_f48(report)
    assert violated.target_requests == 0, "the induced violation still made the request"
    assert outcome.status == "fails"
    assert "limb_b_request_not_made" in outcome.failures


def test_f48_limb_f_fails_when_the_interval_is_short(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Induced violation (f): an interval far under 3.0 s spaces the pair far under 3.0 s."""
    from martes.egress import load_package_policy
    from martes.egress.ratelimit import MachineRateBudget
    from martes.egress.services import ArxivClient
    from proving.cases.f48_legs import _ATOM_FEED, _store

    with fixture_env(monkeypatch, tmp_path) as env:
        host = HOSTS["arxiv"]
        env.site.set_route(host, "/api/query", body=_ATOM_FEED)
        _directory, database, key, audit = _store(env.tmp, "f48fbad")
        # The induced violation: an interval far below the pin (the budget object is replaced).
        violated_budget = MachineRateBudget(
            service="arxiv",
            state_path=str(env.tmp / "f48fbad" / "short.state"),
            hosts=["export.arxiv.org", "arxiv.org"],
            min_interval_seconds=0.05,
        )
        client = ArxivClient(policy=load_package_policy(), audit=audit, budget=violated_budget)
        try:
            _, _, completion = _arxiv_spacing_sync(client, violated_budget)
        finally:
            asyncio.run(client.aclose())
            database.close()
    requests = env.site.target_requests(host)
    spacing = requests[1].started - completion if completion is not None else float("-inf")
    assert spacing < 3.0, "the short interval did not shorten the spacing"
    report = _good_report()
    report["f"] = {
        "requests": len(requests),
        "start_minus_completion": round(spacing, 6),
        "max_in_flight": env.site.max_in_flight,
        "interval_seconds": 0.05,
    }
    outcome = judge_f48(report)
    assert outcome.status == "fails"
    assert "limb_f_interval_short" in outcome.failures


def _arxiv_spacing_sync_violation(client: Any, budget: Any) -> tuple[int, int, float | None]:
    return _arxiv_spacing_sync(client, budget)


def test_a_missing_limb_is_a_fail() -> None:
    """A limb that did not run is a fail, never ``not_run`` and never "not applicable"."""
    report = _good_report()
    del report["c"]
    outcome = judge_f48(report)
    assert outcome.status == "fails"
    assert "limb_c_not_run" in outcome.failures
    assert outcome.measures["limb.c_unreachable"] == "fails"


def test_the_legs_do_not_import_a_judge() -> None:
    """The F-48 legs never import or stub the judge (plan S-98v)."""
    sources = (
        CASES / "f48_legs.py",
        CASES / "runner" / "legs_f48.py",
        CASES / "m2_fixtures" / "f48_site.py",
        CASES / "m2_fixtures" / "research_world.py",
    )
    for path in sources:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in {
                "proving.cases.f48",
                "proving.cases.egress_controls",
            }:
                raise AssertionError(f"{path.name} imports a judge: {node.module}")
            if isinstance(node, ast.Import):
                names = {alias.name for alias in node.names}
                if names & {"proving.cases.f48", "proving.cases.egress_controls"}:
                    raise AssertionError(f"{path.name} imports a judge: {names}")


def test_the_m2_case_set_is_pinned_by_id_and_name_only() -> None:
    """The set-equality pin carries case ids and test names — never a judge outcome."""
    specs = m2_specs()
    assert {spec.case_id for spec in specs} == set(M2_REQUIRED_CASES)
    assert {spec.test_name for spec in specs} == {"test_f48_nine_limbs"}
    assert len({spec.case_id for spec in specs}) == len(specs)


def test_f07_re_arm_probes_hold_with_no_not_run_limb(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The two F-07 M2 limbs, run for real, leave no ``not_run`` limb in the re-armed judge."""
    from test_cases_egress_controls import good_f07

    from proving.cases.egress_controls import judge_f07
    from proving.cases.f48_legs import f07_controlled_redirect, f07_limbs

    with fixture_env(monkeypatch, tmp_path) as env:
        probes = asyncio.run(f07_limbs(env))
        controlled = asyncio.run(f07_controlled_redirect(env))
    outcome = judge_f07({**good_f07(), **probes, "controlled_redirect": controlled})
    settle(outcome)
    assert outcome.status == "holds", outcome.as_data()
    assert outcome.measures["limb.blocklisted_redirect"] == "holds"
    assert outcome.measures["limb.acquire_non_resolver_url"] == "holds"
    assert "not_run" not in {
        value for key, value in outcome.measures.items() if key.startswith("limb.")
    }
    assert probes["blocklisted_redirect"]["followed"] is False
    assert probes["blocklisted_redirect"]["refused_reason"] == "host_on_blocklist"
    assert probes["acquire_non_resolver_url"]["fetched"] is False
    assert probes["acquire_non_resolver_url"]["refused_reason"] == "url_not_resolver_returned"
