"""Offline proving cases for the M2 research-loop repair (R3; panel ruling §3).

Each test names the claim it exercises and **what would make it red**. A test whose failing
input cannot be named would be decorative; none here is.

**What this module cannot prove.** The model seam is ``TestModel`` and the collaborators are
scripted, so these tests prove the code path, never that a live provider follows the angle rule.
The live M2 run is the evidence for that and is not run here (it needs the docker stack and
Sam's spend envelope).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from martes.agents.helpers.errors import HelperRefused
from martes.contracts import Brief
from martes.egress import DependencyRateLimited, DependencyUnavailable, EgressRefused

from .repair import (
    DOI,
    angle_document_report,
    mint_free_problems,
    nominated_sites,
    run_scenario,
    settle_usage_report,
)

TEMPLATES = 3
"""The three registered angle templates: one child attempt each."""


def _doi_briefs() -> dict[str, Brief]:
    from martes.agents.helpers.templates import registered_templates

    return {
        template.angle: Brief(
            angle=template.angle,
            summary_text="A scholarly record states the DOI.",
            nominated_dois=[DOI],
        )
        for template in registered_templates()
    }


# --------------------------------------------------------------------------- R-1


@pytest.mark.parametrize(
    ("label", "error", "reason_code", "error_type", "rows"),
    [
        (
            "web-unusable",
            DependencyUnavailable("web", "page_fetch_unusable"),
            "dependency_unavailable",
            "DependencyUnavailable",
            TEMPLATES,
        ),
        (
            "egress-refused",
            EgressRefused("robots_crawl_delay_too_long", zone="web"),
            "robots_crawl_delay_too_long",
            "EgressRefused",
            TEMPLATES,
        ),
        (
            "helper-refused",
            HelperRefused("query_empty"),
            "query_empty",
            "HelperRefused",
            TEMPLATES,
        ),
        (
            "rate-limited-search",
            DependencyRateLimited("search"),
            "dependency_rate_limited",
            "DependencyRateLimited",
            1,
        ),
    ],
)
def test_r1_every_swallowed_class_leaves_its_durable_outcome_row(
    tmp_path: Path,
    label: str,
    error: BaseException,
    reason_code: str,
    error_type: str,
    rows: int,
) -> None:
    """Claim R-1: one outcome row per attempt, carrying the same closed pair the stage names.

    Red if: the ``_record_child_outcome`` call is missing from an exit path (row count drops),
    or the reason pair changes (``failure_reason_of`` maps a distinct code onto a generic one).
    A search rate-limit truncates the arm after the first child, so ``rows`` is 1 there.
    """
    scenario = run_scenario(tmp_path, error=error)

    assert scenario.raised is None
    assert len(scenario.rows) == rows
    assert {(row[1], row[2], row[3]) for row in scenario.rows} == {
        ("dropped", reason_code, error_type)
    }
    assert scenario.brief_rows == 0


def test_r1_a_refused_brief_leaves_a_dropped_outcome_row(tmp_path: Path) -> None:
    """A ``MintingRefused`` from ``accept_brief`` is the ``brief_doi_unsourced`` outcome.

    Red if the row is not written, or if its reason collapses to ``validation_failed`` — the
    an operational ruling (ADD) admits the specific ``brief_*`` code, so the generic mapping would
    be the pre-repair behaviour.
    """
    scenario = run_scenario(tmp_path, briefs=_doi_briefs())

    assert scenario.raised is None
    assert len(scenario.rows) == TEMPLATES
    assert {(row[1], row[2], row[3]) for row in scenario.rows} == {
        ("dropped", "brief_doi_unsourced", "MintingRefused")
    }
    assert scenario.brief_rows == 0


@pytest.mark.parametrize(
    ("error", "raised", "reason_code", "error_type"),
    [
        (
            DependencyUnavailable("acquire", "resolver_status_missing"),
            "DependencyUnavailable",
            "dependency_unavailable",
            "DependencyUnavailable",
        ),
        (ValueError("boom"), "ValueError", "internal_error", "ValueError"),
    ],
    ids=["unhandled-service-reraised", "unknown-error-reraised"],
)
def test_r1_an_unswallowed_failure_is_recorded_then_reraised(
    tmp_path: Path,
    error: BaseException,
    raised: str,
    reason_code: str,
    error_type: str,
) -> None:
    """Every other exit is recorded ``failed`` before it propagates; the run still raises.

    One case is the first clause's own re-raise branch (a ``DependencyUnavailable`` whose
    service is neither search nor web); the other is the new ``except BaseException`` clause.
    Red if either records without re-raising (the run would silently continue), or re-raises
    without recording (the row would be absent).
    """
    scenario = run_scenario(tmp_path, error=error)

    assert scenario.raised == raised
    assert len(scenario.rows) == 1
    assert scenario.rows[0][1:] == ("failed", reason_code, error_type)


def test_r1_control_a_no_op_outcome_writer_leaves_no_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Teeth: if the durable writer is a no-op, the R-1 observation is empty.

    This is not a product change; it proves the assertion above is wired to the product's
    ``_record_child_outcome`` call and would catch its removal.
    """
    import martes.orchestrate.research as research

    monkeypatch.setattr(research, "_record_child_outcome", lambda *a, **k: None)
    scenario = run_scenario(tmp_path, error=DependencyUnavailable("web", "page_fetch_unusable"))

    assert scenario.rows == ()


def test_r1_a_clean_child_writes_an_ok_row(tmp_path: Path) -> None:
    """The control: a child that accepts its brief records ``ok`` and no error type.

    Red if an accepted child is recorded as dropped/failed, which would make the row useless
    for telling a working loop from a broken one.
    """
    scenario = run_scenario(tmp_path)

    assert len(scenario.rows) == TEMPLATES
    assert {row[1:] for row in scenario.rows} == {("ok", "ok", None)}
    assert scenario.brief_rows == TEMPLATES


# --------------------------------------------------------------------------- R-2


def test_r2_the_production_model_sums_request_usage_and_settles_once(tmp_path: Path) -> None:
    """Claim R-2 (production half): every admitted request adds to the child's summed usage.

    ``LedgeredModel._record`` is the one path every admitted request takes. Two ok records
    (7+11 input, 3+5 output) and one failed record (which must add nothing) settle to
    ``(18, 8)`` exactly once; the second ``settle_usage`` returns ``None``.

    Red if ``_record`` stops accumulating, accumulates a failed request, or ``settle_usage``
    stops being idempotent (a naive ``finally`` would then double-bill).
    """
    first, second, rows, failed = settle_usage_report(tmp_path)

    assert first == (18, 8)
    assert second is None
    assert (rows, failed) == (3, 1)


def test_r2_a_child_that_raises_before_billing_is_billed_once(tmp_path: Path) -> None:
    """Claim R-2 (wiring): an unmetered, raising child still reaches the meter exactly once.

    ``paid`` is the child's summed usage the seam reports (the production analogue is
    ``settle_usage_report`` above). Every child raises inside the run, so none reaches the
    normal-path billing; the boundary's ``finally`` bills each once.

    Red if the ``finally``/``settle_child`` call is removed, or if ``settle_usage`` were not
    idempotent and a later path billed again.
    """
    paid = (1000, 500)
    scenario = run_scenario(
        tmp_path, error=DependencyUnavailable("web", "page_fetch_unusable"), paid=paid
    )

    assert scenario.cloud_helpers_usd == pytest.approx(
        scenario.fixed_cloud_usd + TEMPLATES * scenario.child_usd(*paid)
    )
    assert {count for _angle, count in scenario.settle_calls} == {1}


def test_r2_a_child_that_raises_after_billing_is_not_double_billed(tmp_path: Path) -> None:
    """Claim R-2 (the other half): the boundary settles an already-billed child to ``None``.

    Each child returns its brief and is billed on the normal path; ``accept_brief`` then
    refuses it (the DOI is unsourced). The ``finally`` calls ``settle_usage`` a second time,
    which must return ``None``. The spend is three children's usage, not six.

    Red if ``settle_usage`` is not idempotent; the spend would be twice the expected.
    """
    paid = (1000, 500)
    scenario = run_scenario(tmp_path, briefs=_doi_briefs(), paid=paid)

    assert scenario.cloud_helpers_usd == pytest.approx(
        scenario.fixed_cloud_usd + TEMPLATES * scenario.child_usd(*paid)
    )
    # Two calls per child: one that bills, one that settles to ``None``.
    assert {count for _angle, count in scenario.settle_calls} == {2}
    # The refusal discarded every brief: no brief row, one dropped outcome row per child.
    assert scenario.brief_rows == 0
    assert len(scenario.rows) == TEMPLATES


def test_r2_control_a_no_op_boundary_settlement_leaves_the_child_unbilled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Teeth: if ``settle_child`` is a no-op, an unmetered child never reaches the meter.

    This is the pre-repair behaviour (FU-M2-23) reproduced by removing exactly the repair's
    boundary settlement; the spend falls back to the fixed calls alone. It proves the R-2
    assertions are wired to ``settle_child``, not to an unrelated spend path.
    """
    import martes.orchestrate.research as research

    monkeypatch.setattr(
        research._Run, "settle_child", lambda self, model, fallback=None: None
    )
    scenario = run_scenario(
        tmp_path, error=DependencyUnavailable("web", "page_fetch_unusable"), paid=(1000, 500)
    )

    assert scenario.cloud_helpers_usd == pytest.approx(scenario.fixed_cloud_usd)


# --------------------------------------------------------------------------- R-3


def test_r3_the_document_renders_the_pages_and_scholarly_records_it_is_handed(
    tmp_path: Path,
) -> None:
    """Claim R-3: the hard-coded ``[]`` is gone for both keys; ``pointers`` stays empty.

    Red if ``pages`` or ``scholarly`` is hard-coded empty again, or if a DOI/title is reshaped
    away from the documented ``{doi, title}`` pair.
    """
    _before, after = angle_document_report(tmp_path, records=2, pages=2)

    assert [entry["doi"] for entry in after["scholarly"]] == [
        "10.1234/record.1",
        "10.1234/record.2",
    ]
    assert [entry["title"] for entry in after["scholarly"]] == ["A paper 1", "A paper 2"]
    assert after["pages"] == [
        {"page_id": "page-1", "text": "The measured band gap is 1.0 eV."},
        {"page_id": "page-2", "text": "The measured band gap is 2.0 eV."},
    ]
    assert after["pointers"] == []


def test_r3_the_document_carries_earlier_childrens_material(tmp_path: Path) -> None:
    """The honest constraint: the document is built per child **before** it runs.

    Child 1 is handed an empty document; child 2 is handed the material child 1 collected.
    A child's **own** records arrive through its tool returns, which is why R1 alone is
    insufficient and R2's prompt correction is required.

    Red if the document were built after the child (it would carry the child's own material),
    or if it stopped carrying the run's collected state.
    """
    before, after = angle_document_report(tmp_path, records=1, pages=1)

    assert before["pages"] == [] and before["scholarly"] == []
    assert [entry["doi"] for entry in after["scholarly"]] == ["10.1234/record.1"]
    assert after["pages"] == [
        {"page_id": "page-1", "text": "The measured band gap is 1.0 eV."}
    ]


# --------------------------------------------------------------------------- R-4


def test_r4_only_the_named_three_files_reference_nominated() -> None:
    """Claim R-4: the ``.nominated`` / ``.nominated_dois`` references stay exactly three.

    The brief read (``briefs.accept_brief``), the brief row write (``brief_schema.write_brief``)
    and the collection loop (``research._nominate``) — plus the two reads the run makes of the
    collected list. A fourth writer in a fourth function makes this set differ.

    Red if any new file or function touches ``.nominated``; that is the "a code path mints a
    DOI" surface this claim exists to keep closed.
    """
    sites = nominated_sites()

    assert {(site.path, site.function) for site in sites} == {
        ("agents/helpers/briefs.py", "accept_brief"),
        ("state/brief_schema.py", "write_brief"),
        ("orchestrate/research.py", "_acquire_all"),
        ("orchestrate/research.py", "_execute"),
        ("orchestrate/research.py", "_nominate"),
    }
    assert mint_free_problems() == []


def test_r4_the_one_mutation_appends_the_briefs_doi_loop_variable() -> None:
    """The semantic half of R-4: the only mutation appends ``doi`` from ``brief.nominated_dois``.

    Red if the collection loop is replaced by something that appends a search result, a
    provider value, or any other expression — the mutation site would still be in
    ``_nominate`` but ``mint_free_problems`` would name the departure.
    """
    mutations = [site for site in nominated_sites() if site.mutation]

    assert [(site.path, site.function, site.attribute) for site in mutations] == [
        ("orchestrate/research.py", "_nominate", "nominated")
    ]
    assert mint_free_problems() == []


def test_r4_the_scan_can_fail_on_a_synthetic_fourth_writer(tmp_path: Path) -> None:
    """A check that cannot fail proves nothing: this feeds the scan a fourth writer.

    Red if ``mint_free_problems`` returns empty for a tree that assigns ``run.nominated`` from
    a search result. That would make the real-tree assertion above decorative.
    """
    root = tmp_path / "src"
    (root / "orchestrate").mkdir(parents=True)
    (root / "extra.py").write_text(
        "def mint(search_results):\n"
        "    run = type('Run', (), {'nominated': []})()\n"
        "    for result in search_results:\n"
        "        run.nominated.append(result.doi)\n",
        encoding="utf-8",
    )

    problems = mint_free_problems(root)

    assert problems, "the scan must name a fourth writer that mints from a search result"


# --------------------------------------------------------------------------- R-5


def test_r5_a_scholarly_sourced_doi_reaches_run_nominated(tmp_path: Path) -> None:
    """Claim R-5: a non-empty nomination through the real code path, offline.

    One child against the scripted model returns a brief whose DOI is one the run's own
    ``scholarly_search`` returned; ``accept_brief`` admits it via ``_stated_in_records`` and
    ``_nominate`` appends it. No validation change was made or needed.

    **What it does not prove:** that a live model would choose to nominate. This is the code
    path — the model-mediated step is the live run's evidence.

    Red if ``run.nominated`` stays empty (the defect), or if the acceptance check stops
    admitting a DOI that is stated in the run's scholarly records.
    """
    from martes.agents.helpers.scholarly import ScholarlyRecord

    scenario = run_scenario(
        tmp_path,
        briefs=_doi_briefs(),
        records=(ScholarlyRecord(doi=DOI, title="A paper"),),
        call_tools=["scholarly_search"],
    )

    assert scenario.raised is None
    assert scenario.nominated == (DOI,)
    assert scenario.brief_rows == TEMPLATES
    assert {row[1] for row in scenario.rows} == {"ok"}
