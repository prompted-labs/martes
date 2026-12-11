"""Brief acceptance (plan S-94; G1 amendment 2 §4; Brave ruling §3(b)(ii); S-96 schema).

One broken rule discards the whole brief: an angle that is not the registered template id, a
nominated DOI stated neither in a fetched page nor in a scholarly record (the pointer case is
the refusal), or verbatim search-pointer text in the summary. A passing brief is stored
through the S-96 brief schema with martes's own registry identity, and nothing refused leaves
a row. Offline: an in-memory database in a temporary data directory.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from martes.agents.helpers.audit import failure_reason_of
from martes.agents.helpers.errors import HelperRefused, MintingRefused
from martes.agents.helpers.templates import RegisteredTemplate
from martes.contracts import Brief
from martes.egress import EgressRefused
from martes.state import Database, read_briefs_for_run
from martes.state.brief_schema import BriefRow

CREATED = "2026-12-03T10:00:00Z"

PAGE_TEXT = "The measured band gap of Co3O4 is 1.1 eV (doi 10.1234/nominated-doi, sample at 300 K)."


def _brief(**over: Any) -> Brief:
    values: dict[str, Any] = {
        "angle": "primary_literature",
        "summary_text": "The fetched page reports a measured band gap near 1.1 eV.",
        "nominated_dois": ["10.1234/nominated-doi"],
    }
    values.update(over)
    return Brief(**values)


def _accept(
    database: Database,
    template: RegisteredTemplate,
    brief: Brief,
    *,
    created_at: str = CREATED,
) -> BriefRow:
    from martes.agents.helpers.briefs import accept_brief

    return accept_brief(
        database,
        brief=brief,
        run_id="run1",
        template=template,
        page_texts=(PAGE_TEXT,),
        record_dois=frozenset({"10.9999/from-a-record"}),
        pointer_texts=("Best band gap results - ScienceDirect", "A snippet about the topic"),
        created_at=created_at,
    )


def test_a_passing_brief_is_stored_with_the_registered_identity(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    (literature,) = [t for t in templates if t.angle == "primary_literature"]
    row = _accept(database, literature, _brief())
    assert row.angle.id == literature.angle
    assert row.angle.version == literature.version
    assert row.angle.sha256 == literature.sha256
    assert row.nominated_dois == ["10.1234/nominated-doi"]
    rows = read_briefs_for_run(database, "run1")
    assert len(rows) == 1


def test_a_doi_stated_in_a_scholarly_record_is_accepted(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    (literature,) = [t for t in templates if t.angle == "primary_literature"]
    row = _accept(
        database,
        literature,
        _brief(nominated_dois=["10.9999/from-a-record"]),
    )
    assert row.nominated_dois == ["10.9999/from-a-record"]


def test_an_unsourced_doi_discards_the_whole_brief(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    (literature,) = [t for t in templates if t.angle == "primary_literature"]
    with pytest.raises(MintingRefused) as caught:
        _accept(database, literature, _brief(nominated_dois=["10.7777/pointer-only"]))
    assert caught.value.reason_code == "brief_doi_unsourced"
    # No code, no doi, no row: the refusal is fixed text and nothing was stored.
    assert "10.7777" not in str(caught.value)
    assert read_briefs_for_run(database, "run1") == []


def test_brief_text_entering_summary_is_refused_verbatim(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    (literature,) = [t for t in templates if t.angle == "primary_literature"]
    with pytest.raises(MintingRefused) as caught:
        _accept(
            database,
            literature,
            _brief(summary_text="Best band gap results - ScienceDirect"),
        )
    assert caught.value.reason_code == "brief_pointer_text"
    assert read_briefs_for_run(database, "run1") == []


def test_summarising_page_content_in_other_words_is_accepted(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    (literature,) = [t for t in templates if t.angle == "primary_literature"]
    row = _accept(
        database,
        literature,
        _brief(summary_text="A measured gap near 1.1 eV for the spinel, at room temperature."),
    )
    assert row.summary_text.startswith("A measured gap")


def test_an_angle_that_is_not_the_registered_id_is_refused(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    (literature,) = [t for t in templates if t.angle == "primary_literature"]
    with pytest.raises(MintingRefused) as caught:
        _accept(database, literature, _brief(angle="made_up_angle"))
    assert caught.value.reason_code == "brief_angle_mismatch"
    with pytest.raises(ValidationError):
        _accept(database, literature, _brief(angle=7))


def test_a_wrong_template_for_the_angle_is_refused(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    (handbooks,) = [t for t in templates if t.angle == "reviews_and_handbooks"]
    with pytest.raises(MintingRefused) as caught:
        _accept(database, handbooks, _brief(angle="primary_literature"))
    assert caught.value.reason_code == "brief_angle_mismatch"
    assert read_briefs_for_run(database, "run1") == []


def test_the_stored_row_carries_no_pointer_text_and_the_summary_is_not_actionable(
    database: Database,
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    (literature,) = [t for t in templates if t.angle == "primary_literature"]
    row = _accept(database, literature, _brief())
    stored = read_briefs_for_run(database, "run1")[0]
    for value in (row.summary_text, stored.summary_text):
        for pointer in ("ScienceDirect", "snippet"):
            assert pointer not in value


def test_the_child_outcome_reason_keeps_the_closed_codes() -> None:
    """The durable outcome row stores the closed reason pair the stage line names.

    an operational ruling (ADD) admits the helper-refusal instance codes as
    first-class ``failure_reason_code`` values, so they pass through unchanged. Every code
    the vocabulary does not admit keeps its class's mapped code — including
    ``url_not_provider_returned``, which needs a rename or a class decision first. A
    ``EgressRefused`` passes its own ruling code through, unchanged.
    """
    assert failure_reason_of(MintingRefused("brief_doi_unsourced")) == (
        "brief_doi_unsourced",
        "MintingRefused",
    )
    assert failure_reason_of(HelperRefused("query_empty")) == (
        "query_empty",
        "HelperRefused",
    )
    assert failure_reason_of(MintingRefused("property_unknown")) == (
        "validation_failed",
        "MintingRefused",
    )
    assert failure_reason_of(HelperRefused("url_not_provider_returned")) == (
        "quota_exhausted",
        "HelperRefused",
    )
    assert failure_reason_of(EgressRefused("robots_crawl_delay_too_long", zone="web")) == (
        "robots_crawl_delay_too_long",
        "EgressRefused",
    )
