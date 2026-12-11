"""The two lanes' handling of a non-PDF acquisition (S57; G2 amendment 19 §3).

* The **research** lane records the same gap disposition as a policy refusal and exits 0 --
  never 70 -- because its ``except`` catches the shared ``AcquireRefused`` base.
* The **local admission** lane is unchanged: a supplied non-PDF still refuses with its own
  ``pdf_signature_invalid`` reason and the same audit record, byte-identical through the
  predicate's hoist to ``martes.evidence.signature``.

Offline throughout: no model call, no network, no paid call. The research fakes are imported
from ``test_research`` (the repo keeps test helpers inside each file; this module reuses that
one rather than duplicating its S-97 harness).
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

from martes.acquire import AcquireContentRefused
from martes.agents.helpers.scholarly import ScholarlyRecord
from martes.contracts.result_v2 import MasterResultV2
from martes.evidence.cas import ContentStore
from martes.orchestrate.ingest import DoiAdmission, admit_local_pdf
from martes.orchestrate.research import run_research
from martes.state import prepare_data_directory

# ``test_research`` holds the S-97 harness this module reuses (run_research's world, its
# scripted collaborators and its brief factory). pytest's prepend mode puts this directory on
# sys.path; the insert makes the import order-independent.
_ORCHESTRATE_TESTS = str(Path(__file__).resolve().parent)
if _ORCHESTRATE_TESTS not in sys.path:
    sys.path.insert(0, _ORCHESTRATE_TESTS)

from test_research import (  # noqa: E402
    DOI,
    FakeAcquisition,
    FakeScholarly,
    _briefs,
    _child_factory,
    _configure_plan,
    _services,
)

REASON = "acquire_pdf_signature_invalid"


def test_a_content_refused_doi_is_a_gap_disposition_and_the_run_exits_zero(world: Any) -> None:
    _configure_plan(world)
    scholarly = FakeScholarly(records=(ScholarlyRecord(doi=DOI, title="A paper"),))
    acquisition = FakeAcquisition(error=AcquireContentRefused(DOI, (REASON,)))
    services = _services(
        world,
        scholarly=scholarly,
        acquisition=acquisition,
        child_model=_child_factory(briefs=_briefs(doi=DOI), call_tools=["scholarly_search"]),
    )

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    assert outcome.exit_code == 0  # the refusal is a gap, never exit 70
    result = MasterResultV2.from_untrusted(outcome.result.model_dump())
    assert [(entry.doi, entry.state) for entry in result.coverage.pending_dois] == [
        (DOI, "gap(acquire_refused_by_policy)")
    ]
    assert [(gap.kind, gap.count) for gap in result.coverage.gaps] == [
        ("acquire_refused_by_policy", 1)
    ]


def test_the_local_lane_still_refuses_a_non_pdf_with_its_own_record(tmp_path: Path) -> None:
    """T9: the hoist moved the predicate only; the local lane's reason and record are identical."""
    blob = b"this is an operator-supplied file, not a PDF"
    path = tmp_path / "local.pdf"
    path.write_bytes(blob)
    rows: list[tuple[str, dict[str, Any]]] = []

    class _Audit:
        def append(self, kind: str, **fields: Any) -> None:
            rows.append((kind, fields))

    outcome = asyncio.run(
        admit_local_pdf(
            str(path),
            job_id="job_" + "b" * 32,
            publication_id="pub_" + "a" * 32,
            doi=DOI,
            record=DoiAdmission(doi=DOI, verified_by="crossref", oa_status="green"),
            store=ContentStore(prepare_data_directory(tmp_path / "data")),
            admit_root=tmp_path / "admit",
            out_root=tmp_path / "out",
            audit=_Audit(),
        )
    )

    assert outcome.refused
    assert outcome.reason_code == "pdf_signature_invalid"  # the admission reason, not REASON
    assert outcome.pdf_sha256 is None
    assert outcome.byte_length == len(blob)
    # The refusal record is exactly the one the lane wrote before the hoist.
    assert rows == [
        ("admission_refused", {"reason_code": "pdf_signature_invalid", "byte_length": len(blob)})
    ]
