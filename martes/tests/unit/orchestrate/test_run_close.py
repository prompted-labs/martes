"""The run row closes for every outcome ``run_pipeline`` returns.

S20d measured the defect: ``claimify`` **returned** a failed row (``typed_output_failed``) and
``run_pipeline`` closed the run only when the machine raised or recorded a fault, so run
``92a7ba842debff54`` stayed ``running``. The product now closes the row it was given, exactly
once, for a committed publication, a recorded fault, or a returned failed stage row.

The reason table is total over the stage-row vocabulary: the S-31 registry's reasons
(``m1_events.json`` + ``m2_events.json`` ``error_type_for_reason.map``) and the stage-local
``reason_code=`` literals of the modules that build the eleven rows. The two checks at the
bottom pin completeness and agreement with the class table.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from qdrant_client import QdrantClient

import martes
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.contracts.parse_job import ENGINE_PARSE_REASON_CODES, PARSER_REASON_CODES
from martes.contracts.publish import Publication, PublishState
from martes.contracts.stage import STAGE_ORDER
from martes.contracts.stage import Stage as StageRow
from martes.egress import DependencyUnavailable
from martes.evidence.cas import ContentStore
from martes.graph.errors import _GRAPH_STAGE_MESSAGES, _PUBLISH_MESSAGES
from martes.graph.iri import publication_graph_iri
from martes.graph.publish import SWEPT_REASON_CODE
from martes.graph.store import GraphStore
from martes.llm import gate
from martes.obs import run_scope
from martes.obs.records import format_ts
from martes.orchestrate.failure import (
    _BY_CLASS,
    INTERNAL_ERROR_EXIT,
    INTERNAL_REASON,
    REASON_EXIT_CODES,
    exit_for_reason,
    status_for_exit,
)
from martes.orchestrate.ingest import (
    PipelineServices,
    _close_run_for_outcome,
    run_pipeline,
)
from martes.state import (
    Database,
    RunStart,
    RunTransitionRefused,
    ensure_runs,
    prepare_data_directory,
    read_run,
    start_run,
)
from martes.vector.graph_index import OxigraphNodeIndex
from martes.vector.store import VectorStore

RUN_ID = "s37close"
PUBLICATION_ID = "pub_" + "a" * 32
STAGED_AT = "2026-12-07T00:00:00Z"
DOI = "10.1234/s37.1"
JOB_ID = "inbox:s37:1"


def _publication(state: PublishState = "staged") -> Publication:
    """A valid row for the two states the closer reads: ``staged`` and ``committed``."""
    committed = state == "committed"
    return Publication(
        publication_id=PUBLICATION_ID,
        doi=DOI,
        inbox_job_id=JOB_ID,
        pdf_sha256="a" * 64,
        parse_sha256="b" * 64 if committed else None,
        markdown_sha256="c" * 64 if committed else None,
        jsonld_sha256="d" * 64 if committed else None,
        ontology_version="1.0.0" if committed else None,
        graph_iri=publication_graph_iri(PUBLICATION_ID) if committed else None,
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state=state,
        failed_stage=None,
        reason_code=None,
        staged_at=STAGED_AT,
        committed_at=STAGED_AT if committed else None,
    )


def _failed_row(reason: str | None) -> StageRow:
    return StageRow(
        publication_id=PUBLICATION_ID,
        stage="claimify",
        seq=STAGE_ORDER.index("claimify") + 1,
        state="failed",
        reason_code=reason,
        duration_ms=1,
        started_at=STAGED_AT,
    )


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    ensure_runs(database)
    try:
        yield database
    finally:
        database.close()


def _start(database: Database) -> None:
    start_run(
        database,
        RunStart(
            run_id=RUN_ID,
            mode="ingest",
            started_at=format_ts(time.time()),
            request_byte_length=0,
            request_keyed_hash="b" * 64,
            key_id="c" * 16,
        ),
    )


# ---- the closer: one terminal outcome, one close ---------------------------------------------


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("typed_output_failed", ("failed", 4)),
        ("validation_failed", ("failed", 4)),
        ("selection_sentences_incomplete", ("failed", 4)),
        ("parse_invalid", ("failed", 4)),
        ("source_object_absent", ("failed", 4)),
        ("egress_refused", ("failed", 6)),
        ("configuration_error", ("failed", 6)),
        ("dependency_unavailable", ("failed", 3)),
        ("dependency_auth_failed", ("failed", 3)),
        ("dependency_rate_limited", ("failed", 3)),
        ("store_unavailable", ("failed", 3)),
        ("engine_busy", ("failed", 5)),
        ("spend_cap_reached", ("failed", 7)),
        ("quota_exhausted", ("failed", 8)),
        ("policy_refused", ("refused", 2)),
    ],
)
def test_a_returned_failed_row_closes_the_run_row(
    database: Database, reason: str, expected: tuple[str, int]
) -> None:
    """The S20d defect: a returned row is terminal, never a silently ``running`` run."""
    _start(database)

    _close_run_for_outcome(
        database,
        RUN_ID,
        publication=_publication("staged"),
        failed=_failed_row(reason),
        fault=None,
    )

    row = read_run(database, RUN_ID)
    assert row is not None
    assert (row.status, row.exit_code) == expected


def test_a_committed_run_closes_complete_zero(database: Database) -> None:
    _start(database)

    _close_run_for_outcome(
        database, RUN_ID, publication=_publication("committed"), failed=None, fault=None
    )

    row = read_run(database, RUN_ID)
    assert row is not None
    assert (row.status, row.exit_code) == ("complete", 0)


def test_a_recorded_fault_keeps_the_class_derived_close(database: Database) -> None:
    _start(database)

    _close_run_for_outcome(
        database,
        RUN_ID,
        publication=_publication("staged"),
        failed=_failed_row("dependency_unavailable"),
        fault=DependencyUnavailable("acquire"),
    )

    row = read_run(database, RUN_ID)
    assert row is not None
    assert (row.status, row.exit_code) == ("failed", 3)


def test_a_second_close_still_raises(database: Database) -> None:
    """``finish_run`` stays strict: the closer never turns a closed row green twice."""
    _start(database)
    committed = _publication("committed")
    _close_run_for_outcome(database, RUN_ID, publication=committed, failed=None, fault=None)

    with pytest.raises(RunTransitionRefused):
        _close_run_for_outcome(database, RUN_ID, publication=committed, failed=None, fault=None)


def test_an_unmapped_reason_raises_and_never_yields_a_success(database: Database) -> None:
    _start(database)

    with pytest.raises(RuntimeError, match="run_row_unclosed"):
        _close_run_for_outcome(
            database,
            RUN_ID,
            publication=_publication("staged"),
            failed=_failed_row("not_a_registered_reason"),
            fault=None,
        )

    row = read_run(database, RUN_ID)
    assert row is not None and row.status == "running"


def test_a_none_reason_raises(database: Database) -> None:
    """A failed row whose reason is absent maps to nothing: raise, never guess a status."""
    _start(database)
    nameless = cast(StageRow, SimpleNamespace(reason_code=None))

    with pytest.raises(RuntimeError, match="run_row_unclosed"):
        _close_run_for_outcome(
            database,
            RUN_ID,
            publication=_publication("staged"),
            failed=nameless,
            fault=None,
        )

    assert exit_for_reason(None) is None


def test_no_commit_no_fault_no_failed_row_raises(database: Database) -> None:
    """A run that reached no terminal outcome is an internal inconsistency, not a green."""
    _start(database)

    with pytest.raises(RuntimeError, match="run_row_unclosed"):
        _close_run_for_outcome(
            database, RUN_ID, publication=_publication("staged"), failed=None, fault=None
        )


# ---- the table: total over the vocabulary, agreeing with the class table ---------------------


def test_the_reason_map_agrees_with_the_class_table() -> None:
    """Wherever a class in ``_BY_CLASS`` produces a reason, the reason's exit is that class's."""
    for reason, exit_code in _BY_CLASS.values():
        assert REASON_EXIT_CODES[reason] == exit_code, reason
    # ``PolicyRefusal`` is special-cased in ``failure_of``, not held in ``_BY_CLASS``.
    assert REASON_EXIT_CODES["policy_refused"] == 2
    assert REASON_EXIT_CODES["classifier_unavailable"] == 3
    assert REASON_EXIT_CODES[INTERNAL_REASON] == INTERNAL_ERROR_EXIT


def test_the_zero_claim_reason_maps_to_exit_four() -> None:
    """Both registrations, or the refusal itself breaks the run.

    Mutation: drop either registration → the pairing test above reddens and the closer leaves the
    run row ``run_row_unclosed`` at 70.
    """
    assert REASON_EXIT_CODES["publication_without_claims"] == 4
    assert "publication_without_claims" in _PUBLISH_MESSAGES
    assert status_for_exit(4) == "failed"


def test_the_vocabulary_refusal_maps_to_exit_four() -> None:
    """V7 added the reason at 4; V11 verifies it rather than re-adding it (P4)."""
    assert REASON_EXIT_CODES["paper_vocabulary_refused"] == 4
    assert exit_for_reason("paper_vocabulary_refused") == 4
    assert status_for_exit(4) == "failed"


def test_the_subcall_latency_stop_maps_to_exit_four() -> None:
    """V14s-L: a self-imposed stage wall budget is exit 4, like ``wall_clock_exceeded`` (K5).

    Mutation: delete the ``REASON_EXIT_CODES`` key -> ``exit_for_reason`` is ``None`` and the
    returned-row close raises ``run_row_unclosed`` at 70. This must hit the function, not only the
    table, because the close keys on ``REASON_EXIT_CODES`` (mechanic: the reason governs a returned
    row), and it must NOT be exit 3 (no dependency is down, and it must not match ``_BY_CLASS``).
    """
    assert REASON_EXIT_CODES["ontology_subcall_latency_exceeded"] == 4
    assert exit_for_reason("ontology_subcall_latency_exceeded") == 4
    assert status_for_exit(4) == "failed"


def test_the_egress_timeout_maps_to_exit_three() -> None:
    """V15 measured: the run row held 3 while the chain's summary printed 70 (run 526b778a…).

    ``egress_timeout`` is a ``DependencyUnavailable`` subclass at the exception level, so the
    run row was closed at 3; the returned stage row carries the finer code, and the chain's
    exit mapping read the reason table. The key is what keeps both sides saying the same thing.
    """
    assert REASON_EXIT_CODES["egress_timeout"] == 3
    assert exit_for_reason("egress_timeout") == 3
    assert status_for_exit(3) == "failed"


def test_every_mapped_reason_ends_in_a_status_or_the_internal_raise() -> None:
    for reason, exit_code in REASON_EXIT_CODES.items():
        if exit_code == INTERNAL_ERROR_EXIT:
            assert status_for_exit(exit_code) is None, reason
        else:
            assert status_for_exit(exit_code) is not None, reason


_PACKAGE = Path(martes.__file__).parent
# The modules that build the eleven ``martes.stage/1`` rows, and the comparators the markdown
# stage reads its refusals from. A new literal in one of these is a new row reason.
_STAGE_MODULES = (
    _PACKAGE / "orchestrate" / "ingest.py",
    _PACKAGE / "orchestrate" / "stage.py",
    _PACKAGE / "claims" / "stage.py",
    _PACKAGE / "claims" / "sentences.py",
    _PACKAGE / "extraction" / "stage.py",
    _PACKAGE / "extraction" / "conflicts.py",
    _PACKAGE / "graph" / "stage.py",
    _PACKAGE / "graph" / "publish.py",
    _PACKAGE / "markdown" / "stage.py",
    _PACKAGE / "markdown" / "canonical.py",
    _PACKAGE / "markdown" / "crops.py",
    _PACKAGE / "parse" / "worker.py",
)
# Codes a wire stage passes positionally to ``_failed_row`` (not a ``reason_code=`` literal).
_WIRE_REASONS = frozenset(
    {
        "admission_content_absent",
        "parse_invalid",
        "parse_sidecar_unwritable",
        "transcription_disputed",
        "extraction_absent",
        "entity_write_refused",
        "conflicting_values",
        "claims_absent",
        "graph_absent",
        "claim_origin_not_vectorisable",
        "crop_object_absent",
        "vector_store_not_ready",
        "stage_failed",
    }
)
_REASON_LITERAL = re.compile(r'reason_code="([^"\\]+)"')
_ERROR_LITERAL = re.compile(
    r'(?:ClaimError|MarkdownError|ExtractionError|CropError|CanonicalMismatch)\("([^"\\]+)"\)'
)


def _registry_reasons() -> set[str]:
    reasons: set[str] = set()
    schema = _PACKAGE / "obs" / "schema"
    for name in ("m1_events.json", "m2_events.json"):
        document = json.loads((schema / name).read_text(encoding="utf-8"))
        reasons.update(document["error_type_for_reason"]["map"])
    return reasons


def _stage_literal_reasons() -> set[str]:
    reasons: set[str] = set()
    for module in _STAGE_MODULES:
        source = module.read_text(encoding="utf-8")
        reasons.update(_REASON_LITERAL.findall(source))
        reasons.update(_ERROR_LITERAL.findall(source))
    return reasons


def test_every_reason_a_stage_row_can_carry_names_an_exit() -> None:
    """The total map: the registry vocabulary and every stage-local literal resolve."""
    vocabulary = (
        _registry_reasons()
        | _stage_literal_reasons()
        | set(_WIRE_REASONS)
        | set(PARSER_REASON_CODES)
        | set(ENGINE_PARSE_REASON_CODES)
        | set(_GRAPH_STAGE_MESSAGES)
        | set(_PUBLISH_MESSAGES)
        | {SWEPT_REASON_CODE}
    )
    missing = sorted(reason for reason in vocabulary if reason not in REASON_EXIT_CODES)
    assert not missing, f"stage reasons with no exit code: {missing}"


# ---- the wire: ``run_pipeline`` itself closes the returned failed row ------------------------


def _inbox_job(digest: str) -> InboxJob:
    return InboxJob(
        job_id=JOB_ID,
        doi=DOI,
        doi_verified_by="crossref",
        resolver="unpaywall",
        oa_status="gold",
        license="cc-by-4.0",
        oa_location=InboxOaLocation(
            host="example.org",
            scheme="https",
            url_without_query_or_fragment="https://example.org/paper.pdf",
        ),
        location_query_stripped=False,
        sha256=digest,
        byte_length=32,
        digest_source="oa_location",
        fetch_run_id=RUN_ID,
        evidence_id="ev-acquire-000000000001",
        created_at=STAGED_AT,
        contract_version="martes.inbox/2",
    )


def test_run_pipeline_closes_a_returned_failed_row(tmp_path: Path) -> None:
    """An admission failure returns a row; no caller closes, and the row is terminal."""
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    ensure_runs(database)
    _start(database)
    graph_store = GraphStore(directory)
    client = QdrantClient(":memory:")
    vectors = VectorStore(client, OxigraphNodeIndex(graph_store))
    try:
        services = PipelineServices(
            database=database,
            store=ContentStore(directory),
            graph_store=graph_store,
            vectors=vectors,
            embedder=cast(Any, object()),
            chat=cast(Any, object()),
            meter=None,
            delete_points=None,
        )
        # The inbox digest is not in CAS, so the published-admission stage returns a failed row
        # (``admission_content_absent``) without the machine raising or recording a fault.
        job = _inbox_job("d" * 64)
        with run_scope(RUN_ID):
            outcome = asyncio.run(
                run_pipeline(
                    services=services,
                    inbox_job=job,
                    run_id=RUN_ID,
                    gate_pass=gate.GatePass(run_id=RUN_ID, _mint=gate._MINT),
                )
            )

        assert outcome.failed_stage is not None
        assert outcome.failed_stage.reason_code == "admission_content_absent"
        row = read_run(database, RUN_ID)
        assert row is not None
        assert (row.status, row.exit_code) == ("failed", 4)
    finally:
        database.close()
        client.close()
