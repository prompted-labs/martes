"""``martes ingest --pdf``: C-09's admission order and F-40's zero-byte refusal (D1).

The order is exercised end to end against a real ``ContentStore``, a real audit chain and the
real parser spool protocol; the parser's output is placed exactly where S06's worker publishes it
(as ``test_parse_stage.py`` does). Every negative asserts three things together: the closed reason
code, **zero content bytes** in CAS and the spool, and the one audit row carrying
``(reason_code, byte_length)`` only.

The two negatives the DoD names are here: a symlink to a valid PDF (refused, not resolved) and a
title/abstract mismatch.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import stat
from collections.abc import Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from martes.audit import AuditWriter, provision_key
from martes.audit.errors import AuditRowInvalid
from martes.audit.kinds import PRODUCT_KINDS, validate_fields
from martes.cli import COMMANDS
from martes.cli import ingest as ingest_command
from martes.cli import run as cli_run
from martes.cli.exit_codes import ExitCode, exit_code_for, monitoring_class
from martes.config import ConfigInvalid, ConfigSources
from martes.contracts._canonical import canonical_digest
from martes.contracts.parse import PageOffset, Parse, ParsedPage, ParseSpan
from martes.contracts.parse_job import ParseJob
from martes.contracts.publish import Publication
from martes.evidence.cas import ContentStore
from martes.obs import run_scope
from martes.orchestrate import ingest as orchestrate_ingest
from martes.orchestrate.ingest import (
    ADMISSION_REASON_CODES,
    AdmissionOutcome,
    AdmissionRefused,
    AdmissionStage,
    DoiAdmission,
    admit_from_config,
    admit_local_pdf,
)
from martes.orchestrate.stage import Stage
from martes.parse import protocol as spool
from martes.state import Database, DataDirectoryUnsafe, prepare_data_directory

DOI = "10.1234/abc.def"
PUBLICATION = "pub_" + "a" * 32
JOB = "job_" + "b" * 32
PDF = b"%PDF-1.7 synthetic paper bytes"


def _digest(text: str) -> str:
    value = canonical_digest(text)
    assert value is not None  # a non-empty title/abstract always canonicalises to one
    return value


TITLE = "A study of lithium iron phosphate cathodes"
ABSTRACT = "We measure a band gap and report a capacity retention"
TITLE_SHA = _digest(TITLE)
ABSTRACT_SHA = _digest(ABSTRACT)
# The parser's canonical markdown body: a page marker, the page-1 title line, then the abstract.
MARKDOWN = f"<!-- page: 1 -->\n{TITLE}\nAbstract\n{ABSTRACT}\n".encode()
# A body whose page-1 title canonicalises to something else.
MISMATCH_MARKDOWN = f"<!-- page: 1 -->\nA different paper entirely\nAbstract\n{ABSTRACT}\n".encode()
MISMATCH_ABSTRACT_MARKDOWN = (
    f"<!-- page: 1 -->\n{TITLE}\nAbstract\nA different abstract with unrelated words\n".encode()
)
# A journal-style page 1: a running header above the title, and the title wrapped over two lines.
WRAPPED_TITLE_MARKDOWN = (
    "<!-- page: 1 -->\nJournal of Applied Tests\nA study of lithium iron\n"
    f"phosphate cathodes\nAbstract\n{ABSTRACT}\n".encode()
)
STAGED_AT = "2026-12-07T00:00:00Z"


def _record(**over: Any) -> DoiAdmission:
    values: dict[str, Any] = {
        "doi": DOI,
        "verified_by": "crossref",
        "oa_status": "gold",
        "title_sha256": TITLE_SHA,
        "abstract_sha256": ABSTRACT_SHA,
    }
    values.update(over)
    return DoiAdmission(**values)


def _store(tmp_path: Path) -> tuple[ContentStore, Database, AuditWriter]:
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    key = provision_key(tmp_path / "keys" / "audit.key", data_dir=directory.root)
    return ContentStore(directory), database, AuditWriter(database, key)


def _publication() -> Publication:
    return Publication(
        publication_id=PUBLICATION,
        doi=DOI,
        inbox_job_id="inbox:run1:1",
        pdf_sha256=None,
        parse_sha256=None,
        markdown_sha256=None,
        jsonld_sha256=None,
        ontology_version=None,
        graph_iri=None,
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state="staged",
        failed_stage=None,
        reason_code=None,
        staged_at=STAGED_AT,
        committed_at=None,
    )


def _paths(admit: Path, out: Path) -> spool.JobPaths:
    return spool.JobPaths(
        parse_job_id=JOB,
        admit=spool.admit_dir(admit, JOB),
        out=spool.out_dir(out, JOB),
    )


def _sidecar(
    pdf_sha: str, *, markdown_sha: str, title: str = TITLE_SHA, abstract: str = ABSTRACT_SHA
) -> Parse:
    return Parse(
        publication_id=PUBLICATION,
        pdf_sha256=pdf_sha,
        parser_version="pymupdf-2.2+m3.1",
        splitter_version="martes.split/1",
        markdown_sha256=markdown_sha,
        page_count=1,
        transcription_applied=[],
        pages=[ParsedPage.model_validate({"page": 1, "class": "digital"})],
        page_offsets=[PageOffset(page=1, byte_offset=0)],
        sections=[],
        sentence_count=1,
        span_count=1,
        title_sha256=title,
        abstract_sha256=abstract,
        spans=[
            ParseSpan(
                span_id="spn_" + "f" * 32,
                page=1,
                section=None,
                origin="text",
                bbox=[0.0, 0.0, 10.0, 10.0],
                sentence_hash="4" * 64,
            )
        ],
    )


def _place_parser(admit: Path, out: Path, pdf_sha: str, *, markdown: bytes = MARKDOWN) -> None:
    """Write the parser's ``ok`` output where S06's worker publishes it."""
    paths = _paths(admit, out)
    paths.out.mkdir(parents=True)
    markdown_sha = hashlib.sha256(markdown).hexdigest()
    spool.write_bytes_atomic(paths.output(spool.MARKDOWN_NAME), markdown)
    sidecar_bytes = _sidecar(pdf_sha, markdown_sha=markdown_sha).model_dump_json().encode()
    spool.write_bytes_atomic(paths.output(spool.SIDECAR_NAME), sidecar_bytes)
    spool.write_status(
        paths,
        ParseJob(
            kind="status",
            parse_job_id=JOB,
            publication_id=PUBLICATION,
            state="ok",
            sidecar_sha256=hashlib.sha256(sidecar_bytes).hexdigest(),
            markdown_sha256=markdown_sha,
            markdown_bytes=len(markdown),
            crop_count=0,
            span_count=1,
            sentence_count=1,
            page_count=1,
            duration_ms=1,
        ),
    )


def _admit(
    tmp_path: Path,
    path: Path | str,
    *,
    record: DoiAdmission | None = None,
    place: bool = True,
    markdown: bytes = MARKDOWN,
) -> tuple[Any, ContentStore, Database, Path, Path]:
    store, database, audit = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    if place:
        _place_parser(admit, out, hashlib.sha256(PDF).hexdigest(), markdown=markdown)
    with run_scope("run1234abcd"):
        outcome = asyncio.run(
            admit_local_pdf(
                str(path),
                job_id=JOB,
                publication_id=PUBLICATION,
                doi=DOI,
                record=_record() if record is None else record,
                store=store,
                admit_root=admit,
                out_root=out,
                audit=audit,
                deadline_s=0.0,
                poll_interval_s=0.0,
            )
        )
    return outcome, store, database, admit, out


def _cas_objects(store: ContentStore) -> list[Path]:
    root = store.root
    if not root.exists():
        return []
    return sorted(p for p in root.rglob("*") if p.is_file())


def _audit_rows(database: Database) -> list[tuple[str, dict[str, Any], str]]:
    return [
        (str(kind), json.loads(str(fields)), str(fields))
        for kind, fields in database.query("SELECT kind, fields_json FROM audit_chain")
    ]


def _gone(admit: Path, out: Path) -> bool:
    paths = _paths(admit, out)
    return not paths.admit.exists() and not paths.out.exists()


# ---- the order's negatives -------------------------------------------------------------------


def test_a_symlink_to_a_valid_pdf_is_refused_not_resolved(tmp_path: Path) -> None:
    store, database, audit = _store(tmp_path)
    target = tmp_path / "real.pdf"
    target.write_bytes(PDF)
    link = tmp_path / "operator.pdf"
    os.symlink(target, link)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()

    with run_scope("run1234abcd"):
        outcome = asyncio.run(
            admit_local_pdf(
                str(link),
                job_id=JOB,
                publication_id=PUBLICATION,
                doi=DOI,
                record=_record(),
                store=store,
                admit_root=admit,
                out_root=out,
                audit=audit,
                deadline_s=0.0,
                poll_interval_s=0.0,
            )
        )

    assert outcome.refused and outcome.reason_code == "path_symlink"
    # F-40: zero content bytes in CAS and the spool.
    assert _cas_objects(store) == []
    assert _gone(admit, out)
    # One audit row, and it carries the reason code and byte length only.
    (row,) = _audit_rows(database)
    assert (row[0], row[1]) == (
        "admission_refused",
        {"byte_length": 0, "reason_code": "path_symlink"},
    )
    assert "operator.pdf" not in row[2] and str(tmp_path) not in row[2]


def test_a_title_abstract_mismatch_is_refused_with_zero_content_bytes(tmp_path: Path) -> None:
    target = tmp_path / "operator.pdf"
    target.write_bytes(PDF)

    outcome, store, database, admit, out = _admit(tmp_path, target, markdown=MISMATCH_MARKDOWN)

    assert outcome.refused and outcome.reason_code == "title_abstract_mismatch"
    assert outcome.byte_length == len(PDF)
    assert _cas_objects(store) == []
    assert _gone(admit, out)
    (row,) = _audit_rows(database)
    assert row[1] == {"byte_length": len(PDF), "reason_code": "title_abstract_mismatch"}


def test_a_tier_zero_byte_identity_admits_without_running_the_parser(tmp_path: Path) -> None:
    target = tmp_path / "operator.pdf"
    target.write_bytes(PDF)

    # No parser output is placed: the byte-identical fast path must admit before the parser.
    outcome, store, _, admit, out = _admit(
        tmp_path,
        target,
        record=_record(pdf_sha256=hashlib.sha256(PDF).hexdigest()),
        place=False,
    )

    assert not outcome.refused and outcome.pdf_sha256 == hashlib.sha256(PDF).hexdigest()
    assert outcome.abstract_state is None  # the abstract tier was never reached
    assert _cas_objects(store) != []
    assert _gone(admit, out)


def test_a_missing_abstract_is_recorded_not_refused(tmp_path: Path) -> None:
    target = tmp_path / "operator.pdf"
    target.write_bytes(PDF)

    outcome, store, _, admit, out = _admit(tmp_path, target, record=_record(abstract_sha256=None))

    assert not outcome.refused
    assert outcome.abstract_state == "absent"
    assert _cas_objects(store) != []
    assert _gone(admit, out)


def test_an_abstract_mismatch_is_recorded_not_refused(tmp_path: Path) -> None:
    target = tmp_path / "operator.pdf"
    target.write_bytes(PDF)

    outcome, store, _, admit, out = _admit(tmp_path, target, markdown=MISMATCH_ABSTRACT_MARKDOWN)

    # Tier 2 is optional: a present-but-different abstract is recorded, never a refusal.
    assert not outcome.refused and outcome.abstract_state == "mismatch"
    assert _cas_objects(store) != []
    assert _gone(admit, out)


def test_a_running_header_above_a_wrapped_title_is_admitted(tmp_path: Path) -> None:
    target = tmp_path / "operator.pdf"
    target.write_bytes(PDF)

    outcome, store, _, admit, out = _admit(tmp_path, target, markdown=WRAPPED_TITLE_MARKDOWN)

    # The title is not assumed to be page 1's first line: the exact canonical window wins.
    assert not outcome.refused and outcome.abstract_state == "matched"
    assert _cas_objects(store) != []
    assert _gone(admit, out)


def test_a_non_pdf_signature_is_refused_with_its_byte_length(tmp_path: Path) -> None:
    target = tmp_path / "operator.pdf"
    target.write_bytes(b"not a pdf at all")

    outcome, store, _, admit, out = _admit(tmp_path, target, place=False)

    assert outcome.reason_code == "pdf_signature_invalid"
    assert outcome.byte_length == len(b"not a pdf at all")
    assert _cas_objects(store) == [] and _gone(admit, out)


def test_a_non_regular_file_is_refused(tmp_path: Path) -> None:
    folder = tmp_path / "operator.pdf"
    folder.mkdir()

    outcome, store, _, admit, out = _admit(tmp_path, folder, place=False)

    assert outcome.reason_code == "path_not_regular"
    assert _cas_objects(store) == [] and _gone(admit, out)


def test_a_file_over_the_cap_is_refused_before_it_is_read(tmp_path: Path) -> None:
    store, database, audit = _store(tmp_path)
    target = tmp_path / "operator.pdf"
    target.write_bytes(PDF + b"0" * 4096)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()

    with run_scope("run1234abcd"):
        outcome = asyncio.run(
            admit_local_pdf(
                str(target),
                job_id=JOB,
                publication_id=PUBLICATION,
                doi=DOI,
                record=_record(),
                store=store,
                admit_root=admit,
                out_root=out,
                audit=audit,
                cap=len(PDF),
                deadline_s=0.0,
                poll_interval_s=0.0,
            )
        )

    assert outcome.reason_code == "pdf_over_cap"
    assert outcome.byte_length == len(PDF) + 4096
    assert _cas_objects(store) == []


def test_a_missing_file_is_refused(tmp_path: Path) -> None:
    outcome, store, _, admit, out = _admit(tmp_path, tmp_path / "absent.pdf", place=False)

    assert outcome.reason_code == "pdf_unreadable"
    assert _cas_objects(store) == [] and _gone(admit, out)


def test_an_unverified_doi_is_refused_before_any_file_access(tmp_path: Path) -> None:
    # The path does not exist: if the order touched it first, the code would be ``pdf_unreadable``
    # instead of the DOI refusal, so this is red exactly when the order is reversed.
    outcome, store, database, _, _ = _admit(
        tmp_path, tmp_path / "absent.pdf", record=_record(verified_by=None), place=False
    )

    assert outcome.reason_code == "doi_not_verified"
    assert _cas_objects(store) == []
    (row,) = _audit_rows(database)
    assert row[1] == {"byte_length": 0, "reason_code": "doi_not_verified"}


def test_an_absent_oa_record_is_refused_before_any_file_access(tmp_path: Path) -> None:
    outcome, store, _, _, _ = _admit(
        tmp_path, tmp_path / "absent.pdf", record=_record(oa_status="closed"), place=False
    )

    assert outcome.reason_code == "oa_record_absent"
    assert _cas_objects(store) == []


def test_a_record_without_title_and_abstract_cannot_complete_the_compare(tmp_path: Path) -> None:
    target = tmp_path / "operator.pdf"
    target.write_bytes(PDF)

    outcome, store, _, admit, out = _admit(
        tmp_path,
        target,
        record=_record(title_sha256=None, abstract_sha256=None),
    )

    assert outcome.reason_code == "doi_record_incomplete"
    assert _cas_objects(store) == [] and _gone(admit, out)


def test_a_parser_failure_is_the_stage_failure(tmp_path: Path) -> None:
    store, database, audit = _store(tmp_path)
    target = tmp_path / "operator.pdf"
    target.write_bytes(PDF)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    paths = _paths(admit, out)
    paths.out.mkdir(parents=True)
    spool.write_status(
        paths,
        ParseJob(
            kind="status",
            parse_job_id=JOB,
            publication_id=PUBLICATION,
            state="failed",
            reason_code="pdf_unreadable",
            sidecar_sha256="0" * 64,
            markdown_sha256="0" * 64,
            markdown_bytes=0,
            crop_count=0,
            span_count=0,
            sentence_count=0,
            page_count=1,
            duration_ms=1,
        ),
    )

    with run_scope("run1234abcd"):
        outcome = asyncio.run(
            admit_local_pdf(
                str(target),
                job_id=JOB,
                publication_id=PUBLICATION,
                doi=DOI,
                record=_record(),
                store=store,
                admit_root=admit,
                out_root=out,
                audit=audit,
                deadline_s=0.0,
                poll_interval_s=0.0,
            )
        )

    assert outcome.reason_code == "pdf_unreadable"
    assert _cas_objects(store) == [] and _gone(admit, out)


def test_a_broken_symlink_is_refused_as_a_symlink_not_as_unreadable(tmp_path: Path) -> None:
    # The target does not exist, so ``O_NOFOLLOW`` alone would raise ``ENOENT`` and the lane would
    # report ``pdf_unreadable``. Only the ``lstat``-without-following limb can see the link, so this
    # is red exactly when that limb is dropped.
    link = tmp_path / "operator.pdf"
    os.symlink(tmp_path / "missing.pdf", link)

    outcome, store, _, admit, out = _admit(tmp_path, link, place=False)

    assert outcome.reason_code == "path_symlink"
    assert _cas_objects(store) == [] and _gone(admit, out)


# ---- the valid path --------------------------------------------------------------------------


def test_the_valid_path_records_the_cas_digest_of_the_descriptors_own_bytes(tmp_path: Path) -> None:
    target = tmp_path / "operator.pdf"
    target.write_bytes(PDF)

    outcome, store, database, admit, out = _admit(tmp_path, target)

    assert not outcome.refused
    assert outcome.pdf_sha256 == hashlib.sha256(PDF).hexdigest()
    assert outcome.byte_length == len(PDF)
    (stored,) = _cas_objects(store)
    assert stored.read_bytes() == PDF
    assert _gone(admit, out)
    # An admitted file writes no refusal row.
    assert _audit_rows(database) == []


def test_the_admission_stage_implements_the_frozen_seam(tmp_path: Path) -> None:
    store, _, _ = _store(tmp_path)

    stage: Stage = AdmissionStage(store=store, path=str(tmp_path / "p.pdf"), record=_record())

    assert isinstance(stage, Stage)


def test_the_stage_row_is_ok_on_a_match_and_failed_with_the_reason_code(tmp_path: Path) -> None:
    store, _, _ = _store(tmp_path)
    target = tmp_path / "operator.pdf"
    target.write_bytes(PDF)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    _place_parser(admit, out, hashlib.sha256(PDF).hexdigest())

    row = asyncio.run(
        AdmissionStage(
            store=store,
            path=str(target),
            record=_record(),
            admit_root=admit,
            out_root=out,
            new_job_id=lambda: JOB,
            deadline_s=0.0,
            poll_interval_s=0.0,
        ).run(_publication())
    )

    assert (row.stage, row.seq, row.state, row.reason_code) == ("admission", 1, "ok", None)
    # A second pass over the same refusal path yields the named failure row.
    _place_parser(admit, out, hashlib.sha256(PDF).hexdigest(), markdown=MISMATCH_MARKDOWN)
    failed = asyncio.run(
        AdmissionStage(
            store=store,
            path=str(target),
            record=_record(),
            admit_root=admit,
            out_root=out,
            new_job_id=lambda: JOB,
            deadline_s=0.0,
            poll_interval_s=0.0,
        ).run(_publication())
    )
    assert (failed.state, failed.reason_code) == ("failed", "title_abstract_mismatch")


# ---- the exit code and the audit shape -------------------------------------------------------


def test_an_admission_refusal_exits_six_through_a_named_error_never_two() -> None:
    error = AdmissionRefused("title_abstract_mismatch", byte_length=42)

    # ``PolicyRefusal`` would give 2; the named error must give the configuration bucket's 6.
    assert exit_code_for(error) == int(ExitCode.CONFIGURATION_ERROR) == 6
    assert exit_code_for(error) != int(ExitCode.POLICY_REFUSAL)
    assert monitoring_class(6) == "operational_alert"
    assert error.reason_code == "title_abstract_mismatch"
    assert "title_abstract_mismatch" not in error.key


def test_the_admission_audit_kind_is_the_closed_pair() -> None:
    spec = PRODUCT_KINDS["admission_refused"]

    assert {name for name, _ in spec.fields} == {"reason_code", "byte_length"}
    with pytest.raises(AuditRowInvalid):
        validate_fields(
            spec, {"reason_code": "path_symlink", "byte_length": 1, "path": "operator.pdf"}
        )
    validate_fields(spec, {"reason_code": "title_abstract_mismatch", "byte_length": 12})


def test_every_admission_reason_code_is_a_closed_snake_case_name() -> None:
    from martes.contracts.parse_job import PARSER_REASON_CODES

    for code in ADMISSION_REASON_CODES:
        assert code.isidentifier() and code == code.lower()
    # The admission-only codes never reuse a parser name (``pdf_unreadable`` is shared by
    # meaning: an unreadable file is the same refusal whichever side finds it).
    own = set(ADMISSION_REASON_CODES) - {"pdf_unreadable"}
    assert own.isdisjoint(PARSER_REASON_CODES)


# ---- the command line ------------------------------------------------------------------------


def test_the_command_advertises_all_five_flags() -> None:
    assert COMMANDS[("ingest",)].options == (
        "--doi",
        "--pdf",
        "--operator-rights-attested",
        "--document-manifest",
        "--document-authored-by",
    )


def test_the_attestation_wording_is_attested_not_verified() -> None:
    assert "attested, not verified" in ingest_command.ATTESTATION_HELP


def test_the_operator_attestation_flag_is_refused_on_the_doi_lane() -> None:
    # An acquisition cannot carry an operator's assertion about bytes it did not supply.
    with pytest.raises(ConfigInvalid) as caught:
        ingest_command.operator_rights_attested(
            ["--doi", DOI, "--operator-rights-attested", "operator-7"]
        )
    assert caught.value.reason_code == "operator_attestation_not_applicable"
    assert caught.value.exit_code == 6


def test_the_operator_attestation_flag_is_accepted_only_with_pdf() -> None:
    arguments = ["--doi", DOI, "--pdf", "papers/secret.pdf", "--operator-rights-attested", "op-7"]
    assert ingest_command.operator_rights_attested(arguments) == "op-7"
    assert ingest_command.pdf_path(arguments) == "papers/secret.pdf"
    assert ingest_command.parse_arguments(arguments) == DOI


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        (["--doi", DOI, "--pdf", "p.pdf", "--operator-rights-attested"], "argument_missing"),
        (["--doi", DOI, "--pdf", "p.pdf", "--operator-rights-attested="], "argument_not_attester"),
        (
            ["--doi", DOI, "--pdf", "p.pdf", "--operator-rights-attested", "--strict"],
            "argument_not_attester",
        ),
        (
            ["--doi", DOI, "--pdf", "p.pdf", "--operator-rights-attested", "x" * 129],
            "argument_not_attester",
        ),
    ],
)
def test_a_bad_attester_is_refused_without_echoing_it(
    arguments: Sequence[str], reason: str
) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        ingest_command.operator_rights_attested(arguments)
    assert caught.value.reason_code == reason
    assert caught.value.exit_code == 6
    assert "x" * 129 not in str(caught.value)


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        (["--doi", DOI, "--pdf", "a.pdf", "--pdf", "b.pdf"], "argument_duplicate"),
        (["--doi", DOI, "--pdf"], "argument_missing"),
        (["--doi", DOI, "--pdf="], "argument_not_path"),
        (["--doi", DOI, "--pdf", "--strict"], "argument_not_path"),
        (["--doi", DOI, "-x"], "argument_not_doi"),
        (["--pdf", "a.pdf"], "argument_missing"),  # the DOI is still required
    ],
)
def test_admission_argument_errors_exit_six_without_echoing_the_path(
    arguments: Sequence[str], reason: str
) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        ingest_command.pdf_path(arguments)

    assert caught.value.reason_code == reason
    assert caught.value.exit_code == 6
    assert "a.pdf" not in str(caught.value)


def test_a_pdf_path_is_never_echoed_by_the_parser() -> None:
    assert ingest_command.pdf_path(["--doi", DOI, "--pdf", "papers/secret.pdf"]) == (
        "papers/secret.pdf"
    )
    # ``parse_arguments`` still returns the DOI alone, so the ``--doi`` lane is unchanged.
    assert ingest_command.parse_arguments(["--doi", DOI, "--pdf", "papers/secret.pdf"]) == DOI


def test_the_admission_summary_fields_validate_as_a_result_record() -> None:
    # The refusal summary is emitted through ``emit_result``; its keys are snake_case scalars.
    # This pins the two the admission lane adds, so a rename fails here rather than on a live run.
    from martes.obs.schema import validate_result_record

    assert (
        validate_result_record(
            {
                "schema": "martes.result/1",
                "ts": "2026-12-07T00:00:00.000Z",
                "component": "martes.cli",
                "command": "ingest",
                "fields": {"pdf_sha256": "a" * 64, "stage": "admission", "byte_length": 10},
            }
        )
        == []
    )


def test_the_command_returns_six_and_names_the_error_for_a_refusal(
    world: Any,
    orch: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from martes.orchestrate.ingest import AdmissionOutcome

    async def refuse(
        doi: str,
        path: str,
        config: Any,
        *,
        run_id: str | None = None,
        record: Any = None,
        operator_rights_attested_by: str | None = None,
    ) -> AdmissionOutcome:
        return AdmissionOutcome(pdf_sha256=None, reason_code="path_symlink", byte_length=0)

    monkeypatch.setattr(ingest_command, "admit_from_config", refuse)
    sources = ConfigSources(
        site_path=world.tmp / "site" / "site.toml",
        scientist_path=world.tmp / "home" / "scientist.toml",
        environ={"MARTES_OLLAMA_URL": f"http://127.0.0.1:{orch.PORT}"},
    )

    code = cli_run(["ingest", "--doi", DOI, "--pdf", "papers/secret.pdf"], sources)

    assert code == 6
    records = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]
    (summary,) = [record for record in records if record.get("command") == "ingest"]
    assert summary["fields"]["exit_code"] == 6
    assert summary["fields"]["error_type"] == "AdmissionRefused"
    # The operator's path is never echoed into the result line or the log.
    assert "secret.pdf" not in json.dumps(summary)


def test_the_attestation_flag_reaches_the_admission(
    world: Any,
    orch: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from martes.orchestrate.ingest import AdmissionOutcome

    seen: dict[str, str | None] = {}

    async def accept(
        doi: str,
        path: str,
        config: Any,
        *,
        run_id: str | None = None,
        record: Any = None,
        operator_rights_attested_by: str | None = None,
    ) -> AdmissionOutcome:
        seen["attested_by"] = operator_rights_attested_by
        return AdmissionOutcome(
            pdf_sha256="a" * 64,
            reason_code=None,
            byte_length=1,
            inbox_job_id="job-" + "a" * 32,
        )

    monkeypatch.setattr(ingest_command, "admit_from_config", accept)

    async def chain(_config: object, inbox_job_id: str, *, doi: str | None) -> int:
        seen["chain_job"] = inbox_job_id
        return 0

    monkeypatch.setattr(ingest_command, "_chain", chain)
    sources = ConfigSources(
        site_path=world.tmp / "site" / "site.toml",
        scientist_path=world.tmp / "home" / "scientist.toml",
        environ={"MARTES_OLLAMA_URL": f"http://127.0.0.1:{orch.PORT}"},
    )

    code = cli_run(
        ["ingest", "--doi", DOI, "--pdf", "p.pdf", "--operator-rights-attested", "op-7"],
        sources,
    )

    assert code == 0
    assert seen["attested_by"] == "op-7"


# ---- the spool roots: the same resolver the document lane uses (FU-M3-113) -------------------


def _fake_ingest_services(world: Any) -> Any:
    """Stand in for ``open_ingest_services``: no provider credential or daemon is needed.

    The DOI ``--pdf`` lane's real builder demands both provider credentials; the defect under
    test is where that lane resolves its spool roots, so the services are the world's own
    database/audit/key and the resolution logic stays the real code.
    """

    @asynccontextmanager
    async def open_services(_config: Any) -> Any:
        yield SimpleNamespace(
            database=world.database,
            audit=world.audit,
            key=world.key,
            acquire=None,
        )

    return open_services


def test_the_doi_pdf_lane_spools_under_the_data_dir_on_bare_host(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # FU-M3-113: on bare_host the parser spool is state the data directory guards, so the DOI
    # ``--pdf`` lane passes <data_dir>/spool/{admit,out} to admission rather than inheriting the
    # container mount. The ``.get`` defaults make the mutation readable: a lane that omits the
    # kwargs supplies the mounted ``/spool`` paths and the equality assertions below go red.
    captured: dict[str, Any] = {}

    async def capture(_path: str, **kwargs: Any) -> AdmissionOutcome:
        captured.update(kwargs)
        return AdmissionOutcome(pdf_sha256=None, reason_code="doi_not_verified", byte_length=0)

    monkeypatch.setattr(orchestrate_ingest, "open_ingest_services", _fake_ingest_services(world))
    monkeypatch.setattr(orchestrate_ingest, "admit_local_pdf", capture)

    outcome = asyncio.run(
        admit_from_config(
            DOI,
            str(world.tmp / "operator.pdf"),
            world.config,
            run_id="runspoolhost",
            record=_record(),
        )
    )

    assert outcome.refused  # the stubbed admission refuses; the path resolution is the subject
    data_dir = world.config.data_dir
    admit_root = captured.get("admit_root", Path("/spool/admit"))
    out_root = captured.get("out_root", Path("/spool/out"))
    assert admit_root == data_dir / "spool" / "admit"
    assert out_root == data_dir / "spool" / "out"
    # The container mount is never the resolved root on bare_host.
    assert admit_root != Path("/spool/admit")
    assert out_root != Path("/spool/out")
    assert admit_root.is_relative_to(data_dir) and out_root.is_relative_to(data_dir)
    for directory in (admit_root, out_root):
        info = os.lstat(directory)
        assert stat.S_ISDIR(info.st_mode)
        assert stat.S_IMODE(info.st_mode) == 0o700


def test_an_unresolvable_spool_root_is_a_typed_refusal_with_no_running_row(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A regular file where the spool directory must be: ``prepare_data_directory`` refuses it as
    # ``DataDirectoryUnsafe`` (a typed state error, exit 6) before the run row is started, so the
    # failure leaves no ``running`` row and raises nothing uncaught.
    (world.config.data_dir / "spool").write_bytes(b"not a directory")
    monkeypatch.setattr(orchestrate_ingest, "open_ingest_services", _fake_ingest_services(world))

    with pytest.raises(DataDirectoryUnsafe) as caught:
        asyncio.run(
            admit_from_config(
                DOI,
                str(world.tmp / "operator.pdf"),
                world.config,
                run_id="runspoolbad",
                record=_record(),
            )
        )

    assert caught.value.reason_code == "data_dir_not_directory"
    # The resolution precedes ``start_run``: the refusal fires before ``ensure_runs`` even creates
    # the ``runs`` table, so the id has no row and nothing is left ``running``.
    tables = {
        row[0]
        for row in world.database.query("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    if "runs" in tables:
        assert (
            world.database.query("SELECT status FROM runs WHERE run_id = ?", ("runspoolbad",)) == []
        )
        assert all(
            status != "running" for (status,) in world.database.query("SELECT status FROM runs")
        )
