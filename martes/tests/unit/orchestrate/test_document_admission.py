"""S64 — the document admission lane: the ten ordered steps and their named refusals.

The lane is exercised against a real ``ContentStore``, a real audit chain and the real parser
spool protocol; the parser's output is placed exactly where the worker publishes it, as
``test_ingest_pdf_admission.py`` does. Every negative asserts the closed reason code, zero
content bytes in CAS and the spool, one ``admission_refused`` audit row carrying only
``(reason_code, byte_length)``, and that neither the manifest path nor the PDF path is echoed.

Order is proved at three boundaries: an invalid manifest wins over a symlinked PDF (step 1
before the file door), an inconsistent id wins over an unread PDF (step 2 before the read), and
a title drift wins over a DOI-shaped body (step 8 before the scan).
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import os
from pathlib import Path
from typing import Any

import pytest

from martes.audit import AuditKey, AuditWriter, provision_key
from martes.contracts._canonical import canonical_digest
from martes.contracts.inbox_job import document_id_for_sha256
from martes.contracts.parse import PageOffset, Parse, ParsedPage, ParseSpan
from martes.contracts.parse_job import ParseJob
from martes.evidence.cas import ContentStore
from martes.graph.iri import publication_id_for_document
from martes.obs import run_scope
from martes.orchestrate.ingest import (
    ADMISSION_REASON_CODES,
    DocumentServices,
    _read_operator_bytes,
    admit_document,
    open_document_services,
)
from martes.parse import protocol as spool
from martes.state import (
    Database,
    RunStart,
    ensure_inbox_schema,
    ensure_runs,
    prepare_data_directory,
    read_inbox_job,
    start_run,
)

PDF = b"%PDF-1.7 an operator-authored synthetic document"
PDF_SHA = hashlib.sha256(PDF).hexdigest()
DOCUMENT_ID = document_id_for_sha256(PDF_SHA)
PUBLICATION = publication_id_for_document(DOCUMENT_ID)
JOB = "job_" + "b" * 32
RUN = "run1234abcd"
AUTHOR = "operator-7"

TITLE = "A synthetic study of lithium iron phosphate cathodes"
ABSTRACT = "We measure a band gap and report a capacity retention"


def _digest(text: str) -> str:
    value = canonical_digest(text)
    assert value is not None  # a non-empty title/abstract always canonicalises to one
    return value


TITLE_SHA = _digest(TITLE)
ABSTRACT_SHA = _digest(ABSTRACT)
MARKDOWN = f"<!-- page: 1 -->\n{TITLE}\nAbstract\n{ABSTRACT}\n".encode()
# Title and abstract both match; the DOI-shaped value sits past ``References``, outside the
# abstract the canonical compare reads, so the scan is the step that can refuse it.
MARKDOWN_DOI = (
    f"<!-- page: 1 -->\n{TITLE}\nAbstract\n{ABSTRACT}\nReferences\n10.1234/abc.def\n".encode()
)
TITLE_DRIFT = f"<!-- page: 1 -->\nA different paper entirely\nAbstract\n{ABSTRACT}\n".encode()
ABSTRACT_DRIFT = (
    f"<!-- page: 1 -->\n{TITLE}\nAbstract\nA different abstract with unrelated words\n".encode()
)
# A body that both drifts the title and carries a DOI shape: step 8 must win over step 9.
TITLE_DRIFT_AND_DOI = (
    f"<!-- page: 1 -->\nA different paper entirely\nAbstract\n{ABSTRACT}\nReferences\n"
    "10.1234/abc.def\n".encode()
)
STAGED_AT = "2026-12-09T00:00:00.000Z"


# ---- fixtures --------------------------------------------------------------------------------


def _store(tmp_path: Path) -> tuple[ContentStore, Database, AuditWriter, AuditKey]:
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    key = provision_key(tmp_path / "keys" / "audit.key", data_dir=directory.root)
    return ContentStore(directory), database, AuditWriter(database, key), key


def _start_run(database: Database, key: AuditKey) -> None:
    ensure_runs(database)
    ensure_inbox_schema(database)
    start_run(
        database,
        RunStart(
            run_id=RUN,
            mode="ingest",
            started_at=STAGED_AT,
            request_byte_length=1,
            request_keyed_hash=key.keyed_hash(b"1"),
            key_id=key.key_id,
        ),
    )


def _manifest(**over: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "schema": "martes.document-origin/1",
        "kind": "synthetic",
        "document_id": DOCUMENT_ID,
        "pdf_sha256": PDF_SHA,
        "title_sha256": TITLE_SHA,
        "abstract_sha256": ABSTRACT_SHA,
    }
    values.update(over)
    return values


def _write_manifest(tmp_path: Path, document: Any, *, name: str = "origin.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _paths(admit: Path, out: Path) -> spool.JobPaths:
    return spool.JobPaths(
        parse_job_id=JOB,
        admit=spool.admit_dir(admit, JOB),
        out=spool.out_dir(out, JOB),
    )


def _sidecar(pdf_sha: str, *, markdown_sha: str) -> Parse:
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
        title_sha256=TITLE_SHA,
        abstract_sha256=ABSTRACT_SHA,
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


def _place_parser(admit: Path, out: Path, *, markdown: bytes = MARKDOWN) -> None:
    """Write the parser's ``ok`` output where the worker publishes it."""
    paths = _paths(admit, out)
    paths.out.mkdir(parents=True)
    markdown_sha = hashlib.sha256(markdown).hexdigest()
    spool.write_bytes_atomic(paths.output(spool.MARKDOWN_NAME), markdown)
    sidecar_bytes = _sidecar(PDF_SHA, markdown_sha=markdown_sha).model_dump_json().encode()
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
    manifest_path: Path | str,
    *,
    markdown: bytes = MARKDOWN,
    place: bool = True,
    authored_by: str = AUTHOR,
) -> tuple[Any, ContentStore, Database, AuditWriter, Path, Path]:
    store, database, audit, key = _store(tmp_path)
    _start_run(database, key)
    admit, out = tmp_path / "admit", tmp_path / "out"
    admit.mkdir()
    if place:
        _place_parser(admit, out, markdown=markdown)
    with run_scope(RUN):
        outcome = asyncio.run(
            admit_document(
                str(path),
                str(manifest_path),
                authored_by,
                run_id=RUN,
                database=database,
                store=store,
                audit=audit,
                parse_job_id=JOB,
                admit_root=admit,
                out_root=out,
                deadline_s=0.0,
                poll_interval_s=0.0,
            )
        )
    return outcome, store, database, audit, admit, out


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


def _assert_refused(
    result: tuple[Any, ContentStore, Database, AuditWriter, Path, Path],
    code: str,
    *,
    paths: tuple[Path | str, ...] = (),
    byte_length: int | None = None,
) -> Any:
    outcome, store, database, audit, admit, out = result
    assert outcome.refused and outcome.reason_code == code
    assert outcome.pdf_sha256 is None
    assert _cas_objects(store) == []
    assert _gone(admit, out)
    rows = _audit_rows(database)
    assert [kind for kind, _, _ in rows] == ["admission_refused"]
    fields, serialized = rows[0][1], rows[0][2]
    assert set(fields) == {"reason_code", "byte_length"}
    assert fields["reason_code"] == code
    if byte_length is not None:
        assert fields["byte_length"] == byte_length
    for path in paths:
        assert str(path) not in serialized
        assert str(path) not in repr(outcome)
    return outcome


# ---- the success path -----------------------------------------------------------------------


def test_the_ten_steps_admit_one_document_and_write_its_row(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    manifest_path = _write_manifest(tmp_path, _manifest())

    outcome, store, database, _audit, admit, out = _admit(tmp_path, pdf, manifest_path)

    assert not outcome.refused and outcome.pdf_sha256 == PDF_SHA
    assert outcome.byte_length == len(PDF)
    assert outcome.inbox_job_id is not None
    assert [p.name for p in _cas_objects(store)] == [PDF_SHA]
    job = read_inbox_job(database, outcome.inbox_job_id)
    assert job is not None
    # The four-field origin, and the five DOI-only columns null.
    assert job.doi is None
    assert job.doi_verified_by is None
    assert job.resolver is None
    assert job.oa_status is None
    assert job.license is None
    assert job.oa_location is None
    assert job.document_origin is not None
    assert job.document_origin.kind == "synthetic"
    assert job.document_origin.document_id == DOCUMENT_ID
    assert job.document_origin.statement == "synthetic-document-v1"
    assert job.document_origin.authored_by == AUTHOR
    assert job.digest_source == "operator_local"
    # No attestation on a document admission.
    assert job.operator_rights_attested is None
    assert job.operator_rights_attested_by is None
    assert job.operator_rights_attested_at is None
    assert job.operator_rights_statement is None
    assert job.sha256 == PDF_SHA and job.byte_length == len(PDF)
    # F-40: no content bytes left in the spool.
    assert _gone(admit, out)


# ---- order: the earlier step owns the refusal ------------------------------------------------


def test_an_invalid_manifest_wins_over_a_symlinked_pdf(tmp_path: Path) -> None:
    target = tmp_path / "real.pdf"
    target.write_bytes(PDF)
    link = tmp_path / "operator.pdf"
    os.symlink(target, link)
    manifest_path = _write_manifest(tmp_path, _manifest(extra="not a manifest key"))

    result = _admit(tmp_path, link, manifest_path, place=False)
    _assert_refused(
        result, "document_origin_manifest_invalid", paths=(manifest_path, link), byte_length=0
    )


def test_an_inconsistent_id_wins_over_the_file(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    # A well-shaped id that is not the derivation of the declared digest.
    manifest_path = _write_manifest(tmp_path, _manifest(document_id="doc_" + "0" * 32))

    result = _admit(tmp_path, pdf, manifest_path, place=False)
    _assert_refused(result, "document_origin_mismatch", paths=(manifest_path, pdf), byte_length=0)


def test_a_changed_manifest_digest_is_a_mismatch(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    other_sha = "1" * 64
    manifest_path = _write_manifest(
        tmp_path,
        _manifest(pdf_sha256=other_sha, document_id=document_id_for_sha256(other_sha)),
    )

    result = _admit(tmp_path, pdf, manifest_path, place=False)
    _assert_refused(
        result, "document_origin_mismatch", paths=(manifest_path, pdf), byte_length=len(PDF)
    )


def test_one_changed_pdf_byte_is_a_mismatch(tmp_path: Path) -> None:
    mutated = PDF[:-1] + bytes([PDF[-1] ^ 0x01])
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(mutated)
    manifest_path = _write_manifest(tmp_path, _manifest())

    result = _admit(tmp_path, pdf, manifest_path, place=False)
    _assert_refused(
        result, "document_origin_mismatch", paths=(manifest_path, pdf), byte_length=len(mutated)
    )


def test_a_title_drift_wins_over_the_doi_scan(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    manifest_path = _write_manifest(tmp_path, _manifest())

    result = _admit(tmp_path, pdf, manifest_path, markdown=TITLE_DRIFT_AND_DOI)
    _assert_refused(result, "document_title_mismatch", paths=(manifest_path, pdf))


# ---- the remaining named refusals -----------------------------------------------------------


def test_a_title_drift_is_the_title_code(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    manifest_path = _write_manifest(tmp_path, _manifest())

    result = _admit(tmp_path, pdf, manifest_path, markdown=TITLE_DRIFT)
    _assert_refused(result, "document_title_mismatch", paths=(manifest_path, pdf))


def test_an_abstract_drift_is_the_abstract_code(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    manifest_path = _write_manifest(tmp_path, _manifest())

    result = _admit(tmp_path, pdf, manifest_path, markdown=ABSTRACT_DRIFT)
    _assert_refused(result, "document_abstract_mismatch", paths=(manifest_path, pdf))


def test_a_doi_shaped_value_in_the_text_is_refused(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    manifest_path = _write_manifest(tmp_path, _manifest())

    result = _admit(tmp_path, pdf, manifest_path, markdown=MARKDOWN_DOI)
    _assert_refused(result, "document_text_has_doi_shaped_value", paths=(manifest_path, pdf))


def test_a_symlink_manifest_is_unreadable(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    real = _write_manifest(tmp_path, _manifest(), name="real-origin.json")
    link = tmp_path / "origin-link.json"
    os.symlink(real, link)

    result = _admit(tmp_path, pdf, link, place=False)
    _assert_refused(result, "document_origin_manifest_unreadable", paths=(link, pdf))


def test_an_oversize_manifest_is_unreadable(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    manifest_path = tmp_path / "origin.json"
    manifest_path.write_bytes(b"{" + b" " * (64 * 1024) + b"}")

    result = _admit(tmp_path, pdf, manifest_path, place=False)
    _assert_refused(result, "document_origin_manifest_unreadable", paths=(manifest_path, pdf))


def test_an_absent_manifest_is_unreadable(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    manifest_path = tmp_path / "does-not-exist.json"

    result = _admit(tmp_path, pdf, manifest_path, place=False)
    _assert_refused(result, "document_origin_manifest_unreadable", paths=(manifest_path, pdf))


@pytest.mark.parametrize(
    ("name", "document"),
    [
        ("wrong schema", {"schema": "martes.document-origin/2"}),
        ("bad document id", {"document_id": "doc_" + "Z" * 32}),
        ("short document id", {"document_id": "doc_" + "0" * 31}),
        ("extra key", {"statement": "synthetic-document-v1"}),
        ("non-synthetic kind", {"kind": "licensed"}),
        ("missing title digest", {"title_sha256": None}),
    ],
)
def test_a_bad_manifest_schema_is_invalid(
    tmp_path: Path, name: str, document: dict[str, Any]
) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    manifest_path = _write_manifest(tmp_path, _manifest(**document))

    result = _admit(tmp_path, pdf, manifest_path, place=False)
    _assert_refused(result, "document_origin_manifest_invalid", paths=(manifest_path, pdf))


def test_malformed_json_is_invalid(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    manifest_path = tmp_path / "origin.json"
    manifest_path.write_bytes(b"not json at all")

    result = _admit(tmp_path, pdf, manifest_path, place=False)
    _assert_refused(result, "document_origin_manifest_invalid", paths=(manifest_path, pdf))


def test_a_missing_title_on_the_page_is_a_title_mismatch(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    manifest_path = _write_manifest(tmp_path, _manifest())

    result = _admit(tmp_path, pdf, manifest_path, markdown=b"<!-- page: 1 -->\n")
    _assert_refused(result, "document_title_mismatch", paths=(manifest_path, pdf))


# ---- the row, the code set, and the composition ---------------------------------------------


def test_the_reason_codes_are_widened_with_the_documents_six() -> None:
    documents = {
        "document_origin_manifest_unreadable",
        "document_origin_manifest_invalid",
        "document_origin_mismatch",
        "document_title_mismatch",
        "document_abstract_mismatch",
        "document_text_has_doi_shaped_value",
    }
    assert documents.issubset(set(ADMISSION_REASON_CODES))
    # The DOI lane's nine codes are unchanged.
    assert {
        "doi_not_verified",
        "oa_record_absent",
        "doi_record_incomplete",
        "path_symlink",
        "path_not_regular",
        "pdf_unreadable",
        "pdf_over_cap",
        "pdf_signature_invalid",
        "title_abstract_mismatch",
    }.issubset(set(ADMISSION_REASON_CODES))
    assert len(ADMISSION_REASON_CODES) == 15


def test_the_document_lane_writes_only_the_existing_audit_kind(tmp_path: Path) -> None:
    pdf = tmp_path / "operator.pdf"
    pdf.write_bytes(PDF)
    manifest_path = _write_manifest(tmp_path, _manifest())

    outcome, store, database, _audit, _admit_root, _out = _admit(tmp_path, pdf, manifest_path)

    assert not outcome.refused
    # A successful admission writes no audit row, and a refusal would write ``admission_refused``;
    # no new event name is introduced (the closed kind keeps its two fields).
    assert _audit_rows(database) == []


def test_open_document_services_builds_no_resolver_and_reads_no_provider_credential() -> None:
    source = inspect.getsource(open_document_services)
    for forbidden in (
        "build_acquisition",
        "contact_address",
        "_credential",
        "CrossrefClient",
        "OpenAlexClient",
        "UnpaywallClient",
        "ArxivClient",
        "effective_egress_policy",
    ):
        assert forbidden not in source
    assert set(DocumentServices.__dataclass_fields__) == {"database", "audit", "key", "store"}


def test_open_document_services_opens_with_no_provider_credential(world: Any) -> None:
    """The world's config carries no ``MARTES_CONTACT_ADDRESS``/``MARTES_OPENALEX_KEY``.

    ``open_ingest_services`` would refuse this config at ``contact_address``; this builder must
    succeed, which is what proves the document lane reads no provider credential.
    """

    async def _open() -> None:
        async with open_document_services(world.config) as services:
            assert isinstance(services.store, ContentStore)
            assert services.database is not None and services.audit is not None

    asyncio.run(_open())


def test_the_shared_file_order_is_the_doi_lanes(tmp_path: Path) -> None:
    path = tmp_path / "absent.pdf"
    assert _read_operator_bytes(str(path), cap=10) == (None, "pdf_unreadable", 0)

    target = tmp_path / "real.pdf"
    target.write_bytes(b"%PDF-1.7")
    link = tmp_path / "link.pdf"
    os.symlink(target, link)
    assert _read_operator_bytes(str(link), cap=10) == (None, "path_symlink", 0)

    directory = tmp_path / "dir"
    directory.mkdir()
    assert _read_operator_bytes(str(directory), cap=10) == (None, "path_not_regular", 0)

    over = tmp_path / "over.pdf"
    over.write_bytes(b"x" * 11)
    assert _read_operator_bytes(str(over), cap=10) == (None, "pdf_over_cap", 11)

    blob, refusal, length = _read_operator_bytes(str(target), cap=10)
    assert blob == b"%PDF-1.7" and refusal is None and length == 0
