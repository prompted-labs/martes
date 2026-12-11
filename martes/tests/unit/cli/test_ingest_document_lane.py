"""``martes ingest --pdf P --document-manifest M --document-authored-by A``: the document lane.

S64 built the ten-step admission lane; this file covers the **CLI** half of the lane:
the DOI-less presence rule, the two document flags (the manifest requires its author), the
dispatch to the document wrapper, the ten-code closed set (F70), and the document lane's summary
record — whose key set drops ``doi`` rather than writing it null.

The refusal tests that run the real ``admit_document_from_config`` stop at the manifest read or
the ``document_id`` derivation, **before** any access to the PDF or the parser spool, so no
``/spool`` write and no parser process is involved. ``admit_document`` is stubbed only where the
lane body would need the spool to succeed; that stub is the wrapper's own coverage, not the
lane's (S64's ``test_document_admission.py`` tests the lane) and is labelled where it is used.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from martes.cli import ingest as ingest_command
from martes.cli import run as cli_run
from martes.config import ConfigInvalid, ConfigSources
from martes.contracts.inbox_job import document_id_for_sha256
from martes.orchestrate import ingest as orchestrate_ingest
from martes.orchestrate.ingest import ADMISSION_REASON_CODES, AdmissionOutcome

PDF = b"%PDF-1.7 synthetic document bytes"
PDF_SHA = hashlib.sha256(PDF).hexdigest()
TITLE_SHA = "1" * 64
ABSTRACT_SHA = "2" * 64
DOI = "10.1234/abc.def"
JOB_ID = "job-" + "a" * 32

# The ten-code closed set, one spelling per condition.
TEN_CODES = (
    "argument_missing",
    "document_manifest_with_doi",
    "document_authored_by_not_applicable",
    "operator_attestation_not_applicable",
    "document_origin_manifest_unreadable",
    "document_origin_manifest_invalid",
    "document_origin_mismatch",
    "document_title_mismatch",
    "document_abstract_mismatch",
    "document_text_has_doi_shaped_value",
)


def _manifest(**over: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "schema": "martes.document-origin/1",
        "kind": "synthetic",
        "document_id": document_id_for_sha256(PDF_SHA),
        "pdf_sha256": PDF_SHA,
        "title_sha256": TITLE_SHA,
        "abstract_sha256": ABSTRACT_SHA,
    }
    values.update(over)
    return values


def _write_manifest(tmp_path: Path, **over: Any) -> Path:
    path = tmp_path / "document_origin.json"
    path.write_text(json.dumps(_manifest(**over)), encoding="utf-8")
    return path


def _sources(world: Any, orch: Any) -> ConfigSources:
    return ConfigSources(
        site_path=world.tmp / "site" / "site.toml",
        scientist_path=world.tmp / "home" / "scientist.toml",
        environ={"MARTES_OLLAMA_URL": f"http://127.0.0.1:{orch.PORT}"},
    )


def _spool_sources(world: Any, orch: Any, *, profile: str = "bare_host") -> ConfigSources:
    """The sources for one profile: rewrite the site layer, then match its endpoint host."""
    world.configured(profile=profile)
    host = "host.docker.internal" if profile == "container" else "127.0.0.1"
    return ConfigSources(
        site_path=world.tmp / "site" / "site.toml",
        scientist_path=world.tmp / "home" / "scientist.toml",
        environ={"MARTES_OLLAMA_URL": f"http://{host}:{orch.PORT}"},
    )


def _stub_chain(monkeypatch: pytest.MonkeyPatch) -> dict[str, str | None]:
    """Stand in for the paid chain: these tests exercise the admission lane, not the pipeline."""
    seen: dict[str, str | None] = {}

    async def chain(_config: object, inbox_job_id: str, *, doi: str | None) -> int:
        seen.update(job=inbox_job_id, doi=doi)
        return 0

    monkeypatch.setattr(ingest_command, "_chain", chain)
    return seen


def _document_arguments(pdf: str, manifest: str, author: str = "operator-7") -> list[str]:
    return [
        "--pdf",
        pdf,
        "--document-manifest",
        manifest,
        "--document-authored-by",
        author,
    ]


def _record(capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    records: list[dict[str, Any]] = [
        json.loads(line) for line in capsys.readouterr().out.splitlines() if line
    ]
    matches = [record for record in records if record.get("command") == "ingest"]
    assert len(matches) == 1
    return matches[0]


# ---- F70: the closed set reads ten -----------------------------------------------------------


def test_the_document_reason_codes_are_the_closed_ten() -> None:
    codes = ingest_command.DOCUMENT_REASON_CODES

    assert codes == TEN_CODES
    assert len(codes) == 10
    assert len(set(codes)) == 10
    for code in codes:
        assert code.isidentifier() and code == code.lower()


def test_the_six_lane_codes_are_the_widened_lane_set() -> None:
    # The four content codes and the two manifest codes are S64's; the CLI must not invent a
    # seventh spelling of any of them.
    lane_codes = {
        "document_origin_manifest_unreadable",
        "document_origin_manifest_invalid",
        "document_origin_mismatch",
        "document_title_mismatch",
        "document_abstract_mismatch",
        "document_text_has_doi_shaped_value",
    }
    assert lane_codes <= set(ADMISSION_REASON_CODES)
    assert lane_codes <= set(ingest_command.DOCUMENT_REASON_CODES)


# ---- the DOI-less presence rule --------------------------------------------------------------


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        ([], "argument_missing"),
        (["--pdf", "p.pdf"], "argument_missing"),
        (["--document-manifest", "m.json"], "argument_missing"),
        (["--document-manifest", "m.json", "--pdf", "p.pdf"], "argument_missing"),
        (["--document-manifest"], "argument_missing"),
        (
            ["--document-manifest=", "--pdf", "p.pdf", "--document-authored-by", "a"],
            "argument_missing",
        ),
        (
            ["--document-manifest", "m.json", "--pdf", "p.pdf", "--document-authored-by="],
            "argument_missing",
        ),
        (
            ["--document-manifest", "m.json", "--pdf", "p.pdf", "--document-authored-by", "  "],
            "argument_missing",
        ),
        (
            [
                "--document-manifest",
                "m.json",
                "--pdf",
                "p.pdf",
                "--document-authored-by",
                "a" * 200,
            ],
            "argument_missing",
        ),
        (
            [
                "--document-manifest",
                "m.json",
                "--pdf",
                "p.pdf",
                "--document-authored-by",
                "a",
                "--doi",
                DOI,
            ],
            "document_manifest_with_doi",
        ),
        (
            ["--document-manifest", "m.json", "--pdf", "p.pdf", "--document-authored-by", "a", DOI],
            "document_manifest_with_doi",
        ),
        (["--pdf", "p.pdf", "--document-authored-by", "a"], "document_authored_by_not_applicable"),
        (
            ["--doi", DOI, "--pdf", "p.pdf", "--document-authored-by", "a"],
            "document_authored_by_not_applicable",
        ),
        (
            [
                "--document-manifest",
                "m.json",
                "--pdf",
                "p.pdf",
                "--document-authored-by",
                "a",
                "--operator-rights-attested",
                "op",
            ],
            "operator_attestation_not_applicable",
        ),
    ],
)
def test_the_presence_rule_refuses_with_its_own_code(arguments: Sequence[str], reason: str) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        ingest_command.document_request(arguments)

    assert caught.value.reason_code == reason
    assert caught.value.exit_code == 6
    # No argument byte string is echoed by the parser.
    assert "p.pdf" not in str(caught.value)
    assert "m.json" not in str(caught.value)


def test_a_document_request_is_the_manifest_and_author() -> None:
    arguments = _document_arguments("p.pdf", "m.json")

    assert ingest_command.document_request(arguments) == ("m.json", "operator-7")
    assert ingest_command.pdf_path(arguments) == "p.pdf"
    # The document lane carries no DOI: the DOI accessors report ``None`` rather than raising.
    assert ingest_command.parse_arguments(arguments) is None
    assert ingest_command.operator_rights_attested(arguments) is None


def test_the_doi_lanes_are_unchanged() -> None:
    # F-42 is not weakened: a DOI line still parses to its DOI and carries no document request.
    arguments = ["--doi", DOI, "--pdf", "p.pdf", "--operator-rights-attested", "op-7"]

    assert ingest_command.document_request(arguments) is None
    assert ingest_command.parse_arguments(arguments) == DOI
    assert ingest_command.pdf_path(arguments) == "p.pdf"
    assert ingest_command.operator_rights_attested(arguments) == "op-7"


# ---- dispatch --------------------------------------------------------------------------------


def test_a_document_invocation_dispatches_to_the_document_wrapper(
    world: Any,
    orch: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, str] = {}

    async def fake_document(
        path: str,
        manifest_path: str,
        authored_by: str,
        config: Any,
        *,
        run_id: str | None = None,
    ) -> AdmissionOutcome:
        seen.update(path=path, manifest=manifest_path, authored_by=authored_by)
        return AdmissionOutcome(
            pdf_sha256=PDF_SHA, reason_code=None, byte_length=len(PDF), inbox_job_id=JOB_ID
        )

    async def never(*_args: object, **_kwargs: object) -> Any:
        raise AssertionError("a DOI lane was reached")

    monkeypatch.setattr(ingest_command, "admit_document_from_config", fake_document)
    monkeypatch.setattr(ingest_command, "admit_from_config", never)
    _stub_chain(monkeypatch)
    monkeypatch.setattr(ingest_command, "ingest_from_config", never)

    code = cli_run(
        ["ingest", *_document_arguments("p.pdf", "m.json", "operator-7")], _sources(world, orch)
    )

    assert code == 0
    assert seen == {"path": "p.pdf", "manifest": "m.json", "authored_by": "operator-7"}


def test_a_doi_invocation_never_reaches_the_document_wrapper(
    world: Any,
    orch: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def never_document(*_args: object, **_kwargs: object) -> Any:
        raise AssertionError("the document wrapper was reached on a DOI lane")

    async def refuse(
        doi: str,
        path: str,
        config: Any,
        *,
        run_id: str | None = None,
        operator_rights_attested_by: str | None = None,
    ) -> AdmissionOutcome:
        return AdmissionOutcome(pdf_sha256=None, reason_code="path_symlink", byte_length=0)

    monkeypatch.setattr(ingest_command, "admit_document_from_config", never_document)
    monkeypatch.setattr(ingest_command, "admit_from_config", refuse)

    code = cli_run(["ingest", "--doi", DOI, "--pdf", "p.pdf"], _sources(world, orch))

    assert code == 6


# ---- the real wrapper, end to end (refusals need no parser) ----------------------------------


def test_the_document_wrapper_refuses_an_unreadable_manifest(
    world: Any,
    orch: Any,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The real ``admit_document_from_config`` runs: one run row, one failed finish, exit 6.
    missing_manifest = world.tmp / "absent-manifest.json"
    code = cli_run(
        ["ingest", *_document_arguments(str(world.tmp / "operator.pdf"), str(missing_manifest))],
        _sources(world, orch),
    )

    assert code == 6
    record = _record(capsys)
    fields = record["fields"]
    assert fields["reason_code"] == "document_origin_manifest_unreadable"
    assert fields["error_type"] == "AdmissionRefused"
    assert fields["exit_code"] == 6
    # Neither path reaches the result line.
    assert "operator.pdf" not in json.dumps(record)
    assert "absent-manifest.json" not in json.dumps(record)
    # The wrapper's run-row bookkeeping ran: one failed run at exit 6.
    rows = [
        (status, exit_code)
        for status, exit_code in world.database.query("SELECT status, exit_code FROM runs")
    ]
    assert ("failed", 6) in rows


def test_the_document_wrapper_refuses_an_invalid_manifest(
    world: Any,
    orch: Any,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    code = cli_run(
        ["ingest", *_document_arguments(str(tmp_path / "operator.pdf"), str(bad))],
        _sources(world, orch),
    )

    assert code == 6
    assert _record(capsys)["fields"]["reason_code"] == "document_origin_manifest_invalid"


def test_the_document_wrapper_refuses_a_mismatched_document_id(
    world: Any,
    orch: Any,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    # A shape-valid manifest whose id is not the derivation from its own digest: step 2 refuses
    # before the PDF is read, so a nonexistent PDF path is enough.
    manifest = _write_manifest(tmp_path, document_id="doc_" + "0" * 32)
    code = cli_run(
        ["ingest", *_document_arguments(str(tmp_path / "operator.pdf"), str(manifest))],
        _sources(world, orch),
    )

    assert code == 6
    assert _record(capsys)["fields"]["reason_code"] == "document_origin_mismatch"


# ---- the summary record: ``doi`` dropped, not null -------------------------------------------


def test_the_document_summary_drops_doi_and_names_its_origin(
    world: Any,
    orch: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The lane body is stubbed for the success path only: ``admit_document`` would need the
    # parser spool to admit, which a unit test cannot pre-place (the job id is minted inside the
    # wrapper). This covers the wrapper's success bookkeeping and the CLI summary; the lane
    # itself is S64's ``test_document_admission.py``.
    fields = ingest_command._document_summary(
        AdmissionOutcome(pdf_sha256=PDF_SHA, reason_code=None, byte_length=len(PDF)), PDF_SHA
    )
    assert set(fields) == {
        "record",
        "status",
        "exit_code",
        "monitoring_class",
        "origin",
        "document_id",
        "stage",
        "pdf_sha256",
        "byte_length",
    }
    assert "doi" not in fields  # dropped, not null
    assert fields["origin"] == "document"
    assert fields["document_id"] == document_id_for_sha256(PDF_SHA)
    assert fields["stage"] == "admission"
    assert fields["pdf_sha256"] == PDF_SHA
    assert fields["byte_length"] == len(PDF)
    assert fields["status"] == "complete" and fields["exit_code"] == 0


# ---- the spool roots: the container mount, or state under the data directory -----------------


def test_the_document_lane_spools_under_the_data_dir_on_bare_host(
    world: Any,
    orch: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # D-ADMIT-1: on bare_host the parser spool is state the data directory guards, so the wrapper
    # passes <data_dir>/spool/{admit,out} explicitly rather than inheriting the container mount.
    captured: dict[str, Any] = {}

    async def capture(
        path: str,
        manifest_path: str,
        authored_by: str,
        **kwargs: Any,
    ) -> AdmissionOutcome:
        captured.update(kwargs)
        return AdmissionOutcome(
            pdf_sha256=PDF_SHA, reason_code=None, byte_length=len(PDF), inbox_job_id=JOB_ID
        )

    monkeypatch.setattr(orchestrate_ingest, "admit_document", capture)
    _stub_chain(monkeypatch)

    code = cli_run(["ingest", *_document_arguments("p.pdf", "m.json")], _spool_sources(world, orch))

    assert code == 0
    data_dir = world.config.data_dir
    # ``.get`` with the protocol default makes the mutation readable: a wrapper that omits the
    # kwargs supplies the container mount, which is what the failing assertion shows.
    assert captured.get("admit_root", Path("/spool/admit")) == data_dir / "spool" / "admit"
    assert captured.get("out_root", Path("/spool/out")) == data_dir / "spool" / "out"
    for directory in (data_dir / "spool" / "admit", data_dir / "spool" / "out"):
        status = os.lstat(directory)
        assert stat.S_ISDIR(status.st_mode)
        assert stat.S_IMODE(status.st_mode) == 0o700


def test_the_document_lane_keeps_the_container_spool(
    world: Any,
    orch: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # D-ADMIT-1: the container contract is unchanged — the mounted /spool paths, never a write.
    captured: dict[str, Any] = {}

    async def capture(
        path: str,
        manifest_path: str,
        authored_by: str,
        **kwargs: Any,
    ) -> AdmissionOutcome:
        captured.update(kwargs)
        return AdmissionOutcome(
            pdf_sha256=PDF_SHA, reason_code=None, byte_length=len(PDF), inbox_job_id=JOB_ID
        )

    monkeypatch.setattr(orchestrate_ingest, "admit_document", capture)
    _stub_chain(monkeypatch)

    sources = _spool_sources(world, orch, profile="container")
    code = cli_run(["ingest", *_document_arguments("p.pdf", "m.json")], sources)

    assert code == 0
    assert captured["admit_root"] == Path("/spool/admit")
    assert captured["out_root"] == Path("/spool/out")
