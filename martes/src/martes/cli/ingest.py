"""``martes ingest``: the acquisition, local-PDF and document admission lanes.

Three lanes share one command.

* The ``--doi`` lane (design C-25) verifies and acquires a DOI.
* The ``--pdf`` lane (design C-09, §B.6.4) admits an operator's local copy under C-09's
  descriptor order, refusing with **exit 6** and zero content bytes.
* The **document lane** (``--pdf`` + ``--document-manifest`` + ``--document-authored-by``)
  admits a pre-registered synthetic document through S64's ten-step lane. It carries **no DOI**
  at all: the manifest names the document and ``--document-authored-by`` attributes it.

The command line is parsed **before** the configuration is loaded, and nothing it carries is a
configuration layer.

**The DOI boundary (the DOI lanes, unchanged).** Every non-flag argv token must match the
DOI shape (``^10\\.\\d{4,9}/\\S+$`` after normalisation), and the ``--doi`` flag's value must too.
Every other byte string is refused with **exit 6 before any request**; the refusal names the
setting and a closed reason code, never the argument. A bare DOI token is accepted as the DOI
(the flag is the documented form; a DOI-shaped token is the same value). Exactly one DOI per
invocation: the flag and a token together are a duplicate. **The document lane is not a
relaxation of this rule** — it has no non-flag tokens and no DOI, so the token rule is vacuously
satisfied rather than weakened.

**The document lane's presence rule.** A DOI-less invocation is accepted **only** when ``--pdf``
and ``--document-manifest`` are present together with a non-empty ``--document-authored-by``.
``--pdf`` alone, ``--document-manifest`` alone and no arguments are ``argument_missing``; a
manifest beside a DOI (flagged or positional) is ``document_manifest_with_doi``; an author
without the manifest is ``document_authored_by_not_applicable``; the operator-rights attestation
is refused on this lane as ``operator_attestation_not_applicable``. The document lane's closed
set is ``DOCUMENT_REASON_CODES`` — ten codes, pinned here and asserted by one test.

``--operator-rights-attested <declared-id>`` is the one operator assertion the ``--pdf`` **DOI**
lane accepts: the operator **attests** rights to the supplied copy — attested, not verified. It
is written to the admitted row as a self-declared identifier (never as an authenticated identity)
and is refused on the ``--doi`` lane, because an acquisition cannot carry an operator's
assertion about unrelated bytes.

**Where the answer goes.** ``martes.result/2``'s file is written under
``<data_dir>/reports/<run_id>/result.json`` (directory 0700, file 0600, never overwritten), and
the command writes one ``summary`` record with the DOI, its state, the master-result hash, the
path and the exit code. A policy-refused run (exit 6) writes the same file — the gap is in its
coverage — and reports ``status=refused``. The **document lane's** summary carries ``origin``
and ``document_id`` and **no ``doi`` key at all** — the field is dropped, never null, because a
document carries no DOI.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path
from sqlite3 import OperationalError
from typing import Final

from martes.cli.exit_codes import monitoring_class
from martes.config import ConfigInvalid, LoadedConfig
from martes.contracts.inbox_job import document_id_for_sha256
from martes.obs import emit_result, new_event_loop
from martes.obs.results import ResultValue
from martes.orchestrate import IngestOutcome, ingest_from_config
from martes.orchestrate.chain import run_ingest_chain
from martes.orchestrate.failure import exit_for_reason
from martes.orchestrate.ingest import (
    AdmissionOutcome,
    AdmissionRefused,
    PipelineOutcome,
    admit_document_from_config,
    admit_from_config,
    inbox_job_for_doi,
    normalise_doi,
)
from martes.render.assemble import master_result_hash, master_result_json
from martes.state import (
    Database,
    prepare_data_directory,
    read_inbox_jobs_for_run,
    read_publication,
)

__all__ = [
    "ATTESTATION_HELP",
    "COMMAND",
    "DOCUMENT_REASON_CODES",
    "FLAGS",
    "OPERATOR_RIGHTS_FLAG",
    "document_request",
    "operator_rights_attested",
    "parse_arguments",
    "pdf_path",
    "prepare",
    "run",
]

COMMAND: Final = "ingest"
_DOI: Final = "--doi"
_PDF: Final = "--pdf"
_OPERATOR_RIGHTS: Final = "--operator-rights-attested"
_DOCUMENT_MANIFEST: Final = "--document-manifest"
_DOCUMENT_AUTHORED_BY: Final = "--document-authored-by"
_END_OF_FLAGS: Final = "--"
_ARGUMENTS_KEY: Final = "cli.arguments"
_REPORTS: Final = "reports"
_ADMISSION_STAGE: Final = "admission"
# The document lane's summary names its origin as a plain word; a document carries no DOI.
_DOCUMENT_ORIGIN: Final = "document"
# The document lane's closed refusal set. Four are the CLI's own
# argument refusals, two are the manifest read's codes the CLI maps from the lane, and four are
# S64's content refusals surfaced through the same dispatch. The set reads ten, and one test
# pins that cardinality — adding an eleventh or dropping one fails there.
DOCUMENT_REASON_CODES: Final = (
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

# The flag's documented meaning. The command's help lists flag names only, so this constant is
# the wording of record (and the docstring above repeats it): asserted, not verified.
OPERATOR_RIGHTS_FLAG: Final = _OPERATOR_RIGHTS
ATTESTATION_HELP: Final = (
    "operator attested rights to the supplied copy — attested, not verified; "
    "accepted only with --pdf, refused on --doi"
)
FLAGS: Final = (_DOI, _PDF, _OPERATOR_RIGHTS, _DOCUMENT_MANIFEST, _DOCUMENT_AUTHORED_BY)
_ATTESTED_BY_MAX: Final = 128


def _bad(reason_code: str) -> ConfigInvalid:
    return ConfigInvalid(_ARGUMENTS_KEY, layer="per_query", reason_code=reason_code)


def _doi_value(value: str) -> str:
    normalised = normalise_doi(value)
    if normalised is None:
        raise _bad("argument_not_doi")
    return normalised


def _scan(
    arguments: Sequence[str],
) -> tuple[str | None, str | None, str | None, tuple[str, str] | None]:
    """The line's DOI (``None`` on the document lane), ``--pdf``, attester and document request.

    The DOI lanes obey the DOI boundary unchanged: a token that is not DOI-shaped is
    ``argument_not_doi`` —
    the reason code names the rule, never the value — and the ``--doi`` value is checked against
    the same shape. ``--pdf`` takes one operator path, never echoed; an empty or flag-shaped
    value is ``argument_not_path``. ``--operator-rights-attested`` takes one 1-128 character
    self-declared identifier and is applicable only on the ``--pdf`` **DOI** lane.

    The document lane is ``--pdf`` + ``--document-manifest`` together with a non-empty
    ``--document-authored-by`` and **no DOI**: a manifest beside a DOI (flagged or positional) is
    ``document_manifest_with_doi``; ``--pdf`` alone, ``--document-manifest`` alone and no
    arguments are ``argument_missing``; an author without the manifest is
    ``document_authored_by_not_applicable``; the attester is
    ``operator_attestation_not_applicable``. ``--`` ends the flags; after it every token is
    positional.

    The return is ``(doi, pdf, attested_by, document)``, ``document`` being
    ``(manifest, authored_by)`` or ``None``. The design's four-tuple listed ``manifest`` and
    ``authored_by`` but predates S39's ``--operator-rights-attested``; carrying ``attested_by``
    at index 2 keeps the shipped DOI ``--pdf`` lane intact (``operator_rights_attested`` reads
    it there).
    """
    flagged: list[str] = []
    paths: list[str] = []
    attesters: list[str] = []
    manifests: list[str] = []
    authors: list[str] = []
    tokens: list[str] = []
    known = (_DOI, _PDF, _OPERATOR_RIGHTS, _DOCUMENT_MANIFEST, _DOCUMENT_AUTHORED_BY)
    flags_done = False
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if not flags_done and argument == _END_OF_FLAGS:
            flags_done = True
            index += 1
            continue
        if not flags_done and argument.startswith("--"):
            name, separator, inline = argument.partition("=")
            if name not in known:
                raise _bad("argument_unknown")
            if separator:
                value = inline
            else:
                index += 1
                if index >= len(arguments):
                    raise _bad("argument_missing")
                value = arguments[index]
            if name == _DOI:
                flagged.append(value)
            elif name == _PDF:
                paths.append(value)
            elif name == _OPERATOR_RIGHTS:
                attesters.append(value)
            elif name == _DOCUMENT_MANIFEST:
                manifests.append(value)
            else:
                authors.append(value)
            index += 1
            continue
        tokens.append(argument)
        index += 1
    positional = [_doi_value(token) for token in tokens]
    values = [_doi_value(value) for value in flagged]
    if values and positional or len(values) > 1 or len(positional) > 1:
        raise _bad("argument_duplicate")
    if len(paths) > 1 or len(attesters) > 1 or len(manifests) > 1 or len(authors) > 1:
        raise _bad("argument_duplicate")
    pdf = paths[0] if paths else None
    if pdf is not None and (not pdf or pdf.startswith("--")):
        raise _bad("argument_not_path")
    attested_by = attesters[0] if attesters else None
    if attested_by is not None and (
        not attested_by or attested_by.startswith("--") or len(attested_by) > _ATTESTED_BY_MAX
    ):
        raise _bad("argument_not_attester")
    manifest = manifests[0] if manifests else None
    authored_by = authors[0] if authors else None
    has_doi = bool(values) or bool(positional)
    doi = values[0] if values else (positional[0] if positional else None)

    if manifest is not None and has_doi:
        # The document lane carries no DOI at all: the manifest names the document instead.
        raise _bad("document_manifest_with_doi")
    if authored_by is not None and manifest is None:
        # An author attributes a document; without the manifest there is nothing to attribute.
        raise _bad("document_authored_by_not_applicable")
    if attested_by is not None and (pdf is None or manifest is not None):
        # An acquisition cannot carry an operator's assertion about bytes it did not supply, and
        # the document lane carries no operator rights attestation at all.
        raise _bad("operator_attestation_not_applicable")

    if manifest is not None:
        if not manifest or manifest.startswith("--"):
            # A manifest flag without a usable path value is a missing argument.
            raise _bad("argument_missing")
        if (
            authored_by is None
            or not authored_by.strip()
            or authored_by.startswith("--")
            or len(authored_by) > _ATTESTED_BY_MAX
        ):
            # The manifest is required *with* its author. The closed ten-code set has no separate
            # authorship-value code, so an absent, empty, flag-shaped or oversize value is
            # ``argument_missing``.
            raise _bad("argument_missing")
        if pdf is None:
            raise _bad("argument_missing")
        return None, pdf, attested_by, (manifest, authored_by)

    if doi is None:
        raise _bad("argument_missing")
    return doi, pdf, attested_by, None


def parse_arguments(arguments: Sequence[str]) -> str | None:
    """The one DOI of a DOI-lane command line (``None`` on the document lane).

    Raises ``ConfigInvalid`` (exit 6) before any request when the line is malformed.
    """
    return _scan(arguments)[0]


def pdf_path(arguments: Sequence[str]) -> str | None:
    """The ``--pdf`` operator path, or ``None`` on the ``--doi`` lane."""
    return _scan(arguments)[1]


def operator_rights_attested(arguments: Sequence[str]) -> str | None:
    """The self-declared attester the operator supplied on the ``--pdf`` DOI lane, or ``None``."""
    return _scan(arguments)[2]


def document_request(arguments: Sequence[str]) -> tuple[str, str] | None:
    """The document lane's ``(manifest, authored_by)`` pair, or ``None`` on a DOI lane.

    Raises ``ConfigInvalid`` (exit 6) before any request when the line is malformed.
    """
    return _scan(arguments)[3]


def prepare(arguments: Sequence[str]) -> Mapping[str, object]:
    """The command's prepare hook: the DOI boundary is checked **before** the configuration loads.

    The DOI is not a configuration layer, so the hook adds nothing to ``per_query``; it exists
    so that a refused argument is a usage refusal (exit 6) raised before the engine lock, the
    data directory or any credential is touched. The handler parses again, so the value it runs
    is the one it checked.
    """
    _scan(arguments)
    return {}


def _private_directory(parent: Path, name: str) -> Path:
    path = parent / name
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise OSError("the reports directory is not a private directory")
    return path


def _write_private(path: Path, text: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


def write_result(data_dir: Path, outcome: IngestOutcome) -> Path:
    """Write the run's ``result.json``; return its path (directory 0700, file 0600)."""
    folder = _private_directory(_private_directory(data_dir, _REPORTS), outcome.run_id)
    path = folder / "result.json"
    _write_private(path, outcome.result_json)
    return path


def _summary(outcome: IngestOutcome, path: Path) -> dict[str, ResultValue]:
    return {
        "record": "summary",
        "status": outcome.status,
        "exit_code": outcome.exit_code,
        "monitoring_class": monitoring_class(outcome.exit_code),
        "doi": outcome.doi,
        "doi_state": outcome.state,
        "master_result_hash": outcome.master_hash,
        "result_path": str(path),
        "report_written": True,
    }


def write_chain_result(data_dir: Path, outcome: PipelineOutcome) -> Path:
    """Write the pipeline run's ``result.json``; return its path (directory 0700, file 0600)."""
    folder = _private_directory(_private_directory(data_dir, _REPORTS), outcome.run_id)
    path = folder / "result.json"
    _write_private(path, master_result_json(outcome.document))
    return path


def _chain_exit(outcome: PipelineOutcome) -> int:
    """0 when the publication committed; else the failed stage's own exit code (never a guess)."""
    if outcome.committed:
        return 0
    failed = outcome.failed_stage
    return exit_for_reason(failed.reason_code if failed is not None else None) or 70


def _emit_chain(outcome: PipelineOutcome, path: Path, *, doi: str | None) -> int:
    code = _chain_exit(outcome)
    summary: dict[str, ResultValue] = {
        "record": "summary",
        "status": "complete" if code == 0 else "failed",
        "exit_code": code,
        "monitoring_class": monitoring_class(code),
        "master_result_hash": master_result_hash(outcome.document),
        "result_path": str(path),
        "report_written": True,
        "value_count": outcome.publication.value_count,
        "claim_count": outcome.publication.claim_count,
        "point_count": outcome.publication.point_count,
    }
    if doi is not None:
        summary["doi"] = doi
    emit_result(COMMAND, summary, run_id=outcome.run_id)
    return code


async def _chain(config: LoadedConfig, inbox_job_id: str, *, doi: str | None) -> int:
    """Run the admitted row through the paid pipeline and report its outcome (spend by default)."""
    outcome = await run_ingest_chain(config, inbox_job_id=inbox_job_id)
    path = write_chain_result(config.data_dir, outcome)
    return _emit_chain(outcome, path, doi=doi)


def _admitted_job_id(config: LoadedConfig, run_id: str) -> str | None:
    """The one admitted inbox row the acquisition lane wrote for this run, if any.

    A DOI acquisition that resolves only an abstract writes no admitted row; the chain then has
    nothing to parse, and the run keeps its acquisition result rather than failing.
    """
    directory = prepare_data_directory(config.data_dir)
    database = Database.open(directory)
    try:
        jobs = read_inbox_jobs_for_run(database, run_id)
    finally:
        database.close()
    return jobs[0].job_id if jobs else None


def _resume_job_id(config: LoadedConfig, doi: str) -> str | None:
    """The inbox row a re-run resumes, or ``None`` to acquire a new source.

    A publication's identity is its **first** inbox row: the store's triggers refuse to move it,
    so a DOI whose publication already exists can only be re-run on that row. An uncommitted
    publication therefore resumes its own row instead of acquiring again (which would write a
    new row and be refused `publication_identity_mismatch`). No publication: the newest row for
    the DOI is resumed if one exists; none: ``None``, and the lane acquires.
    """
    from martes.graph.iri import publication_id_for_doi

    directory = prepare_data_directory(config.data_dir)
    database = Database.open(directory)
    try:
        try:
            publication = read_publication(database, publication_id_for_doi(doi))
            if publication is not None:
                return None if publication.state == "committed" else publication.inbox_job_id
            job = inbox_job_for_doi(database, doi)
        except OperationalError as error:
            # A data directory that has never run a pipeline has no publication or inbox tables
            # yet; there is nothing to resume, and the lane acquires normally.
            if "no such table" not in str(error):
                raise
            return None
        return None if job is None else job.job_id
    finally:
        database.close()


async def _ingest(doi: str, config: LoadedConfig) -> int:
    resume = _resume_job_id(config, doi)
    if resume is not None:
        return await _chain(config, resume, doi=doi)
    outcome = await ingest_from_config(doi, config, run_id=secrets.token_hex(8))
    job_id = _admitted_job_id(config, outcome.run_id) if outcome.exit_code == 0 else None
    if job_id is not None:
        return await _chain(config, job_id, doi=doi)
    path = write_result(config.data_dir, outcome)
    emit_result(COMMAND, _summary(outcome, path), run_id=outcome.run_id)
    return outcome.exit_code


async def _admit(doi: str, path: str, config: LoadedConfig, attested_by: str | None) -> int:
    """Admit one local PDF; a refusal leaves as ``AdmissionRefused`` (exit 6, never 2)."""
    run_id = secrets.token_hex(8)
    outcome = await admit_from_config(
        doi, path, config, run_id=run_id, operator_rights_attested_by=attested_by
    )
    if outcome.refused:
        raise AdmissionRefused(
            outcome.reason_code or "admission_refused", byte_length=outcome.byte_length
        )
    if outcome.inbox_job_id is None:
        raise AdmissionRefused("inbox_job_absent", byte_length=outcome.byte_length)
    return await _chain(config, outcome.inbox_job_id, doi=doi)


def _document_summary(outcome: AdmissionOutcome, digest: str) -> dict[str, ResultValue]:
    """The document lane's one ``summary`` record: nine keys, and **no** ``doi`` key.

    A document carries no DOI, so the field is dropped rather than written null. ``origin`` names
    the document lane and ``document_id`` is the manifest's own derivation from the admitted
    digest, so the terminal identifies the document without a DOI.
    """
    return {
        "record": "summary",
        "status": "complete",
        "exit_code": 0,
        "monitoring_class": monitoring_class(0),
        "origin": _DOCUMENT_ORIGIN,
        "document_id": document_id_for_sha256(digest),
        "stage": _ADMISSION_STAGE,
        "pdf_sha256": digest,
        "byte_length": outcome.byte_length,
    }


async def _document(path: str, manifest_path: str, authored_by: str, config: LoadedConfig) -> int:
    """Admit one pre-registered document; a refusal leaves as ``AdmissionRefused`` (exit 6)."""
    run_id = secrets.token_hex(8)
    outcome = await admit_document_from_config(
        path, manifest_path, authored_by, config, run_id=run_id
    )
    if outcome.refused:
        raise AdmissionRefused(
            outcome.reason_code or "document_origin_manifest_invalid",
            byte_length=outcome.byte_length,
        )
    if outcome.inbox_job_id is None:
        raise AdmissionRefused("inbox_job_absent", byte_length=outcome.byte_length)
    return await _chain(config, outcome.inbox_job_id, doi=None)


def run(arguments: Sequence[str], config: LoadedConfig) -> int:
    """Dispatch the line to its lane (exit 6 before any request)."""
    doi, pdf, attested_by, document = _scan(arguments)
    if document is not None:
        manifest, authored_by = document
        assert pdf is not None  # noqa: S101 - narrowing: the document lane requires --pdf
        return asyncio.run(
            _document(pdf, manifest, authored_by, config), loop_factory=new_event_loop
        )
    if pdf is not None:
        assert doi is not None  # noqa: S101 - narrowing: the --pdf lane still requires a DOI
        return asyncio.run(_admit(doi, pdf, config, attested_by), loop_factory=new_event_loop)
    assert doi is not None  # noqa: S101 - narrowing: _scan raises argument_missing otherwise
    return asyncio.run(_ingest(doi, config), loop_factory=new_event_loop)
