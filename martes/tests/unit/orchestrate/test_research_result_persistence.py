"""The research run's own result digest (S6; D3; G1 card bullet D3).

The run persists a fixed field subset of its ``martes.result/2`` master result at
``<data_dir>/reports/<run_id>/result.json`` — never the document wholesale, never request or
provider text. These tests drive ``run_research`` directly, as the existing research suite does,
and reuse its offline harness (``test_research``): no model call, no network, no paid call.
"""

from __future__ import annotations

import asyncio
import json
import logging
import stat
import sys
from pathlib import Path
from typing import Any, cast

import pytest

from martes.acquire import AcquireResolutionError, DoiVerification
from martes.agents.helpers.scholarly import ScholarlyRecord
from martes.contracts import Brief
from martes.contracts.result_v2 import AcquisitionRow
from martes.egress import DependencyUnavailable
from martes.orchestrate.research import run_research
from martes.render import RenderInvalid, parse_master_result
from martes.state import read_run
from martes.state.reports import (
    ResultDigestInvalid,
    validate_result_digest,
    write_result_digest,
)

# ``test_research`` holds the S-97 harness this module reuses (the world's services, its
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

SECOND_DOI = "10.5678/second.doi"
REPORT_NAME = "result.json"
REPORTS = "reports"


class _FaultOnSecondDoi:
    """An acquisition that disposes the first DOI and raises on the second (the C4 path).

    The fault is a resolution fault, so the run raises ``DependencyUnavailable`` (exit 3) after
    the first disposition has been recorded on the run — the failure digest then has exactly
    that one disposition to persist.
    """

    openalex_usd = 0.0

    def __init__(self, fault_doi: str) -> None:
        self.fault_doi = fault_doi
        self.calls: list[str] = []

    async def acquire(self, doi: str, *, run_id: str, clock: float | None = None) -> Any:
        self.calls.append(doi)
        if doi == self.fault_doi:
            raise AcquireResolutionError("resolver_status_missing")
        return AcquisitionRow(
            doi=doi, state="abstract_only", doi_verified_by=["crossref"], oa_status=None
        )

    async def verify_and_resolve(self, doi: str) -> DoiVerification:
        return DoiVerification(doi=doi, verified_by="crossref")


def _two_doi_briefs(first: str, second: str) -> dict[str, Brief]:
    return {
        angle: Brief(
            angle=angle,
            summary_text="No fetched page had usable content.",
            nominated_dois=[first, second],
        )
        for angle in _briefs(doi=first)
    }


def _digest_path(world: Any, run_id: str = "res1") -> Path:
    return Path(world.config.data_dir) / REPORTS / run_id / REPORT_NAME


def test_a_successful_run_writes_and_validates_its_digest(world: Any) -> None:
    _configure_plan(world)
    scholarly = FakeScholarly(records=(ScholarlyRecord(doi=DOI, title="A paper"),))
    services = _services(
        world,
        scholarly=scholarly,
        acquisition=FakeAcquisition(state="abstract_only"),
        child_model=_child_factory(briefs=_briefs(doi=DOI), call_tools=["scholarly_search"]),
    )

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    path = _digest_path(world)
    assert path.exists()
    document = json.loads(path.read_text(encoding="utf-8"))
    # The explicit allowlist validator is the check the DoD's "validates" names (C5).
    validate_result_digest(document)

    assert document["run_id"] == "res1"
    assert document["contract_id"] == "martes.result/2"
    assert document["mode"] == "triage"
    assert document["master_result_sha256"] == outcome.master_hash
    assert document["master_result_byte_length"] == len(outcome.result_json.encode("utf-8"))
    assert document["coverage"]["status"] == "complete"
    assert document["coverage"]["terminal_states"] == {
        "inbox_job_created": 0,
        "nomination_rejected": 0,
        "abstract_only": 1,
        "gap(search_provider_unavailable)": 0,
        "gap(acquire_refused_by_policy)": 0,
    }
    assert document["coverage"]["gaps"] == []
    assert document["dispositions"] == [{"doi": DOI, "state": "abstract_only"}]
    # The four spend dollars are the result's own (D5 / S5).
    assert document["spend_used"] == outcome.result.coverage.spend_used.model_dump(mode="json")
    versions = outcome.result.versions
    assert document["versions"] == {
        "package": versions.package,
        "registry_sha256": versions.registry,
        "prompts": [{"id": p.id, "sha256": p.sha256} for p in versions.prompts],
        "models": [{"role": m.role, "tag": m.tag} for m in versions.models],
    }

    # Text-free: the request canary appears nowhere in the persisted file.
    assert world.canary not in path.read_text(encoding="utf-8")
    # Private write posture: file 0600, both report folders 0700.
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE((Path(world.config.data_dir) / REPORTS).stat().st_mode) == 0o700


def test_every_nominated_doi_has_exactly_one_digest_disposition(world: Any) -> None:
    _configure_plan(world)
    scholarly = FakeScholarly(
        records=(
            ScholarlyRecord(doi=DOI, title="First"),
            ScholarlyRecord(doi=SECOND_DOI, title="Second"),
        )
    )
    services = _services(
        world,
        scholarly=scholarly,
        acquisition=FakeAcquisition(state="abstract_only"),
        child_model=_child_factory(
            briefs=_two_doi_briefs(DOI, SECOND_DOI), call_tools=["scholarly_search"]
        ),
    )

    outcome = asyncio.run(
        run_research("request", config=world.config, services=services, run_id="res1")
    )

    document = json.loads(_digest_path(world).read_text(encoding="utf-8"))
    validate_result_digest(document)
    dispositions = document["dispositions"]
    # Bounded to the nominated set: one readable state per nominated DOI, no duplicate.
    assert [entry["doi"] for entry in dispositions] == list(outcome.nominated)
    assert len({entry["doi"] for entry in dispositions}) == len(dispositions)
    assert {entry["doi"] for entry in dispositions} == set(outcome.nominated)
    # Every DOI is counted exactly once across the closed terminal-state set.
    assert sum(document["coverage"]["terminal_states"].values()) == len(dispositions)


def test_a_failed_run_persists_a_digest_and_re_raises_unchanged(world: Any) -> None:
    _configure_plan(world)
    scholarly = FakeScholarly(records=(ScholarlyRecord(doi=DOI, title="A paper"),))
    services = _services(
        world,
        scholarly=scholarly,
        acquisition=FakeAcquisition(error=AcquireResolutionError("resolver_status_missing")),
        child_model=_child_factory(briefs=_briefs(doi=DOI), call_tools=["scholarly_search"]),
    )

    # C4: the same exception surfaces; the digest write neither masks nor replaces it.
    with pytest.raises(DependencyUnavailable) as caught:
        asyncio.run(run_research("request", config=world.config, services=services, run_id="res1"))

    assert caught.value.reason_code == "resolver_status_missing"
    path = _digest_path(world)
    assert path.exists()
    document = json.loads(path.read_text(encoding="utf-8"))
    validate_result_digest(document)
    assert document["coverage"]["status"] == "incomplete"
    # C4: the exit status is unchanged — the run row is the dependency failure (exit 3).
    row = read_run(world.database, "res1")
    assert row is not None and row.status == "failed" and row.exit_code == 3


def test_a_failure_path_digest_write_error_does_not_mask_the_run_failure(
    world: Any, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """F1 (security review): the C4 swallow is test-pinned, not only correct by inspection.

    ``_persist_failure_digest`` wraps the failure-path write in ``except Exception``; force that
    write to raise and pin the four properties a refactor must not break: the run's own
    exception and reason code survive unchanged, the exit status stays the dependency failure
    (exit 3), no digest file (partial or otherwise) reaches disk, and the write failure is
    logged. The event today carries a fixed ``reason_code`` and no cause (``error_type`` /
    ``exc_info``); the assertion below deliberately does not pin that absence, so adding the
    cause cannot turn this test red.
    """
    _configure_plan(world)
    scholarly = FakeScholarly(records=(ScholarlyRecord(doi=DOI, title="A paper"),))
    services = _services(
        world,
        scholarly=scholarly,
        acquisition=FakeAcquisition(error=AcquireResolutionError("resolver_status_missing")),
        child_model=_child_factory(briefs=_briefs(doi=DOI), call_tools=["scholarly_search"]),
    )

    attempts: list[tuple[Any, str, Any]] = []

    def refuse(data_dir: Any, run_id: str, document: Any) -> Path:
        attempts.append((data_dir, run_id, document))
        raise OSError("reports directory is not writable")

    monkeypatch.setattr("martes.orchestrate.research.write_result_digest", refuse)
    caplog.set_level(logging.WARNING, logger="martes.orchestrate")

    with pytest.raises(DependencyUnavailable) as caught:
        asyncio.run(run_research("request", config=world.config, services=services, run_id="res1"))

    # The failure-path write was reached and carried the incomplete digest — the check below is
    # not vacuous because the run failed before the success-path write.
    assert len(attempts) == 1
    assert attempts[0][1] == "res1"
    assert attempts[0][2]["coverage"]["status"] == "incomplete"
    # 1. The original exception and reason code propagate unchanged.
    assert type(caught.value) is DependencyUnavailable
    assert caught.value.reason_code == "resolver_status_missing"
    # 2. The exit status is still the dependency failure (exit 3).
    row = read_run(world.database, "res1")
    assert row is not None and row.status == "failed" and row.exit_code == 3
    # 3. The raised write left no digest and no partial file behind.
    assert not _digest_path(world).exists()
    reports = Path(world.config.data_dir) / REPORTS
    assert not reports.exists() or not any(entry.is_file() for entry in reports.rglob("*"))
    # 4. The failure is logged as the registered event (no cause is attached today).
    events = [
        record
        for record in caplog.records
        if record.name == "martes.orchestrate"
        and record.getMessage() == "result_digest_write_failed"
    ]
    assert len(events) == 1
    assert events[0].levelno == logging.WARNING
    assert getattr(events[0], "martes_fields", {}).get("reason_code") == (
        "result_digest_write_failed"
    )


def test_a_failure_after_one_disposition_persists_that_disposition(world: Any) -> None:
    _configure_plan(world)
    scholarly = FakeScholarly(
        records=(
            ScholarlyRecord(doi=DOI, title="First"),
            ScholarlyRecord(doi=SECOND_DOI, title="Second"),
        )
    )
    acquisition = _FaultOnSecondDoi(SECOND_DOI)
    services = _services(
        world,
        scholarly=scholarly,
        acquisition=cast(Any, acquisition),
        child_model=_child_factory(
            briefs=_two_doi_briefs(DOI, SECOND_DOI), call_tools=["scholarly_search"]
        ),
    )

    with pytest.raises(DependencyUnavailable):
        asyncio.run(run_research("request", config=world.config, services=services, run_id="res1"))

    assert acquisition.calls == [DOI, SECOND_DOI]
    document = json.loads(_digest_path(world).read_text(encoding="utf-8"))
    validate_result_digest(document)
    # The disposition recorded before the raise is readable from the failure digest alone.
    assert document["dispositions"] == [{"doi": DOI, "state": "abstract_only"}]
    assert document["coverage"]["terminal_states"]["abstract_only"] == 1


def test_validate_result_digest_rejects_a_field_outside_the_allowlist(tmp_path: Path) -> None:
    document = {
        "run_id": "abc",
        "contract_id": "martes.result/2",
        "mode": "triage",
        "request": "not an admitted field",
    }
    with pytest.raises(ResultDigestInvalid):
        validate_result_digest(document)
    # The writer validates before it writes: an unlisted field never reaches disk.
    with pytest.raises(ResultDigestInvalid):
        write_result_digest(tmp_path, "abc", document)
    assert not (tmp_path / REPORTS / "abc" / REPORT_NAME).exists()


def test_validate_result_digest_rejects_a_state_outside_the_closed_set(tmp_path: Path) -> None:
    # ``nominated`` is not a terminal state; the state enum is closed to the contract's five.
    document = {
        "run_id": "abc",
        "contract_id": "martes.result/2",
        "mode": "triage",
        "dispositions": [{"doi": "10.1234/x", "state": "nominated"}],
    }
    with pytest.raises(ResultDigestInvalid):
        validate_result_digest(document)


def test_write_result_digest_never_overwrites_and_sets_private_modes(tmp_path: Path) -> None:
    document = {"run_id": "abc", "contract_id": "martes.result/2", "mode": "triage"}

    path = write_result_digest(tmp_path, "abc", document)

    assert path == tmp_path / REPORTS / "abc" / REPORT_NAME
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / REPORTS).stat().st_mode) == 0o700
    assert json.loads(path.read_text(encoding="utf-8")) == document

    # ``O_EXCL``: a second write for the same run raises and leaves the first file intact.
    with pytest.raises(FileExistsError):
        write_result_digest(tmp_path, "abc", {"run_id": "abc", "mode": "triage"})
    assert json.loads(path.read_text(encoding="utf-8")) == document


class _HidesSeparators(str):
    """A ``str`` subclass that claims to carry no separator (the F2 reach-past probe).

    ``"/" in run_id`` and set membership dispatch through the subclass's own dunders, so a
    ``__contains__`` that always answers ``False`` let ``"../escaped"`` pass every textual check
    while ``Path.__truediv__`` joined its real content.
    """

    def __contains__(self, item: object) -> bool:
        return False


def test_write_result_digest_refuses_a_run_id_that_is_not_a_single_component(
    tmp_path: Path,
) -> None:
    """F2 (security review, live probe): ``run_id`` is a single path component or the write fails.

    ``run_id="../escaped"`` joined as a path component wrote outside ``<data_dir>/reports`` *and*
    pointed the 0700 mode/ownership guard at the escaped directory. A ``str`` subclass overriding
    ``__contains__`` reached past the same checks. The refusal must happen before any directory
    is created, so no refused form leaves anything behind.
    """
    document = {"run_id": "escaped", "contract_id": "martes.result/2", "mode": "triage"}
    refused = (
        "",
        ".",
        "..",
        "../escaped",
        "reports/../../escaped",
        "..\\escaped",
        "escaped\x00",
        str(tmp_path / "escaped"),
        _HidesSeparators("../escaped"),
    )

    for run_id in refused:
        with pytest.raises(ResultDigestInvalid) as caught:
            write_result_digest(tmp_path, run_id, document)
        assert str(caught.value) == "result_digest_invalid: run_id"

    # Nothing was created anywhere: no reports folder, no escaped directory, no stray file.
    assert not (tmp_path / REPORTS).exists()
    assert not (tmp_path / "escaped").exists()
    assert not (tmp_path.parent / "escaped").exists()
    assert not list(tmp_path.rglob("*"))


def test_a_written_digest_is_not_parseable_as_a_master_result(tmp_path: Path) -> None:
    """F2 (PR review): the digest advertises ``martes.result/2`` but is not a ``/2`` document.

    Triage writes a real master result to the same ``result.json`` path, so the ``contract_id``
    label alone cannot dispatch a reader: parsing a digest must fail closed with
    ``RenderInvalid`` rather than mis-validate it as a master document.
    """
    document = {"run_id": "abc", "contract_id": "martes.result/2", "mode": "triage"}
    path = write_result_digest(tmp_path, "abc", document)

    with pytest.raises(RenderInvalid):
        parse_master_result(path.read_text(encoding="utf-8"))
