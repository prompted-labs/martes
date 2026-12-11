"""``martes ingest --doi``: the C-25 boundary.

The subject is that a non-DOI byte string is refused with exit 6 before any request, and no
argument is echoed. The lane itself is exercised in ``tests/unit/orchestrate/test_ingest.py``;
here the command's parse, registration, result emission and exit code are.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from martes.cli import COMMANDS
from martes.cli import ingest as ingest_command
from martes.cli import run as cli_run
from martes.config import ConfigInvalid, ConfigSources
from martes.contracts.result_v2 import AcquisitionRow, MasterResultV2
from martes.orchestrate.ingest import IngestServices, run_ingest
from martes.render.assemble import parse_master_result

DOI = "10.1234/abc.def"
SHA = "a" * 64


class FakeAcquisition:
    openalex_usd = 0.0

    def __init__(self, row: AcquisitionRow) -> None:
        self.row = row
        self.calls: list[str] = []

    async def acquire(self, doi: str, *, run_id: str, clock: float | None = None) -> Any:
        self.calls.append(doi)
        return self.row

    async def verify_and_resolve(self, doi: str) -> Any:  # not exercised by the --doi lane
        raise NotImplementedError


def _row(doi: str = DOI) -> AcquisitionRow:
    return AcquisitionRow(
        doi=doi,
        state="inbox_job_created",
        doi_verified_by=["crossref"],
        resolver="unpaywall",
        license="cc-by-4.0",
        oa_status="gold",
        sha256=SHA,
        byte_length=2048,
        evidence_id="ev-2026-0002",
        inbox_job_id="job-0002",
    )


def _sources(world: Any, orch: Any) -> ConfigSources:
    return ConfigSources(
        site_path=world.tmp / "site" / "site.toml",
        scientist_path=world.tmp / "home" / "scientist.toml",
        environ={"MARTES_OLLAMA_URL": f"http://127.0.0.1:{orch.PORT}"},
    )


def _records(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]


def test_the_command_is_registered_with_the_doi_flag() -> None:
    spec = COMMANDS[("ingest",)]

    assert spec.handler is ingest_command.run
    assert spec.takes_arguments is True
    assert spec.options == (
        "--doi",
        "--pdf",
        "--operator-rights-attested",
        "--document-manifest",
        "--document-authored-by",
    )
    assert spec.prepare is ingest_command.prepare  # the refusal runs before the config loads


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        ([], "argument_missing"),
        (["--doi"], "argument_missing"),
        (["not-a-doi"], "argument_not_doi"),
        (["--doi", "not-a-doi"], "argument_not_doi"),
        (["--doi", "10.12/abc"], "argument_not_doi"),
        (["--doi", "10.1234/abc def"], "argument_not_doi"),
        (["10.1234/one", "10.1234/two"], "argument_duplicate"),
        (["--doi", "10.1234/one", "10.1234/two"], "argument_duplicate"),
        (["--strict"], "argument_unknown"),
    ],
)
def test_every_non_doi_argument_is_refused_with_exit_six(
    world: Any,
    orch: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    arguments: list[str],
    reason: str,
) -> None:
    # No request may be made: the lane's entry point must not be reached at all.
    async def never(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the ingest lane was reached")

    monkeypatch.setattr(ingest_command, "ingest_from_config", never)
    code = cli_run(["ingest", *arguments], _sources(world, orch))

    assert code == 6
    records = _records(capsys)
    (usage,) = [record for record in records if record["command"] == "usage"]
    assert usage["fields"]["reason_code"] == reason
    # No argument byte string appears anywhere in the output.
    assert "not-a-doi" not in json.dumps(usage)


def test_a_doi_shaped_value_is_accepted_by_the_parser() -> None:
    assert ingest_command.parse_arguments(["--doi", DOI]) == DOI
    assert ingest_command.parse_arguments([DOI]) == DOI
    assert ingest_command.parse_arguments(["--doi=" + DOI]) == DOI


def test_a_completed_run_writes_the_result_and_reports_the_state(
    world: Any,
    orch: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = FakeAcquisition(_row())

    async def from_config(doi: str, config: Any, *, run_id: str | None = None) -> Any:
        services = IngestServices(
            database=world.database, audit=world.audit, key=world.key, acquire=engine
        )
        return await run_ingest(doi, config=config, services=services, run_id=run_id)

    monkeypatch.setattr(ingest_command, "ingest_from_config", from_config)
    code = cli_run(["ingest", "--doi", DOI], _sources(world, orch))

    assert code == 0
    assert engine.calls == [DOI]
    records = _records(capsys)
    (summary,) = [record for record in records if record.get("command") == "ingest"]
    fields = summary["fields"]
    assert fields["status"] == "complete"
    assert fields["doi"] == DOI and fields["doi_state"] == "inbox_job_created"
    assert fields["exit_code"] == 0
    result_path = Path(str(fields["result_path"]))
    assert result_path.is_file()
    result = parse_master_result(result_path.read_text(encoding="utf-8"))
    assert isinstance(result, MasterResultV2)
    assert result.coverage.pending_dois[0].doi == DOI


def test_a_policy_refusal_exits_six_and_still_writes_the_gap_result(
    world: Any,
    orch: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from martes.acquire import AcquirePolicyRefused

    class Refusing:
        openalex_usd = 0.0

        async def acquire(self, doi: str, *, run_id: str, clock: float | None = None) -> Any:
            raise AcquirePolicyRefused(doi, ("robots_disallowed",))

        async def verify_and_resolve(self, doi: str) -> Any:  # not exercised here
            raise NotImplementedError

    async def from_config(doi: str, config: Any, *, run_id: str | None = None) -> Any:
        services = IngestServices(
            database=world.database, audit=world.audit, key=world.key, acquire=Refusing()
        )
        return await run_ingest(doi, config=config, services=services, run_id=run_id)

    monkeypatch.setattr(ingest_command, "ingest_from_config", from_config)
    code = cli_run(["ingest", "--doi", DOI], _sources(world, orch))

    assert code == 6
    records = _records(capsys)
    (summary,) = [record for record in records if record.get("command") == "ingest"]
    fields = summary["fields"]
    assert fields["status"] == "failed" and fields["doi_state"] == "gap(acquire_refused_by_policy)"
    assert Path(str(fields["result_path"])).is_file()


def test_the_parser_error_carries_no_value() -> None:
    with pytest.raises(ConfigInvalid) as caught:
        ingest_command.parse_arguments(["SECRET-ARGUMENT"])
    assert caught.value.reason_code == "argument_not_doi"
    assert caught.value.exit_code == 6
    assert "SECRET" not in str(caught.value)
