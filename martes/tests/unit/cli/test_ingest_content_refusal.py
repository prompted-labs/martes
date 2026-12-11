"""``martes ingest --doi`` on a non-PDF acquisition: the CLI boundary (S57).

The behavioural exit-6 test: the lane's content refusal (``acquire_pdf_signature_invalid``)
must reproduce the policy-refusal shape exactly -- exit **6**, a **written** gap result, and a
run row finished ``failed``/6 -- and never fall through to exit 70. The engine itself writes
neither a CAS object nor an inbox row behind the refusal (proved where the engine runs, in
``tests/unit/acquire/test_content_refusal.py``); here the fake engine models the lane boundary.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from martes.acquire import AcquireContentRefused
from martes.cli import ingest as ingest_command
from martes.cli import run as cli_run
from martes.config import ConfigSources
from martes.contracts.result_v2 import MasterResultV2
from martes.evidence.cas import CAS_DIR_NAME
from martes.orchestrate.ingest import IngestServices, run_ingest
from martes.render.assemble import parse_master_result
from martes.state import read_run

DOI = "10.1234/abc.def"
REASON = "acquire_pdf_signature_invalid"


class _RefusingAcquisition:
    """The acquisition lane's content refusal, as the engine raises it."""

    openalex_usd = 0.0

    def __init__(self) -> None:
        self.refusal = AcquireContentRefused(DOI, (REASON,))

    async def acquire(self, doi: str, *, run_id: str, clock: float | None = None) -> Any:
        raise self.refusal

    async def verify_and_resolve(self, doi: str) -> Any:  # not exercised by the --doi lane
        raise NotImplementedError


def _sources(world: Any, orch: Any) -> ConfigSources:
    return ConfigSources(
        site_path=world.tmp / "site" / "site.toml",
        scientist_path=world.tmp / "home" / "scientist.toml",
        environ={"MARTES_OLLAMA_URL": f"http://127.0.0.1:{orch.PORT}"},
    )


def _records(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]


def test_a_content_refusal_exits_six_and_writes_the_gap_result(
    world: Any,
    orch: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    acquisition = _RefusingAcquisition()

    async def from_config(doi: str, config: Any, *, run_id: str | None = None) -> Any:
        services = IngestServices(
            database=world.database, audit=world.audit, key=world.key, acquire=acquisition
        )
        return await run_ingest(doi, config=config, services=services, run_id=run_id)

    monkeypatch.setattr(ingest_command, "ingest_from_config", from_config)
    code = cli_run(["ingest", "--doi", DOI], _sources(world, orch))

    assert code == 6
    # The typed reason is the refusal the lane raised (the class carries no exit code; exit 6
    # is the caller's mapping, so the research lane can record the same gap and exit 0).
    assert acquisition.refusal.reason_code == REASON
    assert not hasattr(acquisition.refusal, "exit_code")
    records = _records(capsys)
    (summary,) = [record for record in records if record.get("command") == "ingest"]
    fields = summary["fields"]
    assert fields["status"] == "failed" and fields["exit_code"] == 6
    assert fields["doi_state"] == "gap(acquire_refused_by_policy)"
    # The result document is written, not merely the code returned.
    result_path = Path(str(fields["result_path"]))
    assert result_path.is_file()
    result = parse_master_result(result_path.read_text(encoding="utf-8"))
    assert isinstance(result, MasterResultV2)
    assert [(entry.doi, entry.state) for entry in result.coverage.pending_dois] == [
        (DOI, "gap(acquire_refused_by_policy)")
    ]
    assert [(gap.kind, gap.count) for gap in result.coverage.gaps] == [
        ("acquire_refused_by_policy", 1)
    ]
    assert result.acquisition_rows == []
    # The run row is finished ``failed``/6, and nothing was stored or queued.
    run = read_run(world.database, str(summary["run_id"]))
    assert run is not None and run.status == "failed" and run.exit_code == 6
    assert not (world.tmp / "data" / CAS_DIR_NAME).exists()
