"""The chain entry's pure pieces: the id derivation, the pass minting and the spend notice.

The full chain opens a daemon and stores, so it is exercised by a paid run; these tests pin the
branching that decides which pass a row admits and which publication id it targets, plus the one
line printed before the first paid call.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

from martes.graph.iri import publication_id_for_doi
from martes.orchestrate import chain
from martes.orchestrate.spend import SpendMeter, package_price_table

DOI = "10.1234/abc.def"


def test_a_doi_row_derives_the_doi_publication_id() -> None:
    job = SimpleNamespace(doi=DOI, document_origin=None)
    assert chain._publication_id(job) == publication_id_for_doi(DOI)


def test_a_doi_row_mints_through_the_gate() -> None:
    job = SimpleNamespace(doi=DOI, document_origin=None)

    class Gate:
        async def gate(self, request: Any) -> str:
            assert request is not None
            return "gate-pass"

        document_issuer = None

    assert asyncio.run(chain._mint_pass(Gate(), job)) == "gate-pass"


def test_a_document_row_mints_through_the_issuer() -> None:
    job = SimpleNamespace(doi=None, document_origin=SimpleNamespace(document_id="doc_" + "a" * 32))

    class Issuer:
        def admitting(self, row: Any) -> str:
            assert row is job
            return "document-pass"

    class Gate:
        document_issuer = Issuer()

        async def gate(self, _request: Any) -> str:  # pragma: no cover - must not be reached
            raise AssertionError("the DOI gate was used for a document row")

    assert asyncio.run(chain._mint_pass(Gate(), job)) == "document-pass"


def test_the_spend_notice_names_the_cap_and_the_recorded_spend(
    capsys: Any,
) -> None:
    meter = SpendMeter(5.0, package_price_table())
    chain._announce_spend(meter, 5.0)
    line = capsys.readouterr().out
    assert "cap $5.00" in line
    assert "spend so far $0.000000" in line


def test_run_ingest_chain_announces_spend_then_mints_then_runs(monkeypatch) -> None:
    """The run starts, prints spend, mints the pass, and calls run_pipeline with the profile."""
    from contextlib import asynccontextmanager

    calls: list[str] = []
    seen: dict[str, Any] = {}
    in_scope = {"value": False}

    class _Scope:
        def __enter__(self) -> None:
            in_scope["value"] = True

        def __exit__(self, *_exc: object) -> None:
            in_scope["value"] = False

    class Key:
        key_id = "b" * 16

        def keyed_hash(self, _raw: bytes) -> str:
            return "a" * 64

    class Database:
        pass

    class Gate:
        render_issuer = "issuer"

        def __init__(self, **kwargs: Any) -> None:
            # The issuer binds to the run in progress at construction: outside the scope it
            # refuses ``gate_issuer_run_mismatch``, which a paid run hit before this assertion.
            seen["gate_kwargs"] = kwargs
            seen["gate_in_scope"] = in_scope["value"]
            calls.append("gate")

        async def gate(self, _request: Any) -> str:
            calls.append("mint")
            return "gate-pass"

        document_issuer = None

    chain_obj = chain._Chain(
        services=SimpleNamespace(database=Database(), audit="audit"),
        meter=SpendMeter(5.0, package_price_table()),
        client="client",
        audit="audit",
        key=Key(),
    )

    @asynccontextmanager
    async def open_chain(_config: Any):
        yield chain_obj

    class Settings:
        spend_cap = 5.0

        @classmethod
        def from_config(cls, _config: Any, _options: Any) -> Any:
            return cls()

    async def fake_pipeline(**kwargs: Any) -> str:
        calls.append("pipeline")
        seen["pipeline_kwargs"] = kwargs
        return "outcome"

    monkeypatch.setattr(chain, "_open_chain", open_chain)
    monkeypatch.setattr(chain, "TriageSettings", Settings)
    monkeypatch.setattr(chain, "PolicyGate", Gate)
    monkeypatch.setattr(chain, "IngestionTranscriber", lambda **kwargs: "transcriber")
    monkeypatch.setattr(chain, "_admission_spool_roots", lambda _config: ("admit", "out"))
    monkeypatch.setattr(chain, "ensure_runs", lambda _db: None)
    monkeypatch.setattr(chain, "start_run", lambda _db, _start: calls.append("start"))
    monkeypatch.setattr(chain, "run_scope", lambda _run_id: _Scope())
    monkeypatch.setattr(chain, "run_pipeline", fake_pipeline)
    monkeypatch.setattr(
        chain,
        "read_inbox_job",
        lambda _db, _job_id: SimpleNamespace(doi=DOI, document_origin=None),
    )
    monkeypatch.setattr(
        chain, "_announce_spend", lambda _meter, _cap: calls.append("announce")
    )

    outcome = asyncio.run(
        chain.run_ingest_chain(SimpleNamespace(profile="bare_host"), inbox_job_id="job-1")
    )

    assert outcome == "outcome"
    assert calls == ["start", "gate", "announce", "mint", "pipeline"]
    assert seen["gate_in_scope"] is True
    assert seen["pipeline_kwargs"]["profile"] == "bare_host"
    assert seen["pipeline_kwargs"]["publication_id"] == publication_id_for_doi(DOI)
    assert seen["pipeline_kwargs"]["transcriber"] == "transcriber"
