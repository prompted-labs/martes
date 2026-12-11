"""The ``martes ask`` CLI module (C-25).

The command is parsed before any configuration is read (the per-query layer). One run writes
three private files (``result.json`` and the report in each style) and the answer channel: one
``martes.result/1`` summary record and, for the terminal, ``line`` records of the configured-style
report. The terminal text passes the **public** finalizer, so a control sequence in a model
sentence never reaches the terminal. The command refuses while ``research.enabled`` is true.

These tests drive ``martes.cli.ask.run`` with injected services over the same offline world the
orchestrate tests use (a real store, audit chain and gate; a scripted daemon; recording doubles
for the meter), and the paper tests use that module's real graph and vector stores in temporary
directories. The registration tests go through ``martes.cli`` itself.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import logging
import os
import stat
import sys
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cli_support import run_cli

from martes import cli
from martes.cli import ask as ask_cli
from martes.cli.ask import (
    COMMAND,
    FLAG_KEYS,
    FLAGS,
    AskArguments,
    parse_arguments,
    per_query_layer,
    run,
)
from martes.cli.exit_codes import exit_code_for
from martes.config import ConfigInvalid, LoadedConfig
from martes.contracts import RequestDerived
from martes.contracts.answer import Answer, AnswerSentence
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.query_spec import AskTarget, FormulaSelector, QuerySpec, QuerySpecV2
from martes.evidence import FetchOutcome
from martes.evidence.fetch import SourceStatus
from martes.llm import ChatResult
from martes.llm.gate import GatePass
from martes.orchestrate.ask import INTERPRET_PROMPT, AskOptions, AskServices
from martes.orchestrate.spend import CallKind, SpendEntry
from martes.policy import load_policy_data
from martes.state.evidence_schema import StoredEvidence, insert_evidence

POLICY_FIXTURE = Path(__file__).resolve().parents[1] / "policy" / "fixture_data"
MARTES_TAG = "deepseek-v4.1-flash:cloud"
EVIDENCE_ID = "db:materials_project:0000000000000001"
INSUFFICIENT = load_policy_data(POLICY_FIXTURE).refusal("refusal.insufficient_evidence").text


# ------------------------------------------------------------------------ the doubles


class RecordingMeter:
    def __init__(self) -> None:
        self._used = 0.0

    @property
    def used(self) -> float:
        return self._used

    @property
    def cap(self) -> float:
        return 1_000.0

    @property
    def reached(self) -> bool:
        return False

    @property
    def entries(self) -> tuple[SpendEntry, ...]:
        return ()

    def check(self, *, stage: str | None = None) -> None:
        return None

    def add(
        self, tag: str, input_tokens: int, output_tokens: int, *, billable: bool = True
    ) -> float:
        self._used += 0.001
        return self._used

    def record(
        self,
        tag: str,
        input_tokens: int,
        output_tokens: int,
        *,
        stage: str,
        call_kind: CallKind,
        model_tag: str | None = None,
    ) -> SpendEntry:
        raise NotImplementedError("the ask lane bills through add")

    def check_request(self) -> None:
        return None

    def add_request(self) -> float:
        return self._used


class RecordingDaemon:
    def __init__(self, inner: Any, *, answer: Answer) -> None:
        self._inner = inner
        self._answer = answer
        self.chats: list[str] = []

    async def classify(self, request: RequestDerived) -> Any:
        return await self._inner.classify(request)

    async def chat(
        self,
        role: str,
        prompt_id: str,
        granted: GatePass,
        *,
        output_mode: str | None = None,
    ) -> ChatResult:
        self.chats.append(prompt_id)
        output: Any = ask_spec() if prompt_id == INTERPRET_PROMPT else self._answer
        return ChatResult(
            output=output,
            role=role,
            model_tag=MARTES_TAG,
            prompt_id=prompt_id,
            prompt_version="0.1.0",
            prompt_sha256="2" * 64,
            output_mode="prompted" if output_mode == "prompted" else "tool",
            requests=1,
            input_tokens=120,
            output_tokens=40,
            call_ids=(1,),
            persist_text="never",
        )

    async def aclose(self) -> None:
        await self._inner.aclose()


class StubFetcher:
    def __init__(self, rows: Sequence[StoredEvidence] = ()) -> None:
        self.rows = tuple(rows)

    async def fetch(
        self,
        spec: QuerySpec,
        *,
        run_id: str,
        database: Any,
        preset_required_elements: Sequence[str] = (),
        clock: float | None = None,
    ) -> FetchOutcome:
        if self.rows:
            insert_evidence(
                database,
                [row.model_copy(update={"fetch_run_id": run_id}) for row in self.rows],
            )
        return FetchOutcome(
            run_id=run_id,
            sources=(
                SourceStatus(
                    provider="materials_project",
                    required=True,
                    status="ok",
                    reason_code=None,
                    database_version="2026.09.28",
                    record_count=len(self.rows),
                    truncated=False,
                ),
            ),
            evidence_count=len(self.rows),
        )


def ask_spec() -> QuerySpecV2:
    return QuerySpecV2(
        material_class="oxide_dielectric",
        hard_filters=[],
        preferences=[],
        fuzzy_defaults=[],
        mode="ask",
        ask_targets=[AskTarget(selector=FormulaSelector(formula="BaTiO3"), property_id="band_gap")],
        answer_kind="value",
    )


def evidence_row() -> StoredEvidence:
    fields: dict[str, Any] = {
        "evidence_id": EVIDENCE_ID,
        "kind": "property",
        "provider": "materials_project",
        "source_record_id": "mp-1",
        "formula": "BaTiO3",
        "property": "band_gap",
        "value": 3.2,
        "unit": "eV",
        "database_version": "2026.09.28",
        "source_url": "https://next-gen.materialsproject.org/materials/mp-1",
        "retrieved_at": "2026-12-07T10:00:00Z",
        "content_hash": hashlib.sha256(b"1:3.2").hexdigest(),
    }
    return StoredEvidence(
        record=EvidenceRecord(**fields),
        fetch_run_id="ask1",
        anchor="band_gap",
        body_sha256="c" * 64,
    )


def answer_with(text: str) -> Answer:
    return Answer(
        sentences=[AnswerSentence(text=text, evidence_ids=[EVIDENCE_ID])],
        sufficiency="sufficient",
    )


def services_for(
    world: Any, daemon: RecordingDaemon, rows: Sequence[StoredEvidence]
) -> AskServices:
    meter = RecordingMeter()
    fetcher = StubFetcher(rows)

    async def open_daemon() -> RecordingDaemon:
        return daemon

    return AskServices(
        database=world.database,
        audit=world.audit,
        key=world.key,
        meter=meter,
        fetcher=fetcher,
        open_daemon=open_daemon,
        observe_listeners=world.observe,
        policy_data=load_policy_data(POLICY_FIXTURE),
    )


def research_off(world: Any) -> LoadedConfig:
    """The world's configuration with ``research.enabled`` false, which a run needs today."""
    config: LoadedConfig = world.configured(extra="[research]\nenabled = false\n")
    return config


def results(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    out = capsys.readouterr().out
    return [json.loads(line) for line in out.splitlines() if line]


# ---------------------------------------------------------------------------- parsing


def test_a_command_line_names_the_question_flags_and_options() -> None:
    parsed = parse_arguments(
        ["--style", "audit", "--format=md", "--budget-minutes", "5", "what is the gap?"]
    )

    assert parsed.request == "what is the gap?"
    assert parsed.per_query == {"output.style": "audit", "output.format": "md"}
    assert parsed.options == AskOptions(budget_minutes=5.0)
    assert per_query_layer(["--verbosity", "full", "q"]) == {"output.verbosity": "full"}


def test_the_flags_are_the_output_keys_and_the_two_options() -> None:
    assert set(FLAG_KEYS.values()) == {
        "output.style",
        "output.format",
        "output.verbosity",
        "output.terminology_map",
    }
    assert set(FLAGS) == {*FLAG_KEYS, "--budget-minutes", "--answer-on-spend-cap"}


def test_the_answer_on_spend_cap_flag_is_a_boolean() -> None:
    parsed = parse_arguments(["--answer-on-spend-cap", "q"])

    assert parsed.options.answer_on_spend_cap is True


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        ([], "request_missing"),
        (["   "], "request_missing"),
        (["one", "two"], "request_multiple"),
        (["--unknown", "q"], "argument_unknown"),
        (["--style"], "argument_missing"),
        (["--style", "a", "--style", "b", "q"], "argument_duplicate"),
        (["--budget-minutes", "x", "q"], "value_invalid"),
    ],
)
def test_a_bad_command_line_is_a_usage_error_naming_no_argument(
    arguments: list[str], reason: str
) -> None:
    with pytest.raises(ConfigInvalid) as raised:
        parse_arguments(arguments)
    assert raised.value.reason_code == reason
    assert exit_code_for(raised.value) == 6


def test_the_question_is_never_in_the_parsed_repr() -> None:
    parsed = parse_arguments(["ZQQCANARY7721 what is the gap?"])

    assert isinstance(parsed, AskArguments)
    assert "ZQQCANARY7721" not in repr(parsed)


# ------------------------------------------------------------------------- the channel


def test_the_command_emits_one_summary_record_and_the_answer_text(
    world: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    daemon = RecordingDaemon(world.daemon, answer=answer_with("BaTiO3 has a band gap of 3.2 eV."))
    services = services_for(world, daemon, (evidence_row(),))

    code = run(["what is the band gap of BaTiO3?"], research_off(world), services=services)

    assert code == 0
    records = results(capsys)
    summaries = [
        record
        for record in records
        if record["schema"] == "martes.result/1" and record["fields"].get("record") == "summary"
    ]
    assert len(summaries) == 1
    summary = summaries[0]["fields"]
    assert summaries[0]["command"] == COMMAND
    assert summary["status"] == "complete"
    assert summary["exit_code"] == 0
    assert summary["answer_status"] == "validated"
    assert summary["sufficiency"] == "sufficient"
    assert summary["sentences"] == 1
    assert summary["evidence"] == 1
    # The configured-style report is the line records, in order, and is the report file's text;
    # the answer sentence is one of its lines.
    lines = [record["fields"] for record in records if record["fields"].get("record") == "line"]
    assert [line["n"] for line in lines] == list(range(1, len(lines) + 1))
    report = Path(summary["report_path"]).read_text(encoding="utf-8")
    assert "\n".join(line["text"] for line in lines) == report.rstrip("\n")
    assert "  BaTiO3 has a band gap of 3.2 eV. [1]" in [line["text"] for line in lines]


def test_a_control_sequence_in_the_answer_never_reaches_the_terminal(
    world: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    # A lone ESC (erase-to-end-of-screen would follow) and a bidi override: both are categories
    # the public finalizer removes, and neither adds a number the evidence does not carry.
    daemon = RecordingDaemon(
        world.daemon,
        answer=answer_with("BaTiO3 has a band gap of 3.2 eV.\u001b‮"),
    )
    services = services_for(world, daemon, (evidence_row(),))

    code = run(["what is the band gap of BaTiO3?"], research_off(world), services=services)

    assert code == 0
    out = capsys.readouterr().out
    assert "\u001b" not in out
    assert "‮" not in out
    texts = [
        record["fields"]["text"]
        for record in map(json.loads, out.splitlines())
        if record["fields"].get("record") == "line"
    ]
    assert "  BaTiO3 has a band gap of 3.2 eV. [1]" in texts


def test_empty_evidence_prints_the_protected_text(
    world: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    daemon = RecordingDaemon(world.daemon, answer=answer_with("unused"))
    services = services_for(world, daemon, ())

    code = run(["what is the band gap of BaTiO3?"], research_off(world), services=services)

    assert code == 0
    out = capsys.readouterr().out
    texts = [
        record["fields"]["text"]
        for record in map(json.loads, out.splitlines())
        if record["fields"].get("record") == "line"
    ]
    # The protected text reaches the terminal exactly once, whole.
    assert " ".join(" ".join(texts).split()).count(INSUFFICIENT) == 1
    summary = next(
        record["fields"]
        for record in map(json.loads, out.splitlines())
        if record["fields"].get("record") == "summary"
    )
    assert summary["answer_status"] == "insufficient_evidence"


def test_a_refused_question_is_one_refused_record_and_exit_two(
    world: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    daemon = RecordingDaemon(world.daemon, answer=answer_with("unused"))
    services = services_for(world, daemon, ())

    code = run(["secret-abcdef find a dielectric"], research_off(world), services=services)

    assert code == 2
    records = results(capsys)
    assert daemon.chats == []
    (record,) = [r for r in records if r["command"] == COMMAND]
    assert record["fields"]["status"] == "refused"
    assert record["fields"]["exit_code"] == 2
    assert record["fields"]["category"] == "private_data"
    assert "secret-abcdef" not in record["fields"]["refusal_text"]


def test_without_injected_services_the_command_opens_the_production_services(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    daemon = RecordingDaemon(world.daemon, answer=answer_with(SENTENCE))
    services = services_for(world, daemon, (evidence_row(),))
    opened: list[LoadedConfig] = []

    @asynccontextmanager
    async def production(config: LoadedConfig) -> AsyncIterator[AskServices]:
        opened.append(config)
        yield services

    monkeypatch.setattr(ask_cli, "open_ask_services", production)
    config = research_off(world)

    code = run(["what is the band gap of BaTiO3?"], config)

    assert code == 0
    assert opened == [config]
    assert daemon.chats  # the run went through the production services' daemon


# ------------------------------------------------------------- the three files of a run

RESEARCH_OFF = "[research]\nenabled = false\n"
SENTENCE = "BaTiO3 has a band gap of 3.2 eV."


@pytest.fixture
def outcomes(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Every outcome ``run_ask`` returns while the test runs (the real call, observed)."""
    seen: list[Any] = []
    real = ask_cli.run_ask

    async def observed(*args: Any, **kwargs: Any) -> Any:
        outcome = await real(*args, **kwargs)
        seen.append(outcome)
        return outcome

    monkeypatch.setattr(ask_cli, "run_ask", observed)
    return seen


def _go(
    world: Any,
    load_with: Callable[..., LoadedConfig],
    flags: Sequence[str] = (),
    *,
    answer: str = SENTENCE,
    rows: Sequence[StoredEvidence] | None = None,
) -> tuple[int, LoadedConfig, RecordingDaemon]:
    """One real ask run over the offline world; returns the code, the config and the daemon."""
    argv = [*flags, "what is the band gap of BaTiO3?"]
    config = load_with(per_query_layer(argv), extra=RESEARCH_OFF)
    daemon = RecordingDaemon(world.daemon, answer=answer_with(answer))
    services = services_for(world, daemon, (evidence_row(),) if rows is None else rows)
    return run(argv, config, services=services), config, daemon


def _summary(capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    records = results(capsys)
    (summary,) = [r["fields"] for r in records if r["fields"].get("record") == "summary"]
    return dict(summary)


def _folder(config: LoadedConfig, run_id: str) -> Path:
    return config.data_dir / "reports" / run_id


def test_one_run_writes_the_result_and_both_reports_privately(
    world: Any,
    load_with: Callable[..., LoadedConfig],
    capsys: pytest.CaptureFixture[str],
    outcomes: list[Any],
) -> None:
    code, config, _ = _go(world, load_with)

    summary = _summary(capsys)
    (outcome,) = outcomes
    folder = _folder(config, outcome.run_id)
    assert code == outcome.exit_code == 0
    assert {path.name for path in folder.iterdir()} == {
        "result.json",
        "report.txt",
        "report.audit.txt",
    }
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE(folder.parent.stat().st_mode) == 0o700
    for path in folder.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    # The result is the outcome's own text, byte for byte, and each file is its own render.
    assert (folder / "result.json").read_bytes() == outcome.result_json.encode("utf-8")
    assert (folder / "report.txt").read_text(encoding="utf-8") == outcome.rendered["pi"]
    assert (folder / "report.audit.txt").read_text(encoding="utf-8") == outcome.rendered["audit"]
    assert outcome.rendered["pi"] != outcome.rendered["audit"]
    # Both reports print the result's hash, the one the summary names.
    assert summary["master_result_hash"] == outcome.master_hash
    for name in ("report.txt", "report.audit.txt"):
        assert outcome.master_hash in (folder / name).read_text(encoding="utf-8")
    assert summary["report_written"] is True
    assert Path(summary["result_path"]) == folder / "result.json"
    assert (summary["report_style"], Path(summary["report_path"])) == ("pi", folder / "report.txt")
    assert (summary["companion_style"], Path(summary["companion_path"])) == (
        "audit",
        folder / "report.audit.txt",
    )


@pytest.mark.parametrize(
    ("flags", "style", "other", "extension"),
    [
        ((), "pi", "audit", "txt"),
        (("--style", "audit"), "audit", "pi", "txt"),
        (("--format", "md"), "pi", "audit", "md"),
        (("--style=audit", "--format=html"), "audit", "pi", "html"),
    ],
)
def test_the_configured_style_is_report_and_the_other_is_the_companion(
    world: Any,
    load_with: Callable[..., LoadedConfig],
    capsys: pytest.CaptureFixture[str],
    outcomes: list[Any],
    flags: tuple[str, ...],
    style: str,
    other: str,
    extension: str,
) -> None:
    code, config, _ = _go(world, load_with, flags)

    summary = _summary(capsys)
    (outcome,) = outcomes
    folder = _folder(config, outcome.run_id)
    assert code == 0
    assert {path.name for path in folder.iterdir()} == {
        "result.json",
        f"report.{extension}",
        f"report.{other}.{extension}",
    }
    assert (folder / f"report.{extension}").read_text(encoding="utf-8") == outcome.rendered[style]
    assert (folder / f"report.{other}.{extension}").read_text(encoding="utf-8") == (
        outcome.rendered[other]
    )
    assert (summary["report_style"], summary["companion_style"]) == (style, other)
    assert outcome.master_hash in outcome.rendered[style]
    assert outcome.master_hash in outcome.rendered[other]


def test_a_withheld_run_exits_four_and_still_writes_all_three_files(
    world: Any,
    load_with: Callable[..., LoadedConfig],
    capsys: pytest.CaptureFixture[str],
    outcomes: list[Any],
) -> None:
    # 9.9 is no value of the evidence, so the answer is withheld after its attempts.
    code, config, _ = _go(world, load_with, answer="BaTiO3 has a band gap of 9.9 eV.")

    summary = _summary(capsys)
    (outcome,) = outcomes
    folder = _folder(config, outcome.run_id)
    assert code == 4 and summary["exit_code"] == 4 and summary["answer_status"] == "withheld"
    assert summary["reason_code"] == "answer_withheld"
    assert {path.name for path in folder.iterdir()} == {
        "result.json",
        "report.txt",
        "report.audit.txt",
    }
    assert (folder / "result.json").read_text(encoding="utf-8") == outcome.result_json
    for name in ("report.txt", "report.audit.txt"):
        assert outcome.master_hash in (folder / name).read_text(encoding="utf-8")


def test_a_run_with_no_evidence_writes_all_three_files(
    world: Any,
    load_with: Callable[..., LoadedConfig],
    capsys: pytest.CaptureFixture[str],
    outcomes: list[Any],
) -> None:
    code, config, _ = _go(world, load_with, rows=())

    summary = _summary(capsys)
    (outcome,) = outcomes
    folder = _folder(config, outcome.run_id)
    assert code == 0 and summary["answer_status"] == "insufficient_evidence"
    assert {path.name for path in folder.iterdir()} == {
        "result.json",
        "report.txt",
        "report.audit.txt",
    }
    for name in ("report.txt", "report.audit.txt"):
        assert outcome.master_hash in (folder / name).read_text(encoding="utf-8")


def test_a_non_terminal_format_puts_no_report_line_on_the_channel(
    world: Any,
    load_with: Callable[..., LoadedConfig],
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, _, _ = _go(world, load_with, ("--format", "md"))

    records = results(capsys)
    assert code == 0
    assert [r for r in records if r["fields"].get("record") == "line"] == []


def test_a_report_that_cannot_be_written_is_said_and_the_exit_code_stands(
    world: Any,
    load_with: Callable[..., LoadedConfig],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    written: list[Path] = []
    real = ask_cli.write_private

    def refuse_the_second(path: Path, text: str) -> None:
        if written:
            raise PermissionError("no write")
        written.append(path)
        real(path, text)

    monkeypatch.setattr(ask_cli, "write_private", refuse_the_second)

    code, _, _ = _go(world, load_with)

    records = results(capsys)
    (summary,) = [r["fields"] for r in records if r["fields"].get("record") == "summary"]
    assert code == 0
    assert summary["report_written"] is False and summary["reason_code"] == "report_not_written"
    # No path is named when the three files are not all there, not even the one that was written.
    assert not {"result_path", "report_path", "companion_path"} & set(summary)
    assert [r for r in records if r["fields"].get("record") == "line"]


def test_a_reports_directory_that_is_not_private_writes_nothing(
    world: Any,
    load_with: Callable[..., LoadedConfig],
    capsys: pytest.CaptureFixture[str],
) -> None:
    reports = world.tmp / "data" / "reports"
    reports.mkdir(mode=0o755)
    os.chmod(reports, 0o755)  # noqa: S103 - a deliberately open directory, to be refused

    code, _, _ = _go(world, load_with)

    (summary,) = [r["fields"] for r in results(capsys) if r["fields"].get("record") == "summary"]
    assert code == 0
    assert summary["report_written"] is False and summary["reason_code"] == "report_not_written"
    assert list(reports.iterdir()) == []


# ------------------------------------------------- research is refused until it is built


class _Probe:
    """What a refused run must not have touched: the services, the daemon, the meter."""

    def __init__(self, world: Any) -> None:
        self.daemon = RecordingDaemon(world.daemon, answer=answer_with(SENTENCE))
        self.services = services_for(world, self.daemon, (evidence_row(),))
        self.opened = 0
        self.entered = 0
        real_open = self.services.open_daemon

        async def counting_open() -> Any:
            self.opened += 1
            return await real_open()

        self.services = dataclasses.replace(self.services, open_daemon=counting_open)


def _runs(world: Any) -> int:
    """How many run rows exist; a database where no run ever started has no ``runs`` table."""
    tables = world.database.query("SELECT name FROM sqlite_master WHERE name = 'runs'")
    if not tables:
        return 0
    return int(world.database.query("SELECT COUNT(*) FROM runs")[0][0])


def test_research_enabled_refuses_before_the_lock_the_run_row_and_any_spend(
    world: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = _Probe(world)

    @asynccontextmanager
    async def entered(config: LoadedConfig, supplied: Any) -> AsyncIterator[Any]:
        probe.entered += 1
        yield probe.services

    monkeypatch.setattr(ask_cli, "_services", entered)

    with pytest.raises(ConfigInvalid) as raised:
        run(["what is the band gap of BaTiO3?"], world.config, services=probe.services)

    assert raised.value.key == "research.enabled"
    assert raised.value.reason_code == "research_not_built"
    assert raised.value.layer == "package"
    assert exit_code_for(raised.value) == 6
    # The four absences: no services (so no engine lock), no daemon, no spend, no run row, no file.
    assert probe.entered == 0
    assert probe.opened == 0 and probe.daemon.chats == []
    assert probe.services.meter.used == 0.0
    assert _runs(world) == 0
    assert not (world.tmp / "data" / "reports").exists()
    # The refusal says what to do, in one record.
    (record,) = [r for r in results(capsys) if r["command"] == COMMAND]
    assert record["fields"]["status"] == "refused"
    assert record["fields"]["reason_code"] == "research_not_built"
    notice = record["fields"]["notice"]
    assert notice.endswith(".") and ". " not in notice  # one sentence
    assert "research.enabled = false" in notice
    assert "site file" in record["fields"]["notice"]


def test_the_refusal_names_the_layer_that_enabled_research(
    world: Any, load_with: Callable[..., LoadedConfig]
) -> None:
    config = load_with({}, extra="[research]\nenabled = true\n")

    with pytest.raises(ConfigInvalid) as raised:
        run(["what is the band gap of BaTiO3?"], config, services=_Probe(world).services)

    assert raised.value.layer == "site"
    assert raised.value.reason_code == "research_not_built"


def test_the_research_check_is_the_first_statement_of_the_run() -> None:
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(ask_cli._ask))
    (function,) = tree.body
    assert isinstance(function, ast.AsyncFunctionDef)
    first = function.body[0]
    assert isinstance(first, ast.Expr) and isinstance(first.value, ast.Call)
    assert isinstance(first.value.func, ast.Name)
    assert first.value.func.id == "_require_research_disabled"


def test_with_research_disabled_the_refusal_does_not_fire(
    world: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    probe = _Probe(world)

    code = run(["what is the band gap of BaTiO3?"], research_off(world), services=probe.services)

    assert code == 0 and probe.opened == 1 and _runs(world) == 1
    records = [r for r in results(capsys) if r["fields"].get("record") == "summary"]
    assert [r["fields"]["status"] for r in records] == ["complete"]


# --------------------------------------------------- the one entry point and the registration


def test_ask_is_registered_with_its_flags_and_its_per_query_hook() -> None:
    spec = cli.COMMANDS[("ask",)]

    assert spec.handler is ask_cli.run
    assert spec.takes_arguments is True
    assert spec.options == ask_cli.FLAGS
    assert spec.prepare is ask_cli.per_query_layer


def test_the_help_line_lists_ask_and_its_flags(tmp_path: Path) -> None:
    result = run_cli(tmp_path, ["--help"])

    assert result.returncode == 0
    (record,) = result.results()
    assert "ask" in str(record["fields"]["commands"]).split(", ")
    options = str(record["fields"]["options"]).split(", ")
    assert [f"ask {flag}" for flag in ask_cli.FLAGS] == [o for o in options if o.startswith("ask ")]


def test_the_entry_point_dispatches_ask_flags_into_the_per_query_layer(tmp_path: Path) -> None:
    result = run_cli(tmp_path, ["ask", "--style", "loud", "what is the band gap?"])

    assert result.returncode == 6
    (record,) = result.results()
    assert record["fields"]["setting"] == "output.style"
    assert record["fields"]["layer"] == "per_query"
    assert record["fields"]["reason_code"] == "value_invalid"


def test_the_entry_point_refuses_ask_with_research_enabled_exit_six(tmp_path: Path) -> None:
    result = run_cli(tmp_path, ["ask", "what is the band gap?"])

    assert result.returncode == 6
    records = [r for r in result.results() if r["command"] == "ask"]
    assert {r["fields"]["reason_code"] for r in records} == {"research_not_built"}
    assert {r["fields"]["exit_code"] for r in records} == {6}
    assert any("research.enabled = false" in str(r["fields"].get("notice")) for r in records)
    assert b"band gap" not in result.stdout + result.stderr


# ------------------------------------------------ what never reaches a line, a log or a file

_ASK_TESTS = Path(__file__).resolve().parents[1] / "orchestrate" / "test_ask.py"
_ASK_TESTS_NAME = "ask_cli_orchestrate_tests"


def _orchestrate_ask_tests() -> ModuleType:
    """The orchestrate ask tests' module, for its real graph and vector store builders."""
    cached = sys.modules.get(_ASK_TESTS_NAME)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(_ASK_TESTS_NAME, _ASK_TESTS)
    if spec is None or spec.loader is None:
        raise ImportError(_ASK_TESTS_NAME)
    module = importlib.util.module_from_spec(spec)
    sys.modules[_ASK_TESTS_NAME] = module
    spec.loader.exec_module(module)
    return module


def test_a_claim_statement_and_its_hash_reach_no_line_log_or_file_but_the_audit_report(
    world: Any,
    load_with: Callable[..., LoadedConfig],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    outcomes: list[Any],
) -> None:
    m = _orchestrate_ask_tests()
    caplog.set_level(logging.DEBUG)
    papers = m.paper_world(tmp_path, world, m.ALL_PAPERS, retracted=(3,))
    h = m.paper_harness(world, papers, answers=(m.claim_answer(m.claim_id(1)),))
    argv = ["what is the band gap of Ga4Nb2Se7?"]
    config = load_with(per_query_layer(argv), extra=RESEARCH_OFF)

    code = run(argv, config, services=h.services)

    out_err = capsys.readouterr()
    (outcome,) = outcomes
    assert code == 0 and outcome.answer.status == "validated"
    assert m.claim_id(1) in outcome.evidence_ids
    statement = m.statement_of(1)
    digest = hashlib.sha256(statement.encode("utf-8")).hexdigest()
    channel = out_err.out + out_err.err + caplog.text
    assert "Zorblat" not in channel and digest not in channel
    folder = _folder(config, outcome.run_id)
    for path in folder.iterdir():
        text = path.read_text(encoding="utf-8")
        assert "Zorblat" not in text, path.name
        if path.name != "report.audit.txt":
            # Only the audit view prints a cited item's provenance, with its sentence hash.
            assert digest not in text, path.name
    # The cited paper claim is in the stored result by identifier.
    assert m.claim_id(1) in (folder / "result.json").read_text(encoding="utf-8")
    assert m.claim_id(1) in (folder / "report.audit.txt").read_text(encoding="utf-8")


def test_the_alias_of_the_private_helpers_is_the_shared_module() -> None:
    from martes.cli import _private_files, triage

    assert triage._private_directory is _private_files.private_directory
    assert triage._write_private is _private_files.write_private
    assert ask_cli.private_directory is _private_files.private_directory
    assert ask_cli.write_private is _private_files.write_private
