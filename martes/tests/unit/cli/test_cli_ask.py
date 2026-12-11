"""The ``martes ask`` CLI module (C-25).

The command is parsed before any configuration is read (the per-query layer), and one run
writes the answer channel: one ``martes.result/1`` summary record and, for the terminal, ``line``
records of the answer text. The terminal text passes the **public** finalizer, so a control
sequence in a model sentence never reaches the terminal.

Registration in ``martes.cli`` and the real ``AskServices`` bindings are BW-2's; these tests drive
``martes.cli.ask.run`` with injected services over the same offline world the orchestrate tests
use (a real store, audit chain and gate; a scripted daemon; recording doubles for the meter).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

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
from martes.config import ConfigInvalid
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

    code = run(["what is the band gap of BaTiO3?"], world.config, services=services)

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
    # The terminal render of the answer is the line records, in order.
    lines = [record for record in records if record["fields"].get("record") == "line"]
    assert [line["fields"]["n"] for line in lines] == [1]
    assert lines[0]["fields"]["text"] == "BaTiO3 has a band gap of 3.2 eV."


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

    code = run(["what is the band gap of BaTiO3?"], world.config, services=services)

    assert code == 0
    out = capsys.readouterr().out
    assert "\u001b" not in out
    assert "‮" not in out
    line = [
        record
        for record in map(json.loads, out.splitlines())
        if record["fields"].get("record") == "line"
    ][0]
    assert line["fields"]["text"] == "BaTiO3 has a band gap of 3.2 eV."


def test_empty_evidence_prints_the_protected_text(
    world: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    daemon = RecordingDaemon(world.daemon, answer=answer_with("unused"))
    services = services_for(world, daemon, ())

    code = run(["what is the band gap of BaTiO3?"], world.config, services=services)

    assert code == 0
    out = capsys.readouterr().out
    lines = [
        record
        for record in map(json.loads, out.splitlines())
        if record["fields"].get("record") == "line"
    ]
    assert "".join(line["fields"]["text"] + "\n" for line in lines).strip() == INSUFFICIENT


def test_a_refused_question_is_one_refused_record_and_exit_two(
    world: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    daemon = RecordingDaemon(world.daemon, answer=answer_with("unused"))
    services = services_for(world, daemon, ())

    code = run(["secret-abcdef find a dielectric"], world.config, services=services)

    assert code == 2
    records = results(capsys)
    assert daemon.chats == []
    (record,) = [r for r in records if r["command"] == COMMAND]
    assert record["fields"]["status"] == "refused"
    assert record["fields"]["exit_code"] == 2
    assert record["fields"]["category"] == "private_data"
    assert "secret-abcdef" not in record["fields"]["refusal_text"]


def test_without_the_wiring_bindings_the_command_refuses_exit_six(world: Any) -> None:
    with pytest.raises(ConfigInvalid) as raised:
        run(["what is the band gap of BaTiO3?"], world.config)

    assert raised.value.reason_code == "ask_bindings_absent"
    assert exit_code_for(raised.value) == 6
