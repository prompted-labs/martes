"""``martes ask "<question>"``: the CLI side of the answer lane (design C-25).

The command line is parsed **before** the configuration is loaded, so the per-query flags join
the effective configuration as its ``per_query`` layer (and so appear in
``effective_config_hash`` and the run's one ``config_snapshot`` audit row):

* ``--style``, ``--format``, ``--verbosity`` -- ``output.style``, ``output.format``,
  ``output.verbosity``;
* ``--terminology`` -- ``output.terminology_map``, a registered name, never a path;
* ``--budget-minutes N`` and ``--answer-on-spend-cap`` -- ``AskOptions`` (C-19 acts on them).

A flag is ``--name value`` or ``--name=value``; ``--`` ends the flags. Exactly one question is
taken. A bad command line is a usage error (exit 6); no argument is ever echoed, and the
question is never put on a line, in a field, a log or an error: it is wrapped as
``RequestDerived`` by ``run_ask`` at the boundary and reaches only the interpret prompt.

The command is registered in ``martes.cli``'s command table. Its services are the caller's own
(tests, the evaluation runner) or, for a real run, the production set
``martes.orchestrate.compose.open_ask_services`` builds from the loaded configuration. An
unreachable graph or vector store ends the run before any paid call with the named store error
(exit 3).

**Research is not started yet.** ``research.enabled`` defaults to true, and this command has no
research lifecycle, so it refuses while the key is true: the first statement of a run is the
check, ahead of the engine lock, the run row, any model call and any spend, and the refusal is
``ConfigInvalid("research.enabled", reason_code="research_not_built")`` (exit 6). The command
answers only from the stored evidence and the published papers, with ``research.enabled = false``
in the site file. The check lives here and not in the orchestration, which the evaluation runner
and the unit tests drive with the key at its default.

**What the command writes.** One run writes three private files under
``<data_dir>/reports/<run_id>/`` (directory 0700, files 0600, never overwritten):

* ``result.json`` -- the validated ``martes.result/3`` document, byte for byte;
* ``report.<ext>`` -- the report in the configured style (``output.style``), at the configured
  format and verbosity;
* ``report.<other style>.<ext>`` -- the same result in the other style (scientist ``pi`` and
  ``audit``), so one run always leaves both views. Both reports print the result's hash.

The answer record is one ``martes.result/1`` ``summary`` line: status, exit code, the answer
status and sufficiency, the sentence and evidence counts, the run's spend, the result hash and
the five paths (``result_path``, ``report_style``, ``report_path``, ``companion_style``,
``companion_path``). If any of the three files cannot be written, the summary says
``report_written=false`` with ``reason_code=report_not_written`` (a withheld run keeps its own
``answer_withheld`` code) and carries no path; the exit code is the run's, unchanged. With
``--format terminal`` the configured-style report is also written as ``line`` records, one per
line, each passing the public terminal finalizer (``finalize_terminal_text``) -- a control
sequence in a model sentence never reaches the terminal. An answer of ``insufficient_evidence``
has no sentences, so when the report does not carry the fixed insufficient-evidence text the
lines end with it. No claim statement and no statement hash is ever put on a line; the reports
carry the cited items' identifiers and provenance only.

**A refusal** is one ``refused`` record carrying the category, the refusal id and the fixed
refusal text (exit 2; exit 3 for ``classifier_unavailable``). A withheld answer ends the run
exit 4 with its summary record and all three files; every other failure is the CLI's generic
failure record with the named error's exit code.
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

from martes.cli._private_files import private_directory, write_private
from martes.cli.alerts import evaluate_run, start_monitor
from martes.cli.exit_codes import monitoring_class
from martes.config import ConfigInvalid, LoadedConfig
from martes.obs import emit_result, get_logger, new_event_loop
from martes.obs.results import ResultValue
from martes.orchestrate import SpendCapReached
from martes.orchestrate.ask import AskOptions, AskOutcome, AskServices, run_ask
from martes.orchestrate.compose import open_ask_services
from martes.policy import PolicyRefusal
from martes.render.engine import STYLES, finalize_terminal_text

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

__all__ = [
    "COMMAND",
    "FLAG_KEYS",
    "FLAGS",
    "AskArguments",
    "Reports",
    "parse_arguments",
    "per_query_layer",
    "run",
    "write_reports",
]

COMMAND: Final = "ask"
# flag -> the configuration key its value sets in the per-query layer
FLAG_KEYS: Final[Mapping[str, str]] = {
    "--style": "output.style",
    "--format": "output.format",
    "--verbosity": "output.verbosity",
    "--terminology": "output.terminology_map",
}
_BUDGET: Final = "--budget-minutes"
_SPEND: Final = "--answer-on-spend-cap"
FLAGS: Final = (*FLAG_KEYS, _BUDGET, _SPEND)
_END_OF_FLAGS: Final = "--"
_ARGUMENTS_KEY: Final = "cli.arguments"
_MAX_LINE: Final = 900
_EXTENSION: Final = {"html": "html", "md": "md", "terminal": "txt"}
_REPORTS: Final = "reports"
_RESULT_FILE: Final = "result.json"
_RESEARCH_KEY: Final = "research.enabled"
_RESEARCH_NOT_BUILT: Final = "research_not_built"
_RESEARCH_NOTICE: Final = (
    "martes ask does not start research yet, so it runs only with research switched off:"
    " set research.enabled = false in the site file."
)
_log = get_logger("martes.cli")


@dataclass(frozen=True)
class AskArguments:
    """A parsed command line. ``request`` is question text: it has no ``repr`` and no other use."""

    request: str
    per_query: Mapping[str, object]
    options: AskOptions

    def __repr__(self) -> str:
        return f"AskArguments(per_query={sorted(self.per_query)}, options={self.options})"


def _bad(reason_code: str, key: str = _ARGUMENTS_KEY) -> ConfigInvalid:
    return ConfigInvalid(key, layer="per_query", reason_code=reason_code)


def _budget(text: str) -> float:
    try:
        return float(text)
    except ValueError:
        raise _bad("value_invalid", "cli.budget_minutes") from None


def parse_arguments(arguments: Sequence[str]) -> AskArguments:
    """The question, per-query layer and options of a command line, or ``ConfigInvalid`` (exit 6).

    The error names the setting and a closed reason code, never an argument.
    """
    per_query: dict[str, object] = {}
    budget: float | None = None
    answer_on_cap = False
    positional: list[str] = []
    words = list(arguments)
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word == _END_OF_FLAGS:
            positional.extend(words[index:])
            break
        if not word.startswith("-") or word == "-":
            positional.append(word)
            continue
        name, equals, inline = word.partition("=")
        if name == _SPEND:
            if equals:
                raise _bad("argument_unknown")
            answer_on_cap = True
            continue
        if name != _BUDGET and name not in FLAG_KEYS:
            raise _bad("argument_unknown")
        if equals:
            value = inline
        elif index < len(words):
            value = words[index]
            index += 1
        else:
            raise _bad("argument_missing")
        if name == _BUDGET:
            if budget is not None:
                raise _bad("argument_duplicate")
            budget = _budget(value)
        else:
            key = FLAG_KEYS[name]
            if key in per_query:
                raise _bad("argument_duplicate")
            per_query[key] = value
    if not positional:
        raise _bad("request_missing")
    if len(positional) > 1:
        raise _bad("request_multiple")
    request = positional[0]
    if not request.strip():
        raise _bad("request_missing")
    return AskArguments(
        request=request,
        per_query=per_query,
        options=AskOptions(budget_minutes=budget, answer_on_spend_cap=answer_on_cap),
    )


def per_query_layer(arguments: Sequence[str]) -> Mapping[str, object]:
    """The per-query configuration layer of a command line (the CLI loads the configuration
    with it)."""
    return parse_arguments(arguments).per_query


@asynccontextmanager
async def _services(
    config: LoadedConfig, supplied: AskServices | None
) -> AsyncIterator[AskServices]:
    """The run's services: the caller's own, or the production bindings."""
    if supplied is not None:
        yield supplied
        return
    async with open_ask_services(config) as opened:
        yield opened


def _require_research_disabled(config: LoadedConfig) -> None:
    """Refuse a run while ``research.enabled`` is true: the command has no research lifecycle.

    Called first, before the engine lock, the run row, any model call and any spend. It writes
    one ``refused`` record that says plainly what to do (the generic failure record that follows
    carries only the reason code) and raises ``ConfigInvalid`` naming the layer the value came
    from (exit 6). Delete this check, and its call in ``_ask``, when the command can run
    research.
    """
    entry = config.snapshot.entries[_RESEARCH_KEY]
    if entry.value is False:
        return
    emit_result(
        COMMAND,
        {
            "record": "summary",
            "status": "refused",
            "setting": _RESEARCH_KEY,
            "layer": entry.layer,
            "reason_code": _RESEARCH_NOT_BUILT,
            "exit_code": ConfigInvalid.exit_code,
            "monitoring_class": monitoring_class(ConfigInvalid.exit_code),
            "notice": _RESEARCH_NOTICE,
        },
    )
    raise ConfigInvalid(_RESEARCH_KEY, layer=entry.layer, reason_code=_RESEARCH_NOT_BUILT)


@dataclass(frozen=True)
class Reports:
    """The three files of one run: the result and the report in each style."""

    result: Path
    report_style: str
    report: Path
    companion_style: str
    companion: Path


def write_reports(data_dir: Path, outcome: AskOutcome) -> Reports:
    """Write the result and both reports of ``outcome``; return their paths.

    The configured style's report goes to ``report.<ext>`` and the other style's to
    ``report.<other style>.<ext>``, both in the result's own format. Both texts are taken from
    the outcome before the first file is created.
    """
    options = outcome.result.render_options
    style = options.style
    other = next(candidate for candidate in STYLES if candidate != style)
    extension = _EXTENSION[options.format]
    texts = (outcome.rendered[style], outcome.rendered[other])
    folder = private_directory(private_directory(data_dir, _REPORTS), outcome.run_id)
    paths = Reports(
        result=folder / _RESULT_FILE,
        report_style=style,
        report=folder / f"report.{extension}",
        companion_style=other,
        companion=folder / f"report.{other}.{extension}",
    )
    write_private(paths.result, outcome.result_json)
    write_private(paths.report, texts[0])
    write_private(paths.companion, texts[1])
    return paths


def _summary(outcome: AskOutcome, reports: Reports | None) -> dict[str, ResultValue]:
    fields: dict[str, ResultValue] = {
        "record": "summary",
        "status": outcome.status,
        "exit_code": outcome.exit_code,
        "monitoring_class": monitoring_class(outcome.exit_code),
        "answer_status": outcome.answer.status,
        "sufficiency": outcome.answer.sufficiency,
        "sentences": len(outcome.answer.sentences),
        "evidence": len(outcome.evidence_ids),
        "spend_used": outcome.spend_used,
        "truncated_statements": outcome.truncated_statements,
        "gaps": ",".join(outcome.gaps),
        "master_result_hash": outcome.master_hash,
    }
    if reports is None:
        fields["report_written"] = False
        fields["reason_code"] = "report_not_written"
    else:
        fields["report_written"] = True
        fields["result_path"] = str(reports.result)
        fields["report_style"] = reports.report_style
        fields["report_path"] = str(reports.report)
        fields["companion_style"] = reports.companion_style
        fields["companion_path"] = str(reports.companion)
    if outcome.answer.reason is not None:
        fields["reason_code"] = "answer_withheld"
        fields["failure_codes"] = ",".join(outcome.failure_codes)
    return fields


def _answer(outcome: AskOutcome, config: LoadedConfig) -> int:
    """Write the three files, then the summary (and, for the terminal, the report's lines)."""
    reports: Reports | None
    try:
        reports = write_reports(config.data_dir, outcome)
    except OSError as error:
        _log.exception_event("report_not_written", error, reason_code="report_not_written")
        reports = None
    emit_result(COMMAND, _summary(outcome, reports), run_id=outcome.run_id)
    options = outcome.result.render_options
    if options.format == "terminal":
        _emit_lines(_terminal_text(outcome, outcome.rendered[options.style]))
    return outcome.exit_code


def _terminal_text(outcome: AskOutcome, report: str) -> str:
    """The text printed for a terminal run: the report, and the fixed insufficient-evidence text
    after it when the report does not already carry that text (the one answer with no sentences
    must still tell the reader what it means)."""
    if outcome.answer.status != "insufficient_evidence" or not outcome.text:
        return report
    if " ".join(outcome.text.split()) in " ".join(report.split()):
        return report
    return f"{report.rstrip()}\n\n{outcome.text}"


def _emit_lines(text: str) -> None:
    number = 0
    for line in finalize_terminal_text(text).splitlines():
        pieces = [line[i : i + _MAX_LINE] for i in range(0, len(line), _MAX_LINE)] or [""]
        for piece in pieces:
            number += 1
            emit_result(COMMAND, {"record": "line", "n": number, "text": piece})


def _refused(refusal: PolicyRefusal, run_id: str) -> int:
    emit_result(
        COMMAND,
        {
            "record": "summary",
            "status": "refused",
            "category": refusal.category,
            "refusal_id": refusal.refusal_id,
            "refusal_text": refusal.text,
            "reason_code": refusal.reason_code,
            "exit_code": refusal.exit_code,
        },
        run_id=run_id,
    )
    return int(refusal.exit_code)


async def _ask(parsed: AskArguments, config: LoadedConfig, supplied: AskServices | None) -> int:
    _require_research_disabled(config)
    run_id = secrets.token_hex(8)
    monitor = start_monitor(config)
    outcome: AskOutcome | None = None
    failure: BaseException | None = None
    try:
        async with _services(config, supplied) as services:
            outcome = await run_ask(
                parsed.request,
                config=config,
                services=services,
                options=parsed.options,
                run_id=run_id,
            )
    except PolicyRefusal as refusal:
        failure = refusal
    except BaseException as error:
        failure = error
        raise
    finally:
        # After the run scope has ended: end-of-run hooks have run and the services are closed.
        evaluate_run(monitor, run_id, spend_fraction=_spend_fraction(outcome, failure, config))
    if isinstance(failure, PolicyRefusal):
        return _refused(failure, run_id)
    if outcome is None:
        raise RuntimeError("an ask run ended with neither an outcome nor an error")
    return _answer(outcome, config)


def _spend_fraction(
    outcome: AskOutcome | None, error: BaseException | None, config: LoadedConfig
) -> float | None:
    """The run's spend over ``spend.cap_per_run`` (a capped run is 1.0); ``None`` if unknown."""
    if isinstance(error, SpendCapReached):
        return 1.0
    cap = config.snapshot.real("spend.cap_per_run")
    if outcome is None or cap <= 0:
        return None
    return outcome.spend_used / cap


def run(
    arguments: Sequence[str],
    config: LoadedConfig,
    *,
    services: AskServices | None = None,
) -> int:
    """Run one ask and return its exit code (see the module docstring)."""
    parsed = parse_arguments(arguments)
    return asyncio.run(_ask(parsed, config, services), loop_factory=new_event_loop)
