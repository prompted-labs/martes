"""``martes triage "<request>"``: the CLI side of C-19 (design C-25; plan S-48; DoD 4, 7, 9).

The command line is parsed **before** the configuration is loaded, so the per-query flags join the
effective configuration as its ``per_query`` layer (and so appear in ``effective_config_hash`` and
the run's one ``config_snapshot`` audit row):

* ``--style``, ``--format``, ``--verbosity`` -- ``output.style``, ``output.format``,
  ``output.verbosity``;
* ``--terminology`` -- ``output.terminology_map``, a registered name, never a path;
* ``--preset`` -- ``rank.preset``;
* ``--budget-minutes N`` and ``--answer-on-spend-cap`` -- ``TriageOptions`` (C-19 acts on them).

A flag is ``--name value`` or ``--name=value``; ``--`` ends the flags. Exactly one request is taken.
A bad command line is a usage error (exit 6); no argument is ever echoed, and the request is never
put on a line, in a field, a log or an error: the request is wrapped as ``RequestDerived`` by
``run_triage`` at the boundary.

The run is ``martes.orchestrate.run_triage`` over the production services (the call
``triage_from_config`` makes, with this command's own run id so that the alert observation can be
named after the run). A second invocation waits for the engine lock (queue wait without bound).

**Where the answer goes.** ``martes.result/1`` takes short single-line scalars, and in the
container the fd filter drops any other line. So the master-result file and the configured render
are written under ``<data_dir>/reports/<run_id>/`` (``result.json``, ``report.<ext>``; directory
0700, files 0600, never overwritten), and the command writes one ``summary`` record with the
master-result hash, the paths and the exit code. With ``--format terminal`` the render is also
written as ``line`` records, one per line of the render. The render holds only evidence-derived
values; it never holds the request.

**A refusal** is one ``refused`` record carrying the category, the refusal id and the fixed refusal
text (exit 2; exit 3 for ``classifier_unavailable``). Every other failure is the CLI's generic
failure record with the named error's exit code.

**Alerts.** The C-23 ``AlertMonitor`` takes its baseline before the run and evaluates after it,
once ``run_triage``'s run scope has ended (which is when the end-of-run hooks, the telemetry flush
among them, have run), with the run's spend as a fraction of ``spend.cap_per_run``. It never fails
the run.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from martes.cli.alerts import evaluate_run, start_monitor
from martes.config import ConfigInvalid, LoadedConfig
from martes.obs import emit_result, get_logger, new_event_loop
from martes.obs.results import ResultValue
from martes.orchestrate import (
    SpendCapReached,
    TriageOptions,
    TriageOutcome,
    open_triage_services,
    run_triage,
)
from martes.policy import PolicyRefusal

__all__ = [
    "COMMAND",
    "FLAG_KEYS",
    "FLAGS",
    "TriageArguments",
    "parse_arguments",
    "per_query_layer",
    "run",
]

COMMAND: Final = "triage"
# flag -> the configuration key its value sets in the per-query layer
FLAG_KEYS: Final[Mapping[str, str]] = {
    "--style": "output.style",
    "--format": "output.format",
    "--verbosity": "output.verbosity",
    "--terminology": "output.terminology_map",
    "--preset": "rank.preset",
}
_BUDGET: Final = "--budget-minutes"
_SPEND: Final = "--answer-on-spend-cap"
FLAGS: Final = (*FLAG_KEYS, _BUDGET, _SPEND)
_END_OF_FLAGS: Final = "--"
_ARGUMENTS_KEY: Final = "cli.arguments"
_MAX_LINE: Final = 900
_EXTENSION: Final = {"html": "html", "md": "md", "terminal": "txt"}
_REPORTS: Final = "reports"
_log = get_logger("martes.cli")


@dataclass(frozen=True)
class TriageArguments:
    """A parsed command line. ``request`` is request text: it has no ``repr`` and no other use."""

    request: str
    per_query: Mapping[str, object]
    options: TriageOptions

    def __repr__(self) -> str:
        return f"TriageArguments(per_query={sorted(self.per_query)}, options={self.options})"


def _bad(reason_code: str, key: str = _ARGUMENTS_KEY) -> ConfigInvalid:
    return ConfigInvalid(key, layer="per_query", reason_code=reason_code)


def _budget(text: str) -> float:
    try:
        return float(text)
    except ValueError:
        raise _bad("value_invalid", "cli.budget_minutes") from None


def parse_arguments(arguments: Sequence[str]) -> TriageArguments:
    """The request, per-query layer and options of a command line, or ``ConfigInvalid`` (exit 6).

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
    return TriageArguments(
        request=request,
        per_query=per_query,
        options=TriageOptions(budget_minutes=budget, answer_on_spend_cap=answer_on_cap),
    )


def per_query_layer(arguments: Sequence[str]) -> Mapping[str, object]:
    """The per-query configuration layer of a command line (the CLI loads the configuration
    with it)."""
    return parse_arguments(arguments).per_query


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


def write_reports(data_dir: Path, outcome: TriageOutcome, fmt: str) -> tuple[Path, Path]:
    """Write the master-result file and the render; return their paths (result, report)."""
    folder = _private_directory(_private_directory(data_dir, _REPORTS), outcome.run_id)
    result = folder / "result.json"
    report = folder / f"report.{_EXTENSION[fmt]}"
    _write_private(result, outcome.result_json)
    _write_private(report, outcome.rendered)
    return result, report


def _summary(
    outcome: TriageOutcome, config: LoadedConfig, paths: tuple[Path, Path] | None
) -> dict[str, ResultValue]:
    fields: dict[str, ResultValue] = {
        "record": "summary",
        "status": outcome.status,
        "exit_code": outcome.exit_code,
        "monitoring_class": "success",
        "master_result_hash": outcome.master_hash,
        "candidates": len(outcome.result.candidates),
        "exclusions": len(outcome.result.exclusions),
        "style": config.snapshot.text("output.style"),
        "format": config.snapshot.text("output.format"),
        "verbosity": config.snapshot.text("output.verbosity"),
        "partial_reasons": ",".join(outcome.partial_reasons),
    }
    if paths is None:
        fields["report_written"] = False
        fields["reason_code"] = "report_not_written"
    else:
        fields["report_written"] = True
        fields["result_path"] = str(paths[0])
        fields["report_path"] = str(paths[1])
    return fields


def _emit_lines(outcome: TriageOutcome) -> None:
    number = 0
    for line in outcome.rendered.splitlines():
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


def _spend_fraction(
    outcome: TriageOutcome | None, error: BaseException | None, config: LoadedConfig
) -> float | None:
    """The run's spend over ``spend.cap_per_run`` (a capped run is 1.0); ``None`` if unknown."""
    if isinstance(error, SpendCapReached):
        return 1.0
    cap = config.snapshot.real("spend.cap_per_run")
    if outcome is None or cap <= 0:
        return None
    return outcome.result.coverage.spend_used / cap


async def _triage(parsed: TriageArguments, config: LoadedConfig) -> int:
    run_id = secrets.token_hex(8)
    monitor = start_monitor(config)
    outcome: TriageOutcome | None = None
    failure: BaseException | None = None
    try:
        async with open_triage_services(config) as services:
            outcome = await run_triage(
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
        # After run_triage's run scope has ended: the end-of-run hooks (the telemetry flush) have
        # run, and the services are closed.
        evaluate_run(monitor, run_id, spend_fraction=_spend_fraction(outcome, failure, config))
    if isinstance(failure, PolicyRefusal):
        return _refused(failure, run_id)
    if outcome is None:
        raise RuntimeError("a triage run ended with neither an outcome nor an error")
    return _answer(outcome, config)


def _answer(outcome: TriageOutcome, config: LoadedConfig) -> int:
    fmt = config.snapshot.text("output.format")
    paths: tuple[Path, Path] | None
    try:
        paths = write_reports(config.data_dir, outcome, fmt)
    except OSError as error:
        _log.exception_event("report_not_written", error, reason_code="report_not_written")
        paths = None
    emit_result(COMMAND, _summary(outcome, config, paths), run_id=outcome.run_id)
    if fmt == "terminal":
        _emit_lines(outcome)
    return outcome.exit_code


def run(arguments: Sequence[str], config: LoadedConfig) -> int:
    """Run one triage and return its exit code (see the module docstring)."""
    parsed = parse_arguments(arguments)
    return asyncio.run(_triage(parsed, config), loop_factory=new_event_loop)
