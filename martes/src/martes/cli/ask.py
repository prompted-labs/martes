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

**Registering this module is the wiring step's** (BW-2): it adds ``ask`` to
``martes.cli``'s command table and supplies the real ``AskServices`` bindings (A-TD). Until it
does, an ask run without injected services refuses with a fixed configuration error (exit 6)
rather than running half-wired.

**What the command writes.** The answer record is one ``martes.result/1`` ``summary`` line:
status, exit code, the answer status and sufficiency, the sentence and evidence counts, and the
run's spend. With ``--format terminal`` the answer text is also written as ``line`` records, one
per line, each passing the public terminal finalizer (``finalize_terminal_text``) — a control
sequence in a model sentence never reaches the terminal. The report files (``result/3`` under
``reports/<run_id>/``) are the result-assembly lane's tail (B0S/BW-2) and are not written here.

**A refusal** is one ``refused`` record carrying the category, the refusal id and the fixed
refusal text (exit 2; exit 3 for ``classifier_unavailable``). A withheld answer ends the run
exit 4 with its summary record; every other failure is the CLI's generic failure record with the
named error's exit code.
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from martes.cli.alerts import evaluate_run, start_monitor
from martes.cli.exit_codes import monitoring_class
from martes.config import ConfigInvalid, LoadedConfig
from martes.obs import emit_result, new_event_loop
from martes.obs.results import ResultValue
from martes.orchestrate import SpendCapReached
from martes.orchestrate.ask import AskOptions, AskOutcome, AskServices, run_ask
from martes.policy import PolicyRefusal
from martes.render.engine import finalize_terminal_text

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

__all__ = [
    "COMMAND",
    "FLAG_KEYS",
    "FLAGS",
    "AskArguments",
    "parse_arguments",
    "per_query_layer",
    "run",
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
_NO_BINDINGS: Final = "ask_bindings_absent"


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
    """The run's services: the caller's own, or the wiring step's real bindings (BW-2)."""
    if supplied is not None:
        yield supplied
        return
    from martes.orchestrate import compose

    opener = getattr(compose, "open_ask_services", None)
    if not callable(opener):
        raise ConfigInvalid(_ARGUMENTS_KEY, layer="per_query", reason_code=_NO_BINDINGS)
    async with opener(config) as opened:
        yield opened


def _summary(outcome: AskOutcome) -> dict[str, ResultValue]:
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
    }
    if outcome.answer.reason is not None:
        fields["reason_code"] = "answer_withheld"
        fields["failure_codes"] = ",".join(outcome.failure_codes)
    return fields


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
    emit_result(COMMAND, _summary(outcome), run_id=outcome.run_id)
    if config.snapshot.text("output.format") == "terminal":
        _emit_lines(outcome.text)
    return outcome.exit_code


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
