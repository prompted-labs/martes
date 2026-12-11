"""``martes eval SET``: the C-26 runner at the command line (design C-25, C-26).

``SET`` is a set name under the evals root (``martes.eval.sets``), for example
``c26_v1/classifier`` (the gate split; ``c26_v1/classifier:dev`` for the development split). The
command takes no flag. The set is read whole and checked **before** the engine lock is taken or any
call is made; a set that cannot be read is a configuration error (exit 6) naming a closed reason
code and never a member.

It then runs ``martes.eval.run_eval`` over the production services (the engine lock, the keyed
audit chain, the lazy daemon client), one ``member`` record per member as it is judged and one
``summary`` record at the end, all through the result channel. **A record holds identifiers and the
result, never member text** (a recorded decision). The exit code is the report's: ``0`` when every member
passed, ``4`` when any failed or any refusing member was admitted (a C3 miss).

The window of alert observations (``martes.cli.alerts``) takes one observation per invocation, for
the whole eval: its counters are the run's, and the alert evaluation runs after the run.
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Mapping, Sequence
from typing import Final

from martes.cli.alerts import evaluate_run, start_monitor
from martes.config import ConfigInvalid, LoadedConfig
from martes.contracts.eval_verdict import EvalVerdict
from martes.eval import EvalSetInvalid, MemberRecord, load_set, run_eval
from martes.obs import emit_result, new_event_loop
from martes.obs.results import ResultValue
from martes.orchestrate import open_triage_services

__all__ = ["COMMAND", "run"]

COMMAND: Final = "eval"
_SETTING: Final = "cli.eval_set"


def _emit(record: MemberRecord) -> None:
    emit_result(COMMAND, record.fields(), run_id=record.run_id)


def _emit_verdict(row: EvalVerdict) -> None:
    """One limb row as a ``limb`` result record: the ``eval_verdict`` fields and nothing else."""
    fields: dict[str, ResultValue] = dict(row.model_dump(mode="json"))
    fields["record"] = "limb"
    emit_result(COMMAND, fields, run_id=row.run_id)


async def _eval(name: str, config: LoadedConfig) -> int:
    try:
        eval_set = load_set(name)
    except EvalSetInvalid as error:
        raise ConfigInvalid(_SETTING, layer="per_query", reason_code=error.reason_code) from None
    observation_id = secrets.token_hex(8)
    monitor = start_monitor(config)
    try:
        async with open_triage_services(config) as services:
            report = await run_eval(
                eval_set, config, services, on_record=_emit, on_verdict=_emit_verdict
            )
    finally:
        evaluate_run(monitor, observation_id)
    emit_result(COMMAND, report.summary_fields())
    return report.exit_code


def prepare(arguments: Sequence[str]) -> Mapping[str, object]:
    """Check the command line before the configuration is loaded; the command has no per-query
    layer (it takes no flag)."""
    if len(arguments) != 1 or arguments[0].startswith("-"):
        raise ConfigInvalid(
            "cli.arguments",
            layer="per_query",
            reason_code="set_missing" if not arguments else "argument_unknown",
        )
    return {}


def run(arguments: Sequence[str], config: LoadedConfig) -> int:
    """Run the set named by the one argument; return the report's exit code."""
    prepare(arguments)
    return asyncio.run(_eval(arguments[0], config), loop_factory=new_event_loop)
