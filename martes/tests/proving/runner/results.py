"""Reading CLI output: ``martes.result/1`` lines, through the schema package's validators.

A recorded change (items 1 and 6): CLI results are written only as ``martes.result/1`` lines
(``martes.obs.emit_result``), and every test that inspects CLI output checks result lines
against that schema. Nothing here scrapes free text: each line is classified by
``martes.obs.schema.validate_result_line`` or ``validate_log_line``, and parsed with the same
strict JSON reader (``parse_json_strict``: no duplicate keys, no NaN). A line that is neither is
counted as ``unadmitted``; its content is not kept.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from martes.obs.schema import parse_json_strict, validate_log_line, validate_result_line
from proving.runner.errors import RunnerRefused

__all__ = ["CliOutput", "ResultLine", "parse_cli_output"]

_MAX_LINE_BYTES: Final = 1 << 20


@dataclass(frozen=True)
class ResultLine:
    """One validated ``martes.result/1`` record."""

    command: str
    ts: str
    run_id: str | None
    fields: Mapping[str, str | int | float | bool | None]


@dataclass(frozen=True)
class CliOutput:
    results: tuple[ResultLine, ...]
    log_records: tuple[Mapping[str, Any], ...]
    unadmitted: int

    def only(self, command: str) -> ResultLine:
        """The single result line of ``command``; refuses none or several."""
        found = [r for r in self.results if r.command == command]
        if len(found) != 1:
            raise RunnerRefused("result_line_not_unique", command)
        return found[0]


def _result_line(record: Mapping[str, Any]) -> ResultLine:
    run_id = record.get("run_id")
    return ResultLine(
        command=str(record["command"]),
        ts=str(record["ts"]),
        run_id=run_id if isinstance(run_id, str) else None,
        fields=MappingProxyType(dict(record["fields"])),
    )


def parse_cli_output(data: bytes) -> CliOutput:
    """Classify every line of a captured stream (one trailing newline per line)."""
    results: list[ResultLine] = []
    logs: list[Mapping[str, Any]] = []
    unadmitted = 0
    for raw in data.split(b"\n"):
        if not raw:
            continue
        if len(raw) > _MAX_LINE_BYTES:
            unadmitted += 1
            continue
        if not validate_result_line(raw):
            results.append(_result_line(parse_json_strict(raw.decode("utf-8"))))
        elif not validate_log_line(raw):
            logs.append(MappingProxyType(parse_json_strict(raw.decode("utf-8"))))
        else:
            unadmitted += 1
    return CliOutput(tuple(results), tuple(logs), unadmitted)
