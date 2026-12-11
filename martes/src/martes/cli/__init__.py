"""C-25 ``cli``: the thin command entry, the exit-code table and ``config show`` (T-4).

``martes <command> [<subcommand>]``. Each start:

1. resolves the command (no arguments, ``help``, ``-h`` or ``--help``: the command list and each
   command's options, which only ``doctor --strict`` has);
2. runs C-01's engine-start sequence (``martes.config.load_config``): a ``ConfigLocked`` or
   ``ConfigInvalid`` there writes one refusal result naming the key or variable, never a value,
   and exits 6. Where the site layer tells the deployment, the data directory is prepared and
   C-23 installed with package log settings first, and every ``ConfigLocked`` gets its
   ``protected_key_violation`` audit row (``martes.cli.startup``); a row that cannot be written
   is reported in the result and the log, and the exit code stays 6. One exception (S-48r): a
   startup-probe refusal carries ``startup_step`` and is not a protected-key violation, so it
   writes no row and names the failed step on its result line;
3. prepares the data directory (``state.prepare_data_directory``; bare host, where the log sink
   lives) and installs C-23 as the owner of every log path with the effective log settings
   (stdout in the container profile, the capped file under the data directory on the bare host);
4. runs the command; a named error maps to its exit code (``martes.cli.exit_codes``).

Results go only through ``martes.obs.emit_result``; nothing prints. The
command list holds only commands that work: a later command is registered by one line in
``COMMANDS``. They are ``ask``, ``triage``, ``eval``, ``ingest``, ``audit verify``, ``config show``
and ``doctor`` (and help). A command that takes flags into the configuration (``ask``,
``triage``) names a ``prepare`` hook: it parses the command line **before** the configuration is
loaded and returns the per-query layer, so the flags are a layer of the effective configuration
like any other.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Final, NoReturn, cast

from martes.cli import ask, audit_verify, config_show, doctor, eval_command, ingest, triage
from martes.cli.exit_codes import ExitCode, exit_code_for, monitoring_class
from martes.cli.startup import AuditOutcome, deployment_of, prepare_data_dir, record_violation
from martes.config import (
    ConfigError,
    ConfigInvalid,
    ConfigLocked,
    ConfigSources,
    Credentials,
    EnvironmentRefused,
    LoadedConfig,
    load_config,
)
from martes.config.environment import Profile
from martes.obs import MartesLogger, emit_result, get_logger, install_logging
from martes.obs.handlers import LevelName
from martes.obs.results import ResultValue
from martes.state import DataDirectory, StateError

__all__ = ["COMMANDS", "CommandSpec", "main", "run"]

Handler = Callable[[Sequence[str], LoadedConfig], int]
# Parses a command line before the configuration is loaded: the per-query layer it sets, or a
# ``ConfigInvalid`` (a usage error, exit 6). It must never put an argument in the error.
Prepare = Callable[[Sequence[str]], Mapping[str, object]]


@dataclass(frozen=True)
class CommandSpec:
    """A registered command: its words, its handler, and whether it takes further arguments."""

    words: tuple[str, ...]
    handler: Handler
    takes_arguments: bool = False
    options: tuple[str, ...] = ()
    prepare: Prepare | None = None

    @property
    def result_name(self) -> str:
        return "_".join(self.words)


COMMANDS: Final[Mapping[tuple[str, ...], CommandSpec]] = MappingProxyType(
    {
        spec.words: spec
        for spec in (
            CommandSpec(
                ("ask",),
                ask.run,
                takes_arguments=True,
                options=ask.FLAGS,
                prepare=ask.per_query_layer,
            ),
            CommandSpec(
                ("triage",),
                triage.run,
                takes_arguments=True,
                options=triage.FLAGS,
                prepare=triage.per_query_layer,
            ),
            CommandSpec(
                ("eval",), eval_command.run, takes_arguments=True, prepare=eval_command.prepare
            ),
            CommandSpec(
                ("ingest",),
                ingest.run,
                takes_arguments=True,
                options=ingest.FLAGS,
                prepare=ingest.prepare,
            ),
            CommandSpec(("audit", "verify"), audit_verify.run),
            CommandSpec(("config", "show"), config_show.run),
            CommandSpec(("doctor",), doctor.run, takes_arguments=True, options=doctor.OPTIONS),
        )
    }
)

_HELP_WORDS: Final = frozenset({"help", "-h", "--help"})
_VARIABLE_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_COMPONENT: Final = "martes.cli"
_STEP_NAME: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")


def _startup_step(exc: BaseException) -> str | None:
    """The failed startup step when the error is a probe refusal, else ``None``.

    A ``ConfigLocked`` the startup probe raised -- the boot refusal and the artifact-write
    refusal alike -- carries ``startup_step`` (``martes.obs.startup_probe``). The result line
    names the failed step with it, and no ``protected_key_violation`` row is ever written for
    it: a probe failure is not a protected-key violation.
    """
    step = getattr(exc, "startup_step", None)
    return step if isinstance(step, str) and _STEP_NAME.fullmatch(step) else None


def _resolve(words: tuple[str, ...]) -> tuple[CommandSpec, tuple[str, ...]] | None:
    for length in range(len(words), 0, -1):
        spec = COMMANDS.get(words[:length])
        if spec is not None:
            return spec, words[length:]
    return None


def _take_site_option(words: tuple[str, ...]) -> tuple[tuple[str, ...], Path | None]:
    """The global ``--site PATH`` option, removed from ``words`` (``--site=PATH`` accepted).

    The site layer is otherwise fixed at ``/etc/martes/site.toml``; on a host where that path is
    not writable the operator names the file instead. An explicit path here overrides the
    ``sources`` argument's site, so the flag an operator typed always wins.
    """
    kept: list[str] = []
    site: Path | None = None
    index = 0
    while index < len(words):
        word = words[index]
        if word == "--site":
            if index + 1 >= len(words):
                raise ConfigInvalid(
                    "cli.arguments", layer="per_query", reason_code="argument_unknown"
                )
            site = Path(words[index + 1])
            index += 2
            continue
        if word.startswith("--site="):
            site = Path(word.split("=", 1)[1])
            index += 1
            continue
        kept.append(word)
        index += 1
    return tuple(kept), site


def _command_list() -> str:
    return ", ".join(" ".join(words) for words in sorted(COMMANDS))


def _option_list() -> str:
    per_command = ", ".join(
        f"{' '.join(words)} {option}"
        for words, spec in sorted(COMMANDS.items())
        for option in spec.options
    )
    return f"--site PATH (all commands), {per_command}"


def _usage_error(reason_code: str, setting: str = "cli.arguments") -> int:
    error = ConfigInvalid(setting, layer="per_query", reason_code=reason_code)
    emit_result(
        "usage",
        {
            "status": "refused",
            "error_type": type(error).__name__,
            "setting": error.key,
            "reason_code": error.reason_code,
            "commands": _command_list(),
            "exit_code": error.exit_code,
            "monitoring_class": monitoring_class(error.exit_code),
        },
    )
    return error.exit_code


def _refusal_fields(error: ConfigError) -> dict[str, ResultValue]:
    fields: dict[str, ResultValue] = {
        "status": "refused",
        "error_type": type(error).__name__,
        "setting": error.key,
        "layer": error.layer,
        "reason_code": error.reason_code,
        "exit_code": error.exit_code,
        "monitoring_class": monitoring_class(error.exit_code),
    }
    if isinstance(error, EnvironmentRefused):
        names = [n if _VARIABLE_NAME.fullmatch(n) else "unnamed_variable" for n in error.names]
        fields["refused_variables"] = ",".join(names)
    return fields


def _failure_fields(exc: BaseException, code: int, reason_code: str) -> dict[str, ResultValue]:
    own = getattr(exc, "reason_code", None)
    fields: dict[str, ResultValue] = {
        "status": "failed",
        "error_type": type(exc).__name__,
        "reason_code": own if isinstance(own, str) and own.isidentifier() else reason_code,
        "exit_code": code,
        "monitoring_class": monitoring_class(code),
    }
    step = _startup_step(exc)
    if step is not None:
        fields["startup_step"] = step  # the line names the failed step
    return fields


def _install_logging(config: LoadedConfig, directory: DataDirectory | None) -> None:
    snapshot = config.snapshot
    install_logging(
        deployment=config.profile,
        data_dir=directory.root if directory is not None else None,
        level=cast(LevelName, snapshot.text("log_level")),
        max_bytes=snapshot.number("log.max_bytes"),
        backups=snapshot.number("log.backups"),
    )


def _refusal_logging(profile: Profile, directory: DataDirectory | None) -> MartesLogger | None:
    """C-23 with package log settings for a refused start, where a sink exists; else ``None``."""
    try:
        if profile == "container":
            install_logging(deployment="container")
        elif directory is not None:
            install_logging(deployment="bare_host", data_dir=directory.root)
        else:
            return None
    except (OSError, ValueError):
        return None
    return get_logger(_COMPONENT)


def _audit_fields(outcome: AuditOutcome) -> dict[str, ResultValue]:
    fields: dict[str, ResultValue] = {"audit_row": "written" if outcome.written else "not_written"}
    if outcome.written:
        fields["audit_rows"] = outcome.rows
    else:
        fields["audit_reason_code"] = outcome.reason_code
    return fields


def _violation_error(error: BaseException) -> ConfigLocked | None:
    """The refusal that writes a ``protected_key_violation`` row, or ``None``.

    One predicate, both refusal paths: a ``ConfigLocked`` writes a row unless it is
    a startup-probe refusal, which carries ``startup_step`` and is not a protected key, so it
    writes no row and names the failed step on its result line.
    """
    if isinstance(error, ConfigLocked) and _startup_step(error) is None:
        return error
    return None


def _violation_outcome(
    violation: ConfigLocked | None,
    *,
    credentials: Credentials | None,
    directory: DataDirectory | None,
    log: MartesLogger | None,
    key_file: Path | None,
) -> tuple[dict[str, ResultValue], str | None]:
    """The audit fields and the row's run id for a violation; ``({}, None)`` for a probe refusal."""
    if violation is None:
        return {}, None
    outcome = record_violation(
        violation,
        credentials=credentials,
        directory=directory,
        log=log,
        key_file=key_file,
    )
    return _audit_fields(outcome), outcome.run_id


def _refused(spec: CommandSpec, error: ConfigError) -> int:
    """A refused start: log where a sink exists, write the violation row, one result line."""
    facts = error.startup
    deployment = deployment_of(facts)
    directory: DataDirectory | None = None
    log: MartesLogger | None = None
    if deployment is not None:
        profile, data_dir, home_default = deployment
        try:
            directory = prepare_data_dir(data_dir, home_default=home_default)
        except (StateError, OSError):
            directory = None
        log = _refusal_logging(profile, directory)
    if log is not None:
        log.exception_event("config_refused", error, reason_code=error.reason_code)
    fields = _refusal_fields(error)
    audit_fields, run_id = _violation_outcome(
        _violation_error(error),
        credentials=facts.credentials if facts is not None else None,
        directory=directory,
        log=log,
        key_file=facts.audit_key_file if facts is not None else None,
    )
    fields.update(audit_fields)
    emit_result(spec.result_name, fields, run_id=run_id)
    return error.exit_code


def run(argv: Sequence[str], sources: ConfigSources | None = None) -> int:
    """Run one CLI invocation and return its exit code (T-4 table)."""
    words = tuple(argv)
    try:
        words, site_path = _take_site_option(words)
    except ConfigInvalid as error:
        return _usage_error(error.reason_code)
    if site_path is not None:
        sources = replace(ConfigSources() if sources is None else sources, site_path=site_path)
    if not words or words[0] in _HELP_WORDS:
        emit_result(
            "help",
            {
                "usage": "martes <command> [option]",
                "commands": _command_list(),
                "options": _option_list(),
            },
        )
        return int(ExitCode.COMPLETE)
    resolved = _resolve(words)
    if resolved is None:
        return _usage_error("command_unknown")
    spec, rest = resolved
    if rest and not spec.takes_arguments:
        return _usage_error("argument_unknown")
    if spec.prepare is not None:
        try:
            per_query = spec.prepare(rest)
        except ConfigInvalid as error:
            return _usage_error(error.reason_code, error.key)
        if per_query:
            sources = replace(ConfigSources() if sources is None else sources, per_query=per_query)
    try:
        config = load_config(sources)
    except ConfigError as error:
        return _refused(spec, error)
    directory: DataDirectory | None = None
    try:
        if config.profile == "bare_host":
            # The bare-host log sink lives in it.
            directory = prepare_data_dir(
                config.data_dir, home_default=config.data_dir_is_home_default
            )
        _install_logging(config, directory)
    except StateError as exc:
        code = exit_code_for(exc)
        emit_result(spec.result_name, _failure_fields(exc, code, "data_dir_unavailable"))
        return code
    except (OSError, ValueError) as exc:
        code = int(ExitCode.DEPENDENCY_UNAVAILABLE)
        emit_result(spec.result_name, _failure_fields(exc, code, "log_sink_unavailable"))
        return code
    log = get_logger(_COMPONENT)
    log.info("config_loaded")
    try:
        return spec.handler(rest, config)
    except Exception as exc:
        code = exit_code_for(exc)
        log.exception_event("command_failed", exc, reason_code="command_failed")
        fields = _failure_fields(exc, code, "command_failed")
        violation = _violation_error(exc)
        key_file: Path | None = None
        if violation is not None:
            if directory is None:
                try:
                    directory = prepare_data_dir(
                        config.data_dir, home_default=config.data_dir_is_home_default
                    )
                except (StateError, OSError):
                    directory = None
            key_file = Path(config.snapshot.text("audit.key_file"))
        audit_fields, run_id = _violation_outcome(
            violation,
            credentials=config.credentials,
            directory=directory,
            log=log,
            key_file=key_file,
        )
        fields.update(audit_fields)
        emit_result(spec.result_name, fields, run_id=run_id)
        return code


def main() -> NoReturn:
    """The ``martes`` entry point."""
    sys.exit(run(sys.argv[1:]))
