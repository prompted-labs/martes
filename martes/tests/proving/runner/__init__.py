"""The proving runner (plan S-12b; CP-D1; CP-D0 § 1, C3, C5). Test code only: lives under
``martes/tests/``, which the engine image never holds; imported as ``proving.runner``.

* ``ProvingSession`` -- one run: run id, canary environment, record, launcher, audit writer;
* ``RunRecord`` -- run id, UTC date, versions, model strings, image ids, key ids, results;
* ``CanaryEnvironment`` / ``require_canary_environment`` -- canary values; the N3-6 rule;
* ``ComposeLauncher`` -- canary-only Compose commands (never reads ``martes/deploy/.env``);
* ``parse_cli_output`` -- ``martes.result/1`` lines through the schema validators;
* ``ExclusiveWindow`` / ``count_equality`` -- the A15 windows and PT-1 (c)'s three terms.
"""

from proving.runner.canary_env import (
    CANARY_CREDENTIALS,
    CANARY_PREFIX,
    CREDENTIAL_VARIABLES,
    SECRETS_FILE_VARIABLE,
    CanaryEnvironment,
    credential_values,
    request_text_canary,
    require_canary_environment,
)
from proving.runner.compose import (
    BUILT_IMAGES,
    COMPOSE_FILE,
    DEFAULT_SECRETS_FILE,
    SECRETS_FILE_CREDENTIALS,
    SECRETS_FILE_STEPS,
    CommandResult,
    CommandRunner,
    CommandTimeout,
    ComposeInvocation,
    ComposeLauncher,
    ContainerCleanupFailed,
    InputCommandRunner,
    PublishedPorts,
    ServiceState,
    SessionHalt,
    subprocess_runner,
)
from proving.runner.errors import RunnerRefused
from proving.runner.ids import check_run_id, check_step_id, new_run_id
from proving.runner.real_key import (
    REAL_KEY_FIELDS,
    REAL_KEY_OUTCOMES,
    RealKeyCount,
    parse_real_key_result,
    real_key_count,
)
from proving.runner.record import RUN_RECORD_SCHEMA, RunRecord
from proving.runner.results import CliOutput, ResultLine, parse_cli_output
from proving.runner.session import ProvingSession
from proving.runner.windows import (
    PRECONDITION,
    AccessLineTerm,
    CountEquality,
    ExclusiveWindow,
    Interval,
    OffLaneRun,
    count_equality,
    ledger_counts,
    zone_counts,
)

__all__ = [
    "BUILT_IMAGES",
    "REAL_KEY_FIELDS",
    "REAL_KEY_OUTCOMES",
    "InputCommandRunner",
    "CommandTimeout",
    "ContainerCleanupFailed",
    "SessionHalt",
    "PublishedPorts",
    "ServiceState",
    "RealKeyCount",
    "parse_real_key_result",
    "real_key_count",
    "CANARY_CREDENTIALS",
    "CANARY_PREFIX",
    "COMPOSE_FILE",
    "CREDENTIAL_VARIABLES",
    "PRECONDITION",
    "RUN_RECORD_SCHEMA",
    "SECRETS_FILE_VARIABLE",
    "DEFAULT_SECRETS_FILE",
    "SECRETS_FILE_CREDENTIALS",
    "SECRETS_FILE_STEPS",
    "AccessLineTerm",
    "CanaryEnvironment",
    "CliOutput",
    "CommandResult",
    "CommandRunner",
    "ComposeInvocation",
    "ComposeLauncher",
    "CountEquality",
    "ExclusiveWindow",
    "Interval",
    "OffLaneRun",
    "ProvingSession",
    "ResultLine",
    "RunRecord",
    "RunnerRefused",
    "check_run_id",
    "check_step_id",
    "count_equality",
    "credential_values",
    "ledger_counts",
    "new_run_id",
    "parse_cli_output",
    "request_text_canary",
    "require_canary_environment",
    "subprocess_runner",
    "zone_counts",
]
