"""The CLI exit-code table (design T-4 "CLI (C-25)": exit codes and monitoring classes).

Named errors map to their exit code by class name, so the CLI needs no import of the component
that defines an error. Only the errors whose code the design states are mapped. Any other
exception is an internal error, exit 70 (``EX_SOFTWARE``, as the C-23 fd filter uses for its own
failures): outside the product table, so a monitor never reads it as a product outcome.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import IntEnum
from types import MappingProxyType
from typing import Final

__all__ = [
    "INTERNAL_ERROR",
    "MONITORING_CLASSES",
    "NAMED_ERROR_EXIT_CODES",
    "ExitCode",
    "exit_code_for",
    "monitoring_class",
]


class ExitCode(IntEnum):
    """T-4 "Exit codes"."""

    COMPLETE = 0
    PARTIAL_ANSWER = 1
    POLICY_REFUSAL = 2
    DEPENDENCY_UNAVAILABLE = 3
    TYPED_OUTPUT_FAILURE = 4
    ENGINE_BUSY = 5
    CONFIGURATION_ERROR = 6
    SPEND_CAP_REACHED = 7
    QUOTA_EXHAUSTED = 8


INTERNAL_ERROR: Final = 70
# The product exit codes a named error may carry itself (2 to 8; 0 and 1 are answers).
_OWN_MIN: Final = int(ExitCode.POLICY_REFUSAL)
_OWN_MAX: Final = int(ExitCode.QUOTA_EXHAUSTED)

NAMED_ERROR_EXIT_CODES: Final[Mapping[str, ExitCode]] = MappingProxyType(
    {
        "PolicyRefusal": ExitCode.POLICY_REFUSAL,
        "DependencyUnavailable": ExitCode.DEPENDENCY_UNAVAILABLE,
        "DependencyAuthFailed": ExitCode.DEPENDENCY_UNAVAILABLE,
        "DependencyRateLimited": ExitCode.DEPENDENCY_UNAVAILABLE,
        "EgressRefused": ExitCode.DEPENDENCY_UNAVAILABLE,
        "ModelUnavailable": ExitCode.DEPENDENCY_UNAVAILABLE,
        "StoreUnavailable": ExitCode.DEPENDENCY_UNAVAILABLE,
        "TypedOutputFailed": ExitCode.TYPED_OUTPUT_FAILURE,
        "ValidationFailed": ExitCode.TYPED_OUTPUT_FAILURE,
        # A document-pass refusal (S88): the same exit as ``PassContentRefused``, so the run row
        # and the process exit agree. ``PassContentRefused`` sits in ``_BY_CLASS`` only, which is
        # a pre-existing asymmetry; this class is in both tables on purpose.
        "DocumentPassRefused": ExitCode.TYPED_OUTPUT_FAILURE,
        "ContractInvalid": ExitCode.TYPED_OUTPUT_FAILURE,
        "DossierError": ExitCode.TYPED_OUTPUT_FAILURE,
        "HazardError": ExitCode.TYPED_OUTPUT_FAILURE,
        "RankInputInvalid": ExitCode.TYPED_OUTPUT_FAILURE,
        "EvidenceQueryUnderspecified": ExitCode.TYPED_OUTPUT_FAILURE,
        "EngineBusy": ExitCode.ENGINE_BUSY,
        "ConfigError": ExitCode.CONFIGURATION_ERROR,
        "ConfigLocked": ExitCode.CONFIGURATION_ERROR,
        "ConfigInvalid": ExitCode.CONFIGURATION_ERROR,
        "ModelIdentityChanged": ExitCode.CONFIGURATION_ERROR,
        # The O-SEC-3 egress gate's refusal (S32). Registered by name only; the class carries
        # its own ``exit_code = 6`` and no ``ExitCode`` member is added for it.
        "OaEgressRefused": ExitCode.CONFIGURATION_ERROR,
        "DataDirectoryUnsafe": ExitCode.CONFIGURATION_ERROR,
        # The state migration's refusal (S63): its own name at exit 6, while the generic
        # ``SchemaMismatch`` below stays off this table and falls through to 70.
        "StateMigrationRefused": ExitCode.CONFIGURATION_ERROR,
        "EgressPolicyInvalid": ExitCode.CONFIGURATION_ERROR,
        "AuditKeyMissing": ExitCode.CONFIGURATION_ERROR,
        "AuditKeyUnreadable": ExitCode.CONFIGURATION_ERROR,
        "AuditKeyInvalid": ExitCode.CONFIGURATION_ERROR,
        "TelemetryConfigError": ExitCode.CONFIGURATION_ERROR,
        "UnknownSecretVariable": ExitCode.CONFIGURATION_ERROR,
        "SpendCapReached": ExitCode.SPEND_CAP_REACHED,
        "DependencyQuotaExhausted": ExitCode.QUOTA_EXHAUSTED,
    }
)
# ``classifier_unavailable`` is still a refusal with no remote call, but exits 3 (T-4).
_CLASSIFIER_UNAVAILABLE: Final = "classifier_unavailable"

MONITORING_CLASSES: Final[Mapping[int, str]] = MappingProxyType(
    {
        ExitCode.COMPLETE: "success",
        ExitCode.PARTIAL_ANSWER: "success",
        ExitCode.POLICY_REFUSAL: "policy_outcome",
        ExitCode.ENGINE_BUSY: "contention",
        ExitCode.DEPENDENCY_UNAVAILABLE: "operational_alert",
        ExitCode.TYPED_OUTPUT_FAILURE: "operational_alert",
        ExitCode.CONFIGURATION_ERROR: "operational_alert",
        ExitCode.SPEND_CAP_REACHED: "operational_alert",
        ExitCode.QUOTA_EXHAUSTED: "operational_alert",
    }
)


def exit_code_for(exc: BaseException) -> int:
    """The exit code for an exception: its named error's code, else ``INTERNAL_ERROR``.

    A named error that carries its own integer ``exit_code`` in the product table (2 to 8:
    ``DossierError``, ``HazardError``, ``PolicyRefusal``, ``SpendCapReached``) keeps it, the way
    ``martes.orchestrate.failure`` reads it; a bool, a string or a code outside the table is
    ignored. An unnamed exception never reads the attribute: it is an internal error.
    """
    for cls in type(exc).__mro__:
        code = NAMED_ERROR_EXIT_CODES.get(cls.__name__)
        if code is None:
            continue
        if code is ExitCode.POLICY_REFUSAL and getattr(exc, "category", None) == (
            _CLASSIFIER_UNAVAILABLE
        ):
            return int(ExitCode.DEPENDENCY_UNAVAILABLE)
        own = getattr(exc, "exit_code", None)
        if type(own) is int and _OWN_MIN <= own <= _OWN_MAX:
            return own
        return int(code)
    return INTERNAL_ERROR


def monitoring_class(code: int) -> str:
    """The T-4 monitoring class of an exit code (``internal_error`` outside the table)."""
    return MONITORING_CLASSES.get(code, "internal_error")
