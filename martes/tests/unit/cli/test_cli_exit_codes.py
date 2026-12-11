"""The CLI exit-code table (design T-4 "Exit codes" and monitoring classes; S-04)."""

from __future__ import annotations

import pytest

from martes.cli.exit_codes import (
    INTERNAL_ERROR,
    ExitCode,
    exit_code_for,
    monitoring_class,
)
from martes.config import ConfigInvalid, ConfigLocked, EnvironmentRefused


def test_the_table_matches_the_design() -> None:
    assert [(code.name, int(code)) for code in ExitCode] == [
        ("COMPLETE", 0),
        ("PARTIAL_ANSWER", 1),
        ("POLICY_REFUSAL", 2),
        ("DEPENDENCY_UNAVAILABLE", 3),
        ("TYPED_OUTPUT_FAILURE", 4),
        ("ENGINE_BUSY", 5),
        ("CONFIGURATION_ERROR", 6),
        ("SPEND_CAP_REACHED", 7),
        ("QUOTA_EXHAUSTED", 8),
    ]


def test_configuration_errors_exit_6() -> None:
    assert (
        exit_code_for(ConfigLocked("log_level", layer="scientist", reason_code="site_locked")) == 6
    )
    assert exit_code_for(ConfigInvalid("site", layer="site", reason_code="layer_not_toml")) == 6
    assert exit_code_for(EnvironmentRefused(("OLLAMA_HOST",))) == 6


def _named(name: str, **attributes: object) -> Exception:
    """An exception of a class with the design's error name (mapped by name, not by import)."""
    cls: type[Exception] = type(name, (Exception,), {})
    exc = cls()
    for key, value in attributes.items():
        setattr(exc, key, value)
    return exc


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("PolicyRefusal", 2),
        ("DependencyUnavailable", 3),
        ("DependencyAuthFailed", 3),
        ("ModelUnavailable", 3),
        ("StoreUnavailable", 3),
        ("TypedOutputFailed", 4),
        ("ValidationFailed", 4),
        ("EngineBusy", 5),
        ("ModelIdentityChanged", 6),
        ("DataDirectoryUnsafe", 6),
        ("SpendCapReached", 7),
        ("DependencyQuotaExhausted", 8),
    ],
)
def test_named_errors_map_by_name(name: str, code: int) -> None:
    assert exit_code_for(_named(name)) == code


@pytest.mark.parametrize(
    ("name", "code"),
    [
        # FU-M0-34: the M0 operator-visible refusals that used to fall through to 70.
        ("DependencyRateLimited", 3),
        ("EgressRefused", 3),
        ("ConfigError", 6),
        ("EgressPolicyInvalid", 6),
        ("AuditKeyMissing", 6),
        ("AuditKeyUnreadable", 6),
        ("AuditKeyInvalid", 6),
        ("TelemetryConfigError", 6),
        ("UnknownSecretVariable", 6),
        # The stage-input errors C-19 raises (the run-row table in orchestrate.failure agrees).
        ("ContractInvalid", 4),
        ("DossierError", 4),
        ("HazardError", 4),
        ("RankInputInvalid", 4),
        ("EvidenceQueryUnderspecified", 4),
    ],
)
def test_the_fu_m0_34_remap_and_the_stage_input_errors(name: str, code: int) -> None:
    assert exit_code_for(_named(name)) == code
    assert monitoring_class(code) == "operational_alert"


def test_the_real_classes_the_remap_names_are_mapped_through_their_bases() -> None:
    from martes.audit import AuditKeyInvalid, AuditKeyMissing, AuditKeyUnreadable
    from martes.egress import DependencyRateLimited, EgressPolicyInvalid, EgressRefused
    from martes.obs.redaction import UnknownSecretVariable
    from martes.obs.telemetry import TelemetryAlreadyConfigured

    assert exit_code_for(DependencyRateLimited("materials_project")) == 3
    assert exit_code_for(EgressRefused("denied", zone="service")) == 3
    assert exit_code_for(EgressPolicyInvalid("policy_invalid")) == 6
    assert exit_code_for(AuditKeyMissing()) == 6
    assert exit_code_for(AuditKeyUnreadable("key_file_unreadable")) == 6
    assert exit_code_for(AuditKeyInvalid()) == 6
    assert exit_code_for(TelemetryAlreadyConfigured("again")) == 6  # via its base
    assert exit_code_for(UnknownSecretVariable("x")) == 6


def test_the_unnamed_neighbours_of_the_remap_stay_internal() -> None:
    from martes.egress import EgressError
    from martes.obs.context import RunAlreadyActive

    assert exit_code_for(EgressError("fault")) == INTERNAL_ERROR
    assert exit_code_for(RunAlreadyActive("nested")) == INTERNAL_ERROR


@pytest.mark.parametrize(
    "name", ["DossierError", "HazardError", "PolicyRefusal", "SpendCapReached"]
)
def test_a_named_error_keeps_its_own_product_exit_code(name: str) -> None:
    assert exit_code_for(_named(name, exit_code=4)) == 4
    assert exit_code_for(_named(name, exit_code=7)) == 7


@pytest.mark.parametrize("own", [True, "4", 0, 1, 9, 70, None, 4.0])
def test_an_own_exit_code_outside_the_product_table_is_ignored(own: object) -> None:
    assert exit_code_for(_named("DossierError", exit_code=own)) == 4


def test_an_unnamed_error_never_reads_an_own_exit_code() -> None:
    assert exit_code_for(_named("SomethingElse", exit_code=4)) == INTERNAL_ERROR


def test_subclasses_inherit_the_code_and_classifier_unavailable_exits_3() -> None:
    base = type("EngineBusy", (Exception,), {})
    sub = type("LockHeldElsewhere", (base,), {})
    assert exit_code_for(sub()) == 5
    assert exit_code_for(_named("PolicyRefusal", category="classifier_unavailable")) == 3
    assert exit_code_for(_named("PolicyRefusal", category="dual_use")) == 2


def test_anything_else_is_an_internal_error_outside_the_table() -> None:
    assert exit_code_for(RuntimeError("boom")) == INTERNAL_ERROR == 70
    assert monitoring_class(INTERNAL_ERROR) == "internal_error"


def test_monitoring_classes() -> None:
    assert monitoring_class(0) == monitoring_class(1) == "success"
    assert monitoring_class(2) == "policy_outcome"
    assert monitoring_class(5) == "contention"
    assert {monitoring_class(code) for code in (3, 4, 6, 7, 8)} == {"operational_alert"}
