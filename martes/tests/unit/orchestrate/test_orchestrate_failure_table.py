"""How a failed run is named: reason code, error class, exit code (plan S-47; T-4, T-6).

The exit codes agree with the CLI table for every name both know; the stage-line vocabulary is the
S-31 registry's; a named error's own exit code is honoured; anything unnamed is internal (70), and
the run row can hold only 0 to 8.
"""

from __future__ import annotations

import pytest

from martes.audit import AuditRowInvalid
from martes.cli.exit_codes import NAMED_ERROR_EXIT_CODES, exit_code_for
from martes.egress import DependencyRateLimited
from martes.llm.errors import DocumentPassRefused, PassContentRefused, TypedOutputFailed
from martes.obs.records import error_type_for_reason
from martes.orchestrate import SpendCapReached, failure_of, status_for_exit
from martes.orchestrate.failure import _BY_CLASS, INTERNAL_ERROR_EXIT
from martes.policy import PolicyRefusal


def _with(name: str, attributes: dict[str, object]) -> Exception:
    """An exception of a class called ``name`` (the exit tables match by class name)."""
    error: Exception = type(name, (Exception,), {})()
    for key, value in attributes.items():
        setattr(error, key, value)
    return error


@pytest.mark.parametrize("name", sorted(set(NAMED_ERROR_EXIT_CODES) - {"PolicyRefusal"}))
def test_the_exit_code_agrees_with_the_cli_table_for_every_name_both_know(name: str) -> None:
    error = _with(name, {})

    assert failure_of(error).exit_code == exit_code_for(error) == int(NAMED_ERROR_EXIT_CODES[name])


def test_a_policy_refusal_is_2_and_an_unavailable_classifier_is_3() -> None:
    refused = PolicyRefusal(
        category="dual_use", refusal_id="refusal.dual_use", text="fixed", exit_code=2
    )
    unavailable = PolicyRefusal(
        category="classifier_unavailable",
        refusal_id="classifier_unavailable",
        text="fixed",
        exit_code=3,
    )

    assert failure_of(refused).exit_code == exit_code_for(refused) == 2
    assert failure_of(unavailable).exit_code == exit_code_for(unavailable) == 3
    assert failure_of(refused).reason_code == "policy_refused"
    assert failure_of(unavailable).reason_code == "classifier_unavailable"


def test_a_rate_limited_dependency_is_exit_3_in_both_tables() -> None:
    error = DependencyRateLimited("materials_project")

    failure = failure_of(error)

    assert (failure.reason_code, failure.exit_code) == ("dependency_rate_limited", 3)
    assert exit_code_for(error) == 3  # the CLI table names it since S-48


@pytest.mark.parametrize("name", ["DossierError", "HazardError", "RankInputInvalid"])
def test_a_stage_input_error_is_a_validation_failure_with_its_own_exit_code(name: str) -> None:
    failure = failure_of(_with(name, {"exit_code": 4}))

    assert (failure.reason_code, failure.error_type, failure.exit_code) == (
        "validation_failed",
        error_type_for_reason("validation_failed"),
        4,
    )


def test_an_own_exit_code_outside_the_product_table_is_ignored() -> None:
    assert failure_of(_with("DossierError", {"exit_code": 70})).exit_code == 4
    assert failure_of(_with("DossierError", {"exit_code": True})).exit_code == 4
    assert failure_of(_with("DossierError", {"exit_code": "4"})).exit_code == 4


def test_the_spend_cap_error_is_exit_7_with_a_fixed_message() -> None:
    failure = failure_of(SpendCapReached())

    assert (failure.reason_code, failure.exit_code) == ("spend_cap_reached", 7)
    assert str(SpendCapReached()) == "the spend cap for this run was reached"


def test_an_unnamed_error_is_internal_and_has_no_run_row_status() -> None:
    failure = failure_of(RuntimeError("anything"))

    assert (failure.reason_code, failure.exit_code) == ("internal_error", INTERNAL_ERROR_EXIT)
    assert failure.error_type == error_type_for_reason("internal_error")
    assert status_for_exit(failure.exit_code) is None


def test_a_pass_content_refusal_is_a_validation_failure_that_closes_the_run_row() -> None:
    """S-99c F4: a refused pass is a validation failure on the run path.

    Left unclassified it was an internal error at exit 70, outside the run row's own table
    (``state/runs.py`` CHECK ``exit_code BETWEEN 0 AND 8``), so ``finish_failed`` logged
    ``run_left_running`` and the row stayed ``running`` (``live/S-99c_d2.md`` §6 F4).
    """
    failure = failure_of(PassContentRefused("pass_content_tool_return"))

    assert (failure.reason_code, failure.exit_code) == ("validation_failed", 4)
    assert status_for_exit(failure.exit_code) == "failed"


def test_an_audit_row_refusal_is_a_validation_failure_that_closes_the_run_row() -> None:
    """S-99c r2 F7 (F4-recurrence): an invalid audit row closes the run row ``failed``/4.

    Left unclassified it was an internal error at exit 70, a code the run row cannot hold, and
    the row stayed ``running`` (``live/S-99c_r2.md`` §4). The ``error_type`` is the reason's
    fixed class, never the exception's name.
    """
    failure = failure_of(AuditRowInvalid("field_invalid", "query_id"))

    assert (failure.reason_code, failure.error_type, failure.exit_code) == (
        "validation_failed",
        error_type_for_reason("validation_failed"),
        4,
    )
    assert status_for_exit(failure.exit_code) == "failed"


def test_a_document_pass_refusal_is_a_validation_failure_that_closes_the_run_row() -> None:
    """S88: a mis-wired document pass closes the run row ``failed``/4.

    Left unclassified it was internal/exit 70, outside the run row's own table, so ``finish_failed``
    logged ``run_left_running`` and the row stayed ``running`` (the S77 attempt-2 defect).
    """
    failure = failure_of(DocumentPassRefused("document_pass_required"))

    assert (failure.reason_code, failure.exit_code) == ("validation_failed", 4)
    assert status_for_exit(failure.exit_code) == "failed"


def test_a_typed_output_failure_stays_typed_and_exit_four() -> None:
    """The pin beside F4's new class: ``TypedOutputFailed`` keeps its own reason code."""
    failure = failure_of(TypedOutputFailed("brief"))

    assert (failure.reason_code, failure.exit_code) == ("typed_output_failed", 4)
    assert status_for_exit(failure.exit_code) == "failed"


def test_every_reason_in_the_table_is_a_registry_reason_with_its_error_class() -> None:
    for reason, _code in _BY_CLASS.values():
        assert error_type_for_reason(reason) is not None, reason


@pytest.mark.parametrize(
    ("code", "status"),
    [(0, "complete"), (1, "partial"), (2, "refused"), (3, "failed"), (8, "failed"), (70, None)],
)
def test_the_run_row_status_of_an_exit_code(code: int, status: str | None) -> None:
    assert status_for_exit(code) == status


def test_the_failure_record_reads_nothing_of_the_exception_but_its_class_and_codes() -> None:
    canary = "ZQFAILCANARY1"
    error = _with("ConfigInvalid", {"key": canary})
    error.args = (canary,)

    failure = failure_of(error)

    assert canary not in repr(failure)
