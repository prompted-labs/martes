"""The M4 orchestrate seams: the named errors and the meter Protocol.

The meter test is the conformance evidence: ``SpendMeter`` satisfies ``Meter`` structurally, its
five method signatures match the Protocol parameter for parameter, its four properties are
properties, and the Protocol holds exactly the nine seam members — no ``stage_totals``. The
error tests pin each class's exit code and fixed reason, and that no message can carry a value.
"""

from __future__ import annotations

import inspect
from decimal import Decimal

import pytest

from martes.orchestrate.errors_m4 import (
    PublicationRetracted,
    RetractTargetUnknown,
    ReviewAlreadyResolved,
    ReviewTargetUnknown,
    ReviewValueNotInGroup,
)
from martes.orchestrate.m4_ports import Meter, NumberMatcher
from martes.orchestrate.spend import SpendMeter, package_price_table
from martes.state.errors import StateError
from martes.validate.numbers import match_number

METER_MEMBERS = frozenset(
    {
        "used",
        "cap",
        "reached",
        "entries",
        "check",
        "add",
        "record",
        "check_request",
        "add_request",
    }
)
METER_METHODS = ("check", "add", "record", "check_request", "add_request")
METER_PROPERTIES = ("used", "cap", "reached", "entries")


def _meter() -> Meter:
    """A statically-checked conformance assertion: ``SpendMeter`` is used as a ``Meter``."""
    return SpendMeter(cap=5.0, table=package_price_table())


def test_the_meter_protocol_has_exactly_the_nine_seam_members() -> None:
    public = {name for name in vars(Meter) if not name.startswith("_")}
    assert public == METER_MEMBERS
    assert not hasattr(Meter, "stage_totals")  # a reporting read, not a call-site seam


def test_spend_meter_satisfies_the_meter_protocol_structurally() -> None:
    meter = _meter()
    assert isinstance(meter, Meter)
    for name in METER_MEMBERS:
        assert hasattr(meter, name), name


def test_spend_meter_exposes_one_reporting_member_beyond_the_seam() -> None:
    """Measured fact behind the exclusion: ten public members, the seam's nine plus a read."""
    public = {name for name in vars(SpendMeter) if not name.startswith("_")}
    assert public == METER_MEMBERS | {"stage_totals"}


@pytest.mark.parametrize("name", METER_METHODS)
def test_each_meter_method_signature_matches_spend_meter(name: str) -> None:
    declared = inspect.signature(getattr(Meter, name))
    shipped = inspect.signature(getattr(SpendMeter, name))
    assert list(declared.parameters) == list(shipped.parameters)
    for parameter_name, parameter in declared.parameters.items():
        actual = shipped.parameters[parameter_name]
        assert actual.kind is parameter.kind, parameter_name
        assert actual.default == parameter.default, parameter_name


@pytest.mark.parametrize("name", METER_PROPERTIES)
def test_each_meter_property_is_a_property_on_spend_meter(name: str) -> None:
    assert isinstance(vars(SpendMeter)[name], property)


def test_the_number_matcher_port_accepts_the_shipped_match_number() -> None:
    matcher: NumberMatcher = match_number
    assert matcher(Decimal("1.1"), 1.0996)
    assert not matcher(Decimal("1.2"), 1.0996)


def test_named_error_codes_and_messages() -> None:
    for error, exit_code, reason_code in (
        (PublicationRetracted, 2, "retracted"),
        (RetractTargetUnknown, 6, "retract_target_unknown"),
        (ReviewTargetUnknown, 6, "review_target_unknown"),
        (ReviewAlreadyResolved, 6, "review_already_resolved"),
        (ReviewValueNotInGroup, 6, "review_value_not_in_group"),
    ):
        exception = error()
        assert error.exit_code == exit_code
        assert error.reason_code == reason_code
        assert exception.reason_code == reason_code
        assert len(exception.args) == 1
        message = str(exception)
        assert message
        assert not any(character.isdigit() for character in message)
        assert "10." not in message


def test_publication_retracted_is_substitutable_for_the_state_copy() -> None:
    """The one-home swap must not narrow a caller: it is still a ``StateError``."""
    assert issubclass(PublicationRetracted, StateError)
    assert isinstance(PublicationRetracted(), StateError)


def test_publication_retracted_takes_no_input() -> None:
    with pytest.raises(TypeError):
        PublicationRetracted("10.1234/example")  # type: ignore[call-arg]
