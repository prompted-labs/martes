"""``RequestDerived``: taint wrapper semantics and its refusal by the existing sinks (S-07)."""

from __future__ import annotations

import copy
import pickle
from typing import Any

import pytest

from martes.contracts import CONTRACTS, RequestDerived
from martes.llm.passes import StructuredInputPass
from martes.obs.results import ResultRefused, emit_result

TEXT = "my private sample: Li2.3Fe0.9O4 from lab notebook 17"


def test_carries_the_design_attributes() -> None:
    value = RequestDerived(TEXT)
    assert value.persist_text == "never"
    assert value.payload_class == "request_derived"
    assert RequestDerived.persist_text == "never"
    assert RequestDerived.payload_class == "request_derived"


def test_reveal_is_the_deliberate_unwrap() -> None:
    value = RequestDerived(TEXT)
    revealed = value.reveal()
    assert revealed == TEXT
    assert type(revealed) is str


def test_byte_length_is_utf8_length() -> None:
    assert RequestDerived("").byte_length == 0
    assert RequestDerived("abc").byte_length == 3
    assert RequestDerived("µm é").byte_length == len("µm é".encode())
    assert RequestDerived("\ud800").byte_length == 3  # lone surrogate does not crash


def test_repr_shows_the_length_and_never_the_text() -> None:
    assert TEXT not in repr(RequestDerived(TEXT))
    assert repr(RequestDerived("abc")) == "RequestDerived(<redacted, 3 bytes>)"


@pytest.mark.parametrize(
    "use",
    [
        lambda v: str(v),
        lambda v: f"{v}",
        lambda v: "{}".format(v),  # noqa: UP032
        lambda v: "%s" % v,  # noqa: UP031
        lambda v: format(v, ""),
        lambda v: bytes(v),
        lambda v: v + "x",
        lambda v: "x" + v,
        lambda v: len(v),
        lambda v: list(v),
        lambda v: v[0],
        lambda v: "a" in v,
        lambda v: v.upper(),
        lambda v: v.encode(),
    ],
)
def test_never_silently_coerced_into_a_plain_string(use: Any) -> None:
    value = RequestDerived(TEXT)
    with pytest.raises((TypeError, AttributeError)) as caught:
        use(value)
    assert TEXT not in str(caught.value)


def test_equality_and_hash_do_not_depend_on_the_text() -> None:
    a, b = RequestDerived(TEXT), RequestDerived(TEXT)
    assert a == a
    assert a != b
    assert a != TEXT
    assert TEXT != a
    assert hash(a) != hash(TEXT)
    assert len({a, b}) == 2


@pytest.mark.parametrize(
    "operation",
    [
        lambda v: copy.copy(v),
        lambda v: copy.deepcopy(v),
        lambda v: pickle.dumps(v),
        lambda v: pickle.dumps(v, protocol=0),
    ],
)
def test_never_copied_or_pickled(operation: Any) -> None:
    with pytest.raises(TypeError):
        operation(RequestDerived(TEXT))


def test_is_immutable_and_has_no_instance_dict() -> None:
    value = RequestDerived(TEXT)
    assert not hasattr(value, "__dict__")
    with pytest.raises(AttributeError):
        value.extra = 1
    with pytest.raises(AttributeError):
        value._text = "other"
    with pytest.raises(AttributeError):
        del value._text
    assert value.reveal() == TEXT


def test_wraps_a_plain_str_only() -> None:
    class Tagged(str):
        pass

    for bad in (b"bytes", 3, None, Tagged("x"), RequestDerived("x")):
        with pytest.raises(TypeError):
            RequestDerived(bad)  # type: ignore[arg-type]


def test_is_final() -> None:
    with pytest.raises(TypeError):

        class Sub(RequestDerived):
            pass


def test_exported_but_not_an_llm_contract() -> None:
    assert "RequestDerived" not in {m.__name__ for m in CONTRACTS.values()}
    assert not hasattr(RequestDerived, "contract_id")


def test_structured_input_pass_refuses_it_by_type() -> None:
    with pytest.raises(TypeError):
        StructuredInputPass(RequestDerived(TEXT))  # type: ignore[arg-type]


def test_result_channel_refuses_it_by_type(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ResultRefused):
        emit_result("triage", {"request": RequestDerived(TEXT)})  # type: ignore[dict-item]
    captured = capsys.readouterr()
    assert captured.out == ""
    assert TEXT not in captured.err
