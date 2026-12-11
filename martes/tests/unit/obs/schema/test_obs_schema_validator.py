"""The subset validator: fail-closed on unknown keywords, strict JSON-type semantics (S-03a)."""

from __future__ import annotations

import pytest

from martes.obs.schema import UnsupportedSchemaKeyword, Validator, check_schema, validate


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "object", "patternProperties": {"^a": {"type": "string"}}},
        {"type": "object", "properties": {"a": {"oneOf": [{"type": "string"}]}}},
        {"type": "string", "format": "email"},
        {"type": "text"},
        {"$ref": "https://example.invalid/schema.json"},
        {"$ref": "#/$defs/missing"},
    ],
)
def test_unsupported_or_unresolvable_schema_is_refused(schema: dict[str, object]) -> None:
    with pytest.raises(UnsupportedSchemaKeyword):
        check_schema(schema)
    with pytest.raises(UnsupportedSchemaKeyword):
        Validator(schema)


def test_boolean_is_not_a_number_or_integer() -> None:
    assert validate(True, {"type": "integer"})
    assert validate(False, {"type": "number"})
    assert validate(1, {"type": "integer"}) == []
    assert validate(2.0, {"type": "integer"}) == []
    assert validate(2.5, {"type": "integer"})
    assert validate(float("nan"), {"type": "number"})


def test_trailing_dollar_does_not_admit_a_trailing_newline() -> None:
    schema = {"type": "string", "pattern": "^[a-z]+$"}
    assert validate("abc", schema) == []
    assert validate("abc\n", schema)


def test_const_distinguishes_booleans_from_integers() -> None:
    assert validate(1, {"const": True})
    assert validate(True, {"const": True}) == []


def test_if_then_applies_only_when_if_holds() -> None:
    schema = {
        "type": "object",
        "if": {"required": ["a"], "properties": {"a": {"const": 1}}},
        "then": {"required": ["b"]},
    }
    assert validate({}, schema) == []
    assert validate({"a": 2}, schema) == []
    assert validate({"a": 1}, schema)
    assert validate({"a": 1, "b": 0}, schema) == []


def test_issues_report_the_instance_path() -> None:
    schema = {"type": "object", "properties": {"x": {"type": "string"}}}
    issues = validate({"x": 3}, schema)
    assert [i.path for i in issues] == ["/x"]


def test_property_names_and_max_properties() -> None:
    schema = {
        "type": "object",
        "maxProperties": 2,
        "propertyNames": {"type": "string", "pattern": "^[a-z]+$"},
    }
    assert validate({"ab": 1, "cd": 2}, schema) == []
    assert validate({"Ab": 1}, schema)
    assert validate({"a": 1, "b": 2, "c": 3}, schema)
