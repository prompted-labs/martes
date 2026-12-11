"""A small, dependency-free JSON Schema (draft 2020-12 subset) validator.

It implements exactly the keywords the S-03a decision artifacts use and **refuses any
other keyword** (``UnsupportedSchemaKeyword``), so a schema edit can never be silently
half-enforced. It is the validator for ``martes.log/1`` (design T-8, line 909) and is
shared by the decision-file checks in this package.

Semantics that differ from a naive implementation, on purpose:

* ``boolean`` is never an ``integer`` or ``number`` (Python's ``bool`` subclasses ``int``).
* ``pattern`` uses ``re.search``; when a pattern ends in an unescaped ``$`` the match must
  also end at the end of the string, so ``"abc\\n"`` does not satisfy ``^[a-z]+$``.
* ``format: date-time`` is checked (RFC 3339, calendar-valid), not just annotated.
* ``$ref`` resolves local JSON pointers (``#/...``) only.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from typing import Any

__all__ = [
    "ANNOTATION_KEYWORDS",
    "ASSERTION_KEYWORDS",
    "UnsupportedSchemaKeyword",
    "ValidationIssue",
    "Validator",
    "check_schema",
    "validate",
]

ANNOTATION_KEYWORDS = frozenset(
    {"$schema", "$id", "$comment", "title", "description", "examples", "$defs"}
)
ASSERTION_KEYWORDS = frozenset(
    {
        "type",
        "properties",
        "required",
        "additionalProperties",
        "const",
        "enum",
        "pattern",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "minItems",
        "maxProperties",
        "propertyNames",
        "items",
        "format",
        "allOf",
        "if",
        "then",
        "else",
        "dependentRequired",
        "$ref",
    }
)
_SUPPORTED_FORMATS = frozenset({"date-time"})
_TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean", "null"})
_RFC3339 = re.compile(
    r"^(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})[Tt](?P<time>[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?P<frac>\.[0-9]+)?(?P<offset>[Zz]|[+-][0-9]{2}:[0-9]{2})\Z"
)


class UnsupportedSchemaKeyword(ValueError):
    """The schema uses a keyword this validator does not implement (fail closed)."""


@dataclass(frozen=True)
class ValidationIssue:
    """One validation failure. ``path`` is a JSON-pointer-like location in the instance."""

    path: str
    message: str

    def __str__(self) -> str:
        return f"{self.path or '/'}: {self.message}"


def check_schema(schema: Mapping[str, Any]) -> None:
    """Raise ``UnsupportedSchemaKeyword`` if any (sub)schema uses an unimplemented keyword."""
    for location, sub in _walk_schema(schema, "#"):
        for key in sub:
            if key not in ANNOTATION_KEYWORDS and key not in ASSERTION_KEYWORDS:
                raise UnsupportedSchemaKeyword(f"{location}: unsupported keyword {key!r}")
        fmt = sub.get("format")
        if fmt is not None and fmt not in _SUPPORTED_FORMATS:
            raise UnsupportedSchemaKeyword(f"{location}: unsupported format {fmt!r}")
        declared = sub.get("type")
        if declared is not None:
            names = [declared] if isinstance(declared, str) else list(declared)
            for name in names:
                if name not in _TYPES:
                    raise UnsupportedSchemaKeyword(f"{location}: unknown type {name!r}")
        ref = sub.get("$ref")
        if ref is not None:
            _resolve_ref(schema, ref)
        pattern = sub.get("pattern")
        if pattern is not None:
            _compiled(pattern)


class Validator:
    """A schema checked once (``check_schema``) and then applied to many instances."""

    def __init__(self, schema: Mapping[str, Any]) -> None:
        check_schema(schema)
        self._schema = schema

    def issues(self, instance: Any) -> list[ValidationIssue]:
        """Return every issue found in ``instance`` (empty list = valid)."""
        found: list[ValidationIssue] = []
        _validate(instance, self._schema, self._schema, "", found)
        return found


def validate(instance: Any, schema: Mapping[str, Any]) -> list[ValidationIssue]:
    """Validate ``instance`` against ``schema``; return every issue found (empty = valid)."""
    return Validator(schema).issues(instance)


# --- internals -------------------------------------------------------------------------


def _walk_schema(node: Any, location: str) -> Iterator[tuple[str, Mapping[str, Any]]]:
    if not isinstance(node, Mapping):
        return
    yield location, node
    for key in ("properties", "$defs"):
        children = node.get(key)
        if isinstance(children, Mapping):
            for name, child in children.items():
                yield from _walk_schema(child, f"{location}/{key}/{name}")
    for key in ("items", "if", "then", "else", "propertyNames"):
        child = node.get(key)
        if isinstance(child, Mapping):
            yield from _walk_schema(child, f"{location}/{key}")
    extra = node.get("additionalProperties")
    if isinstance(extra, Mapping):
        yield from _walk_schema(extra, f"{location}/additionalProperties")
    all_of = node.get("allOf")
    if isinstance(all_of, Sequence) and not isinstance(all_of, str):
        for index, child in enumerate(all_of):
            yield from _walk_schema(child, f"{location}/allOf/{index}")


@lru_cache(maxsize=256)
def _compiled(pattern: str) -> tuple[re.Pattern[str], bool]:
    anchored_end = pattern.endswith("$") and not pattern.endswith("\\$")
    return re.compile(pattern), anchored_end


def _pattern_ok(pattern: str, value: str) -> bool:
    regex, anchored_end = _compiled(pattern)
    match = regex.search(value)
    if match is None:
        return False
    return not anchored_end or match.end() == len(value)


def _resolve_ref(root: Mapping[str, Any], ref: str) -> Mapping[str, Any]:
    if not ref.startswith("#"):
        raise UnsupportedSchemaKeyword(f"only local $ref is supported, got {ref!r}")
    node: Any = root
    for raw in ref[1:].split("/")[1:] if ref != "#" else []:
        part = raw.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, Mapping) or part not in node:
            raise UnsupportedSchemaKeyword(f"unresolvable $ref {ref!r}")
        node = node[part]
    if not isinstance(node, Mapping):
        raise UnsupportedSchemaKeyword(f"$ref {ref!r} does not point at a schema")
    return node


def _is_type(value: Any, name: str) -> bool:
    if name == "null":
        return value is None
    if name == "boolean":
        return isinstance(value, bool)
    if name == "string":
        return isinstance(value, str)
    if name == "object":
        return isinstance(value, Mapping)
    if name == "array":
        return isinstance(value, list | tuple)
    if isinstance(value, bool):
        return False
    if name == "integer":
        if isinstance(value, int):
            return True
        return isinstance(value, float) and math.isfinite(value) and value.is_integer()
    if name == "number":
        return isinstance(value, int) or (isinstance(value, float) and math.isfinite(value))
    return False


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    return bool(type(left) is type(right) and left == right) or (
        _is_type(left, "number") and _is_type(right, "number") and left == right
    )


def _date_time_ok(value: str) -> bool:
    match = _RFC3339.match(value)
    if match is None:
        return False
    try:
        datetime.strptime(f"{match['date']}T{match['time']}", "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return False
    offset = match["offset"]
    if offset not in ("Z", "z"):
        hours, minutes = int(offset[1:3]), int(offset[4:6])
        if hours > 23 or minutes > 59:
            return False
    return True


def _validate(
    value: Any,
    schema: Mapping[str, Any],
    root: Mapping[str, Any],
    path: str,
    issues: list[ValidationIssue],
) -> None:
    if "$ref" in schema:
        _validate(value, _resolve_ref(root, schema["$ref"]), root, path, issues)

    declared = schema.get("type")
    if declared is not None:
        names = [declared] if isinstance(declared, str) else list(declared)
        if not any(_is_type(value, name) for name in names):
            issues.append(ValidationIssue(path, f"expected type {'/'.join(names)}"))
            return

    if "const" in schema and not _json_equal(value, schema["const"]):
        issues.append(ValidationIssue(path, f"must equal {schema['const']!r}"))
    if "enum" in schema and not any(_json_equal(value, item) for item in schema["enum"]):
        issues.append(ValidationIssue(path, f"must be one of {list(schema['enum'])!r}"))

    if isinstance(value, str):
        _validate_string(value, schema, path, issues)
    elif _is_type(value, "number"):
        if "minimum" in schema and value < schema["minimum"]:
            issues.append(ValidationIssue(path, f"must be >= {schema['minimum']}"))
        if "maximum" in schema and value > schema["maximum"]:
            issues.append(ValidationIssue(path, f"must be <= {schema['maximum']}"))
    elif isinstance(value, Mapping):
        _validate_object(value, schema, root, path, issues)
    elif isinstance(value, list | tuple):
        if "minItems" in schema and len(value) < schema["minItems"]:
            issues.append(ValidationIssue(path, f"needs at least {schema['minItems']} items"))
        items = schema.get("items")
        if isinstance(items, Mapping):
            for index, item in enumerate(value):
                _validate(item, items, root, f"{path}/{index}", issues)

    for sub in schema.get("allOf", ()):
        _validate(value, sub, root, path, issues)

    if "if" in schema:
        probe: list[ValidationIssue] = []
        _validate(value, schema["if"], root, path, probe)
        branch = schema.get("then") if not probe else schema.get("else")
        if isinstance(branch, Mapping):
            _validate(value, branch, root, path, issues)


def _validate_string(
    value: str, schema: Mapping[str, Any], path: str, issues: list[ValidationIssue]
) -> None:
    if "minLength" in schema and len(value) < schema["minLength"]:
        issues.append(ValidationIssue(path, f"shorter than {schema['minLength']}"))
    if "maxLength" in schema and len(value) > schema["maxLength"]:
        issues.append(ValidationIssue(path, f"longer than {schema['maxLength']}"))
    if "pattern" in schema and not _pattern_ok(schema["pattern"], value):
        issues.append(ValidationIssue(path, "does not match the required pattern"))
    if schema.get("format") == "date-time" and not _date_time_ok(value):
        issues.append(ValidationIssue(path, "is not an RFC 3339 date-time"))


def _validate_object(
    value: Mapping[str, Any],
    schema: Mapping[str, Any],
    root: Mapping[str, Any],
    path: str,
    issues: list[ValidationIssue],
) -> None:
    for name in schema.get("required", ()):
        if name not in value:
            issues.append(ValidationIssue(path, f"missing required field {name!r}"))
    for name, needs in schema.get("dependentRequired", {}).items():
        if name in value:
            for other in needs:
                if other not in value:
                    issues.append(ValidationIssue(path, f"{name!r} requires {other!r}"))
    if "maxProperties" in schema and len(value) > schema["maxProperties"]:
        issues.append(ValidationIssue(path, f"more than {schema['maxProperties']} fields"))
    names = schema.get("propertyNames")
    if isinstance(names, Mapping):
        for name in value:
            _validate(name, names, root, f"{path}/{name}", issues)
    properties: Mapping[str, Any] = schema.get("properties", {})
    extra = schema.get("additionalProperties", True)
    for name, item in value.items():
        child_path = f"{path}/{name}"
        if name in properties:
            _validate(item, properties[name], root, child_path, issues)
        elif extra is False:
            issues.append(ValidationIssue(child_path, "field not allowed by the schema"))
        elif isinstance(extra, Mapping):
            _validate(item, extra, root, child_path, issues)
