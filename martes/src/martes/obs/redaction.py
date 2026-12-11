"""Three-layer redaction for C-23 (design T-8 "Redaction"; ``schema/redaction_rules.json``).

The three layers are log messages (``Redactor.text``), structured attributes
(``Redactor.attributes``), and span attributes and events (the allowlist span processor in
``martes.obs.telemetry`` applies ``Redactor.attributes`` after the export allowlist).

Value rules, applied in this order to every string:

1. exact values of every loaded secret and the contact address (the registry C-01 fills);
2. credential-shaped patterns;
3. every URL query value (no parameter is allowlisted at M0).

Header names on the denylist are never logged: an attribute whose key names a denied header
is dropped, whatever its value.
"""

from __future__ import annotations

import functools
import re
import threading
from collections.abc import Mapping
from functools import lru_cache
from typing import Any, Final

from martes.obs.schema import load_decision, redaction_patterns

__all__ = [
    "REPLACEMENT",
    "Redactor",
    "SecretRegistry",
    "UnknownSecretVariable",
    "default_redactor",
    "secret_registry",
]


@lru_cache(maxsize=1)
def _rules() -> dict[str, Any]:
    return load_decision("redaction")


REPLACEMENT: Final[str] = str(_rules()["replacement"])

# A query parameter, ``?name=value`` or ``&name=value``, anywhere in a string (a full URL, a
# path with a query, or a bare query string). The value runs to the next separator.
_QUERY_PARAMETER: Final = re.compile(r"(?P<sep>[?&])(?P<name>[^=&#?\s]+)=(?P<value>[^&#\s]*)")


class UnknownSecretVariable(ValueError):
    """A secret was registered under a variable name the redaction rule set does not list."""


class SecretRegistry:
    """The exact-value registry (T-8 "exact values of every loaded secret and the contact address").

    C-01 fills it at load time with the values of the variables ``redaction_rules.json`` lists.
    Values live in memory only: they are never logged, returned, hashed or written anywhere.
    Every non-empty value is registered, however short: a short secret makes redaction drop
    more, never less (fail closed).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: dict[str, str] = {}
        self._ordered: tuple[str, ...] = ()
        self._ordered_bytes: tuple[bytes, ...] = ()
        exact = _rules()["values"]["exact_values"]
        self._variables: frozenset[str] = frozenset(exact["variables"])

    @property
    def variables(self) -> frozenset[str]:
        """The variable names whose values this registry accepts (from the rule set)."""
        return self._variables

    def register(self, variable: str, value: str) -> None:
        """Register the value of ``variable``. An empty value registers nothing."""
        if variable not in self._variables:
            raise UnknownSecretVariable(
                f"{variable!r} is not an exact-value variable in redaction_rules.json"
            )
        with self._lock:
            if value:
                self._values[variable] = value
            else:
                self._values.pop(variable, None)
            # Longest first, so a value that contains another is replaced whole.
            ordered = sorted(set(self._values.values()), key=len, reverse=True)
            self._ordered = tuple(ordered)
            self._ordered_bytes = tuple(v.encode("utf-8") for v in ordered)

    def register_from_environment(self, environ: Mapping[str, str]) -> None:
        """Register every listed variable present in ``environ``."""
        for variable in sorted(self._variables):
            value = environ.get(variable)
            if value is not None:
                self.register(variable, value)

    def registered_variables(self) -> frozenset[str]:
        """Names (never values) of the variables that currently hold a registered value."""
        with self._lock:
            return frozenset(self._values)

    def redact(self, text: str) -> str:
        """Replace every occurrence of every registered value in ``text``."""
        ordered = self._ordered
        for value in ordered:
            if value in text:
                text = text.replace(value, REPLACEMENT)
        return text

    def contains_value(self, data: str | bytes) -> bool:
        """True if any registered value occurs in ``data`` (text or raw bytes)."""
        if isinstance(data, bytes):
            return any(value in data for value in self._ordered_bytes)
        return any(value in data for value in self._ordered)


_REGISTRY: Final = SecretRegistry()


def secret_registry() -> SecretRegistry:
    """The process-wide exact-value registry that the C-23 sinks use."""
    return _REGISTRY


def _header_names() -> frozenset[str]:
    names: set[str] = set()
    for rule in _rules()["headers"]:
        names.update(name.lower() for name in rule.get("names", ()))
    return frozenset(names)


class Redactor:
    """Applies the value and header rules to text and to attribute mappings."""

    def __init__(self, registry: SecretRegistry | None = None) -> None:
        self._registry = registry if registry is not None else _REGISTRY
        url_rule = _rules()["values"]["url_query"]
        self._allowed_query: frozenset[str] = frozenset(url_rule["allowlisted_parameters"])
        self._denied_headers = _header_names()

    @property
    def registry(self) -> SecretRegistry:
        return self._registry

    def text(self, value: str) -> str:
        """Layer 1 (log messages) and the string rule of layers 2 and 3."""
        value = self._registry.redact(value)
        for pattern in redaction_patterns():
            value = pattern.regex.sub(functools.partial(_replace, group=pattern.group), value)
        return _QUERY_PARAMETER.sub(self._query_value, value)

    def is_denied_header(self, key: str) -> bool:
        """True if ``key`` names a denylisted header, bare or as a ``.``/``-``/``_`` suffix.

        Case-insensitive; ``_`` counts as ``-``, so ``http.request.header.x_api_key`` and
        ``http_request_header_cookie`` are denied too (conservative: over-matching drops more).
        """
        tail = key.lower().replace("_", "-").rsplit(".", 1)[-1]
        return any(tail == name or tail.endswith("-" + name) for name in self._denied_headers)

    def attributes(self, attributes: Mapping[str, Any]) -> dict[str, Any]:
        """Layer 2: drop denylisted header keys; redact every string (and string sequence)."""
        result: dict[str, Any] = {}
        for key, value in attributes.items():
            if self.is_denied_header(key):
                continue
            result[key] = self.value(value)
        return result

    def value(self, value: Any) -> Any:
        """Redact one attribute value: strings and sequences of strings; others unchanged."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list | tuple):
            return type(value)(self.value(item) for item in value)
        return value

    def changes(self, value: str) -> bool:
        """True if redaction would alter ``value``."""
        return self.text(value) != value

    def _query_value(self, match: re.Match[str]) -> str:
        if match["name"] in self._allowed_query:
            return match.group(0)
        return f"{match['sep']}{match['name']}={REPLACEMENT}"


def _replace(match: re.Match[str], group: str | None) -> str:
    if group is None:
        return REPLACEMENT
    start, end = match.span(group)
    base = match.start()
    whole = match.group(0)
    return whole[: start - base] + REPLACEMENT + whole[end - base :]


_DEFAULT: Redactor | None = None


def default_redactor() -> Redactor:
    """The process-wide redactor over the process-wide registry."""
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = Redactor()
    return _DEFAULT
