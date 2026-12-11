"""Audit row kinds and their closed field shapes (design T-4 "Audit row shapes"; C-22).

A kind is a name and a **closed** shape: the exact set of fields a row of that kind carries,
each with a type that can hold only a short identifier-like value. There is no free-text field
type, and every string field refuses ``/ \\ ? # & = @ %`` and whitespace and control characters
whatever its pattern says, so no shape can hold a URL path, a query value, a header, a body, a
file path or file content ("never a URL path, query value, header, body, file path or file
content", T-4). ``ts`` and ``run_id`` are the writer's envelope, not kind fields.

``PRODUCT_KINDS`` is the whole product registry: egress denial, model identity change and
protected-key violation (M0, plan A4), at M1 the request refusal (category, rule ids and the
keyed hash of the request; the key id is the row's own) and the run's configuration snapshot hash
(plan S-41), and at M2 the helper query (manifest C3: one row per outbound helper call, the
closed three-key set ``{provider, query_id, counts}``; plan S-94). Further kinds arrive with the
milestone that emits them. A kind that is not in this registry is a test kind: the product writer
refuses it, and ``verify_chain`` reports it by name.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from martes.audit.errors import AuditKindRefused, AuditRowInvalid

__all__ = [
    "MAX_FIELDS",
    "MAX_STRING_LENGTH",
    "PRODUCT_KINDS",
    "BoolField",
    "EnumField",
    "FieldSpec",
    "HostField",
    "IntField",
    "KindSpec",
    "ModelTagField",
    "StringField",
    "validate_fields",
]

MAX_FIELDS: Final = 16
MAX_STRING_LENGTH: Final = 256
_RESERVED_FIELDS: Final = frozenset({"ts", "run_id", "kind", "key_id", "seq"})
_SNAKE: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
_KIND_NAME: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
_FORBIDDEN_CHARS: Final = frozenset("/\\?#&=@%")
_HOSTNAME: Final = re.compile(
    r"[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*"
)
_MODEL_TAG: Final = re.compile(r"[a-z0-9][a-z0-9._-]*(:[A-Za-z0-9._-]+)?")


def _clean_text(value: object, *, max_length: int) -> str:
    if not isinstance(value, str):
        raise TypeError
    if not value or len(value) > max_length or not value.isascii():
        raise ValueError
    for ch in value:
        if ch.isspace() or not ch.isprintable():
            raise ValueError
        if ch in _FORBIDDEN_CHARS:
            raise ValueError
    return value


@dataclass(frozen=True)
class StringField:
    """A short ASCII string matching ``pattern`` completely. ``pattern`` is part of the shape."""

    pattern: str
    max_length: int = 128

    def __post_init__(self) -> None:
        if not 1 <= self.max_length <= MAX_STRING_LENGTH:
            raise ValueError(f"max_length must be 1..{MAX_STRING_LENGTH}")
        re.compile(self.pattern)

    def check(self, value: object) -> str:
        text = _clean_text(value, max_length=self.max_length)
        if re.fullmatch(self.pattern, text) is None:
            raise ValueError
        return text


@dataclass(frozen=True)
class EnumField:
    """One of a closed set of snake_case words."""

    values: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.values or any(_SNAKE.fullmatch(v) is None for v in self.values):
            raise ValueError("enum values are snake_case words")

    def check(self, value: object) -> str:
        if not isinstance(value, str) or value not in self.values:
            raise ValueError
        return value


@dataclass(frozen=True)
class BoolField:
    def check(self, value: object) -> bool:
        if not isinstance(value, bool):
            raise TypeError
        return value


@dataclass(frozen=True)
class IntField:
    minimum: int = 0
    maximum: int = 2**31 - 1

    def check(self, value: object) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError
        if not self.minimum <= value <= self.maximum:
            raise ValueError
        return value


@dataclass(frozen=True)
class HostField:
    """A lowercase host name, an IP literal, or an endpoint id: never a URL, port or userinfo."""

    def check(self, value: object) -> str:
        text = _clean_text(value, max_length=253)
        if ":" in text:
            ipaddress.IPv6Address(text)  # raises ValueError for anything else with a colon
            return text
        if _HOSTNAME.fullmatch(text) is None:
            raise ValueError
        return text


@dataclass(frozen=True)
class ModelTagField:
    """An Ollama model name with an optional ``:tag``. Namespaced names (``a/b``) are refused:
    the pinned role tags have none, and a slash is the one character a path needs."""

    def check(self, value: object) -> str:
        text = _clean_text(value, max_length=200)
        if _MODEL_TAG.fullmatch(text) is None:
            raise ValueError
        return text


FieldSpec = StringField | EnumField | BoolField | IntField | HostField | ModelTagField


@dataclass(frozen=True)
class KindSpec:
    """A kind: its name and the closed set of its fields, in order."""

    name: str
    fields: tuple[tuple[str, FieldSpec], ...]
    once_per_run: bool = False

    def __post_init__(self) -> None:
        if _KIND_NAME.fullmatch(self.name) is None or len(self.name) > 64:
            raise AuditKindRefused("kind_name_invalid")
        names = [n for n, _ in self.fields]
        if (
            not names
            or len(names) > MAX_FIELDS
            or len(set(names)) != len(names)
            or any(_SNAKE.fullmatch(n) is None or n in _RESERVED_FIELDS for n in names)
        ):
            raise AuditKindRefused("kind_shape_invalid")

    @classmethod
    def of(cls, name: str, *, once_per_run: bool = False, **fields: FieldSpec) -> KindSpec:
        """Build a spec from keyword fields: ``KindSpec.of("x", reason_code=StringField(...))``.

        ``once_per_run`` makes the writer refuse a second row of this kind in the same run.
        """
        return cls(name=name, fields=tuple(fields.items()), once_per_run=once_per_run)


def validate_fields(spec: KindSpec, fields: Mapping[str, Any]) -> dict[str, str | int | bool]:
    """Check ``fields`` against the kind's closed shape; return the validated copy.

    Raises ``AuditRowInvalid`` naming the first offending field (never its value). Unknown and
    missing fields are both refused.
    """
    expected = dict(spec.fields)
    for name in fields:
        if name not in expected:
            raise AuditRowInvalid("field_unknown", name if _SNAKE.fullmatch(str(name)) else None)
    clean: dict[str, str | int | bool] = {}
    for name, field_spec in expected.items():
        if name not in fields:
            raise AuditRowInvalid("field_missing", name)
        try:
            clean[name] = field_spec.check(fields[name])
        except (TypeError, ValueError):
            raise AuditRowInvalid("field_invalid", name) from None
    return clean


def _product_kinds() -> Mapping[str, KindSpec]:
    reason = StringField(r"[a-z][a-z0-9]*(_[a-z0-9]+)*", max_length=96)
    zone = StringField(r"[a-z][a-z0-9]*(_[a-z0-9]+)*", max_length=32)
    specs = (
        KindSpec.of(
            "egress_denied",
            zone=zone,
            host_or_endpoint_id=HostField(),
            reason_code=reason,
        ),
        KindSpec.of(
            "model_identity_changed",
            role=StringField(r"[a-z][a-z0-9]*(_[a-z0-9]+)*", max_length=64),
            model_tag=ModelTagField(),
            reason_code=reason,
            possible_disclosure=BoolField(),
            payload_class=EnumField(("request_derived", "fixture", "paper")),
        ),
        KindSpec.of(
            "protected_key_violation",
            config_key=StringField(
                r"env\.[A-Z][A-Z0-9_]{0,63}|[a-z][a-z0-9_]*(\.[a-z0-9_]+)*", max_length=128
            ),
            layer=zone,
            reason_code=reason,
        ),
        KindSpec.of(
            "request_refused",
            category=StringField(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)?", max_length=64),
            rule_ids=StringField(
                r"[A-Za-z0-9][A-Za-z0-9._-]*(,[A-Za-z0-9][A-Za-z0-9._-]*)*", max_length=240
            ),
            keyed_hash=StringField(r"[0-9a-f]{64}", max_length=64),
        ),
        KindSpec.of(
            "config_snapshot",
            once_per_run=True,
            config_hash=StringField(r"[0-9a-f]{64}", max_length=64),
        ),
        # The M2 helper-query row (manifest C3; G1 amendment 2 §3; plan S-94): the closed
        # three-key set for one outbound helper call. The shape is the S-87 registry's
        # (obs/schema/m2_events.json audit_kinds.helper_query); no query term, URL, path,
        # header, body or provider-issued id is expressible here -- ``provider`` is the
        # closed enum, ``query_id`` martes-minted hex, ``counts`` a single integer.
        KindSpec.of(
            "helper_query",
            provider=EnumField(("brave", "crossref", "openalex", "arxiv")),
            query_id=StringField(r"[0-9a-f]{32}", max_length=32),
            counts=IntField(minimum=0),
        ),
        # The M3 local-admission refusal (design C-09 step 7; F-40): the closed pair
        # ``(reason_code, byte_length)`` only. No path, no content and no title/abstract text is
        # expressible here, and ``byte_length`` is the one fact about the refused file the row may
        # hold. An admitted row writes no such row: only a refusal is audited.
        KindSpec.of(
            "admission_refused",
            reason_code=reason,
            byte_length=IntField(minimum=0),
        ),
        # The M3 vocabulary-generation row (plan V7; round 3 §6.4): the publication and the
        # number of terms its vocabulary document carries. Its HMAC ``row_hash`` is the run's
        # ``vocabulary_digest``; no label, definition or assertion text is expressible here.
        KindSpec.of(
            "paper_vocabulary",
            publication_id=StringField(r"pub_[0-9a-f]{32}", max_length=36),
            term_count=IntField(minimum=0),
        ),
        # The M3 mapping-log row (plan V10; round 2 §4.2; round 3 §6.5): one per appended
        # ``martes.term_mapping/1`` entry, whose HMAC ``row_hash`` is ``mapping_digest``. The
        # fields are the entry's identifier-like facts only -- no label, definition, reviewer
        # note or paper text is expressible. ``target_ref`` is the canonical target token
        # ``<kind>:<local>``; a unit target's local is the digest key of its graph unit node,
        # because a unit spelling such as ``mAh/g`` carries the ``/`` this closed shape refuses
        # (the same reason ``graph.iri.unit_iri`` is digest-keyed).
        KindSpec.of(
            "term_mapping",
            term_id=StringField(r"trm_[0-9a-f]{32}", max_length=36),
            target_kind=EnumField(("class", "property", "unit", "condition")),
            target_ref=StringField(
                r"(class|property|unit|condition):[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}",
                max_length=160,
            ),
            relation=EnumField(("exact", "broader", "narrower", "related")),
            status=EnumField(("exact_label", "mapped_core", "review_confirmed", "refused")),
            entry_seq=IntField(minimum=1),
        ),
    )
    return MappingProxyType({s.name: s for s in specs})


PRODUCT_KINDS: Final[Mapping[str, KindSpec]] = _product_kinds()
