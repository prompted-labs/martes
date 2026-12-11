"""Constrained scalar types shared by the contracts (S-07).

Every string here is either a closed pattern or length-bounded model output. These types
constrain the *shape* of each value so that no sentence can pass as an identifier; registry
membership (property ids, material classes, units, fuzzy terms) is added where a contract
binds to the C-20 registry (``query_spec``). Validators raise fixed codes, never the value
(MF-4).
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Sequence
from typing import Annotated, Final, Literal

from pydantic import (
    AfterValidator,
    BeforeValidator,
    Field,
    StringConstraints,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError

from martes.registry._elements import ELEMENT_SYMBOLS

from ._base import ContractModel

# Registry-style identifier: material class id, property id, term id.
Identifier = Annotated[
    str,
    StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$", min_length=1, max_length=64),
]

# Opaque record id: crop, publication, evidence, claim, profile ids.
RecordId = Annotated[
    str,
    StringConstraints(
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$", min_length=1, max_length=128
    ),
]

Sha256Hex = Annotated[
    str,
    StringConstraints(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64),
]

# Physical unit such as ``eV``, ``W/(m*K)``, ``g/cm^3``. No whitespace, so no sentence fits.
Unit = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Za-z0-9µ°%/*^().\-]{1,32}$", min_length=1, max_length=32),
]

# ---- M3 measurement conditions (Ruling 2) ---------------------------------------------------
# One typed condition: a numeric measurement (kind + amount + unit) and/or one of four closed
# labels. The first draft's ``other`` kind is dropped, so an unknown kind or label fails closed
# (``Literal`` membership) rather than widening the vocabulary silently.

ConditionKind = Literal["rate", "cycle_count", "temperature", "voltage"]
ConditionQualifier = Literal["charge", "discharge", "initial", "restored"]

# A C-rate may reach the model with a degree sign: the paper's ``0.2°C`` is the C-rate ``0.2 C``,
# never a temperature. The reading is code's, not the model's, so it is fixed here for both the
# value and the claim lane. Only a ``rate`` condition is rewritten; a real temperature keeps its
# ``°C`` spelling.
_RATE_UNIT_FORMS: Final = frozenset({"°c", "c"})


class Condition(ContractModel):
    """One typed, bounded measurement condition (Ruling 2; carried at most four per record).

    ``kind`` and ``qualifier`` are independent: a numeric condition carries ``kind`` with its
    ``amount`` and ``unit`` (``cycle_count`` included, so its count is a stated number), a label
    condition carries only ``qualifier``, and a sentence may state both ("initial discharge at
    0.2 C"). At least one of the two is required, and a numeric kind without an amount and unit is
    refused — an empty condition cannot become a wildcard.
    """

    kind: ConditionKind | None = None
    amount: Annotated[float, Field(allow_inf_nan=False)] | None = None
    unit: Unit | None = None
    qualifier: ConditionQualifier | None = None

    @field_validator("unit")
    @classmethod
    def _rate_unit(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is not None and info.data.get("kind") == "rate":
            if value.strip().casefold() in _RATE_UNIT_FORMS:
                return "C"
        return value

    @model_validator(mode="after")
    def _consistent(self) -> Condition:
        if self.kind is None:
            if self.qualifier is None:
                raise PydanticCustomError(
                    "condition_empty", "a condition names a numeric kind or a label"
                )
            return self
        if self.amount is None or self.unit is None:
            raise PydanticCustomError(
                "condition_numeric_incomplete", "a numeric condition states an amount and unit"
            )
        return self


def _condition_form(condition: Condition) -> tuple[str, str, str, str]:
    """A condition's canonical fields: six-significant amount, folded unit."""
    amount = "" if condition.amount is None else f"{condition.amount:.6g}"
    unit = "" if condition.unit is None else _unit_form(condition.unit)
    return (condition.kind or "", amount, unit, condition.qualifier or "")


def _unit_form(unit: str) -> str:
    return unicodedata.normalize("NFC", unit).casefold().strip()


_TERM_TEXT_SPACE: Final = re.compile(r"\s+")


def canonical_term_text(text: str) -> str:
    """The one term-label fold: NFC -> casefold -> collapsed whitespace, stripped.

    A term's identity (``term_id_for``), the mapping layer's label comparison and the ontology
    stage's surface-form check must agree on what "the same text" means, so the fold has exactly
    one home here and every producer imports it.
    """
    folded = unicodedata.normalize("NFC", text).casefold()
    return _TERM_TEXT_SPACE.sub(" ", folded).strip()


def condition_identity(conditions: Sequence[Condition]) -> str:
    """The canonical identity of a condition set; ``""`` when the record states none.

    The identity is a set, not a sequence: two condition lists that differ only in order are one
    condition, so they merge into one conflict group. ``""`` is a real bucket — an unconditioned
    record never shares it with a conditioned one — and never a wildcard.
    """
    if not conditions:
        return ""
    forms = sorted(_condition_form(condition) for condition in conditions)
    return json.dumps([list(form) for form in forms], separators=(",", ":"))


_FORMULA_ELEMENT: Final = re.compile(r"[A-Z][a-z]?")


def _check_element(value: str) -> str:
    if value not in ELEMENT_SYMBOLS:
        raise PydanticCustomError("element_symbol_unknown", "not an element symbol")
    return value


def _check_formula(value: str) -> str:
    for symbol in _FORMULA_ELEMENT.findall(value):
        if symbol not in ELEMENT_SYMBOLS:
            raise PydanticCustomError("formula_symbol_unknown", "formula has a non-element symbol")
    return value


ElementSymbol = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Z][a-z]?$", min_length=1, max_length=2),
    AfterValidator(_check_element),
]

# Chemical formula such as ``LiFePO4``, ``Ba(TiO3)2``, ``Li0.5CoO2``. Closed alphabet.
Formula = Annotated[
    str,
    StringConstraints(
        pattern=r"^(?:[A-Z][a-z]?(?:\d+(?:\.\d+)?)?|[()](?:\d+(?:\.\d+)?)?)+$",
        min_length=1,
        max_length=64,
    ),
    AfterValidator(_check_formula),
]

# Bounded model-produced prose (never request text): write-up sentences, narrations, quotes.
Sentence = Annotated[str, StringConstraints(min_length=1, max_length=1000)]
Prose = Annotated[str, StringConstraints(min_length=1, max_length=4000)]

# ---- M3 open vocabulary display text (round 3 §6.1; security V5 consult §1) ------------------
# A bounded display string the paper supplies: a term label, a surface form or a definition. It is
# NFC-normalised and refuses the six control/format/surrogate/private-use/separator categories the
# renderer's own `clean` refuses (`render/view.py:57` has all six; `render/engine.py`'s four miss
# `Zl`/`Zp`), so a bidi override (`Cf`), an ANSI escape (`Cc`), a lone surrogate (`Cs`), a
# private-use glyph (`Co`) or a line separator (`Zl`/`Zp`) cannot ride a label. Letters and symbols
# are kept — the paper's own spelling may be ``Ω``, ``°C`` or ``µ`` — and ``Unit`` is never used for
# a label (it is ASCII-only). ``Sentence`` is deliberately unchanged: six shipped contracts use it.
_REFUSED_TEXT_CATEGORIES: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp", "Co"})


def _nfc_text(value: object) -> object:
    return unicodedata.normalize("NFC", value) if isinstance(value, str) else value


def _check_text_categories(value: str) -> str:
    for character in value:
        if unicodedata.category(character) in _REFUSED_TEXT_CATEGORIES:
            raise PydanticCustomError(
                "text_control_character", "bounded text carries no control characters"
            )
    return value


# A term label or one surface form: at most 120 characters.
VocabularyLabel = Annotated[
    str,
    BeforeValidator(_nfc_text),
    StringConstraints(min_length=1, max_length=120),
    AfterValidator(_check_text_categories),
]

# A term definition or other bounded prose: at most 1000 characters.
VocabularyText = Annotated[
    str,
    BeforeValidator(_nfc_text),
    StringConstraints(min_length=1, max_length=1000),
    AfterValidator(_check_text_categories),
]

# Version strings: a package semver, or a database release label such as ``2026.09.28``.
SemVer = Annotated[
    str,
    StringConstraints(pattern=r"^\d{1,4}\.\d{1,4}\.\d{1,4}$", min_length=5, max_length=14),
]
VersionLabel = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}$", min_length=1, max_length=64),
]

# A public citation link: http or https only, no whitespace (F-39).
CitationUrl = Annotated[
    str,
    StringConstraints(pattern=r"^https?://[^\s<>\"']{1,2040}$", min_length=8, max_length=2048),
]

# ``2026-11-29T19:02:37Z``: UTC, second precision.
UtcTimestamp = Annotated[
    str,
    StringConstraints(
        pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", min_length=20, max_length=20
    ),
]

# ---- M3 (knowledge stores) derived identifiers and geometry ---------------------------------
# The M3 design fixes every derived id to a prefix plus 32 lowercase hex characters, so a
# contract can refuse a free string where a recomputable id belongs.

PublicationId = Annotated[
    str, StringConstraints(pattern=r"^pub_[0-9a-f]{32}$", min_length=36, max_length=36)
]
SpanId = Annotated[
    str, StringConstraints(pattern=r"^spn_[0-9a-f]{32}$", min_length=36, max_length=36)
]
CropId = Annotated[
    str, StringConstraints(pattern=r"^crp_[0-9a-f]{32}$", min_length=36, max_length=36)
]
EntityId = Annotated[
    str, StringConstraints(pattern=r"^mat_[0-9a-f]{32}$", min_length=36, max_length=36)
]
ClaimId = Annotated[
    str, StringConstraints(pattern=r"^clm_[0-9a-f]{32}$", min_length=36, max_length=36)
]
ValueId = Annotated[
    str, StringConstraints(pattern=r"^val_[0-9a-f]{32}$", min_length=36, max_length=36)
]
ConflictGroupId = Annotated[
    str, StringConstraints(pattern=r"^cfg_[0-9a-f]{32}$", min_length=36, max_length=36)
]
ParseJobId = Annotated[
    str, StringConstraints(pattern=r"^job_[0-9a-f]{32}$", min_length=36, max_length=36)
]
# The global, publication-independent identity of one paper term (Ruling 5 §1). The id is
# computed from kind + canonical label + canonical surface forms, so the same linguistic identity
# in two papers is one id.
TermId = Annotated[
    str, StringConstraints(pattern=r"^trm_[0-9a-f]{32}$", min_length=36, max_length=36)
]

# A fixed reason code: lowercase words joined by underscores, never a message or a value.
ReasonCode = Annotated[
    str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$", min_length=1, max_length=64)
]

# A versioned martes contract reference used as a version label, e.g. ``martes.split/1``.
ContractRef = Annotated[
    str, StringConstraints(pattern=r"^martes\.[a-z][a-z_]*/\d+$", min_length=10, max_length=64)
]

# A derived IRI under the design's non-resolving ``martes.invalid`` origin (RFC 2606).
MartesIri = Annotated[
    str,
    StringConstraints(
        pattern=r"^https://martes\.invalid/[A-Za-z0-9/_.:~#\-]{1,512}$",
        min_length=29,
        max_length=544,
    ),
]

# A normalised composition key (``Cu1|H10|O9|S1``): sorted element/amount pairs. ``|`` separates
# elements within one composition; ``/`` separates the fragments of a composite mention, each
# fragment a composition key of its own (``Mo1/Mo3|P1``). A composite is one entity, never a sum.
MaterialKey = Annotated[
    str,
    StringConstraints(
        pattern=(
            r"^[A-Z][a-z]?\d+(?:\.\d+)?(?:\|[A-Z][a-z]?\d+(?:\.\d+)?)*"
            r"(?:/[A-Z][a-z]?\d+(?:\.\d+)?(?:\|[A-Z][a-z]?\d+(?:\.\d+)?)*)*$"
        ),
        min_length=2,
        max_length=512,
    ),
]

# Bounded raw material text (design §B.3): no quotes, braces, ``#`` or newlines, so a sentence
# cannot pass as a mention.
MaterialMention = Annotated[
    str,
    StringConstraints(
        pattern=r"^[A-Za-z0-9][A-Za-z0-9 .,()\[\]·+−\-/^]{0,127}$", min_length=1, max_length=128
    ),
]

# An embedding digest in the published-vector contract form: the ``sha256:`` prefix plus the bare
# 64 lowercase hex. The boot assertion, ``digest_pin`` and every internal consumer carry the
# *bare* form; ``contract_embedding_digest`` (``contracts.vector_point``) is the one join.
EmbeddingDigest = Annotated[
    str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$", min_length=71, max_length=71)
]


def _check_bbox(value: list[float]) -> list[float]:
    if not (value[0] < value[2] and value[1] < value[3]):
        raise PydanticCustomError("bbox_not_positive_area", "the box has positive area")
    return value


# A PDF-point box ``[x0, y0, x1, y1]`` with positive area (design §B.1).
Bbox = Annotated[list[float], Field(min_length=4, max_length=4), AfterValidator(_check_bbox)]
