"""``martes.ontology/1``: the versioned term set and the non-resolving namespace (design §2.1).

The namespace is ``https://martes.invalid/ontology/1#`` — ``.invalid`` is reserved (RFC 2606),
so a context dereference cannot succeed even by accident. The record is the term inventory a
reviewer can diff: classes, object properties and datatype properties, each unique and closed.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import VersionLabel

CONTRACT_ID: Final = "martes.ontology/1"

NAMESPACE: Final = "https://martes.invalid/ontology/1#"

TermName = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9]{0,63}$", min_length=1, max_length=64)
]

# The classes round 1 §2.1 fixes, plus round 2 §B.2's ``Crop`` and the M3 open-vocabulary anchors
# ``VocabularyTerm`` and ``Condition`` (round 3 §9). A later version may add terms; none of these
# may disappear.
REQUIRED_CLASSES: Final = frozenset(
    {
        "Material",
        "Publication",
        "ExtractionValue",
        "Claim",
        "Property",
        "Unit",
        "Crop",
        "VocabularyTerm",
        "Condition",
    }
)


class Ontology(ContractModel):
    """The ``martes.ontology/1`` term inventory."""

    contract_id: ClassVar[str] = CONTRACT_ID

    namespace: Literal["https://martes.invalid/ontology/1#"]
    version: VersionLabel
    classes: Annotated[list[TermName], Field(min_length=1, max_length=128)]
    object_properties: Annotated[list[TermName], Field(min_length=1, max_length=128)]
    datatype_properties: Annotated[list[TermName], Field(min_length=1, max_length=256)]

    @model_validator(mode="after")
    def _consistent(self) -> Ontology:
        for name, terms in (
            ("classes", self.classes),
            ("object_properties", self.object_properties),
            ("datatype_properties", self.datatype_properties),
        ):
            if len(set(terms)) != len(terms):
                raise PydanticCustomError("ontology_term_repeated", f"{name} are unique")
        if not REQUIRED_CLASSES <= set(self.classes):
            raise PydanticCustomError("ontology_class_missing", "the M3 classes are all present")
        if set(self.classes) & set(self.object_properties):
            raise PydanticCustomError("ontology_class_property_clash", "a term has one role")
        return self
