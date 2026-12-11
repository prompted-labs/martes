"""``martes.shacl_report/1``: a closed SHACL report with no literal value and no message.

Design §B.10.1 fixes the shape: focus node IRI, result path and shape id only. pyshacl's own
report graph and text are deliberately not carried — the message can quote a data value, and
this record is a metadata sink. A violation blocks publication, so a conforming report has no
result rows and a non-conforming one has at least one.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import MartesIri, VersionLabel

CONTRACT_ID: Final = "martes.shacl_report/1"

# A SHACL result path: a predicate IRI or a path expression, never whitespace or a value.
ShaclPath = Annotated[
    str,
    StringConstraints(
        pattern=r"^[A-Za-z0-9_:/#.\-^|?*+()\[\]]{1,512}$", min_length=1, max_length=512
    ),
]


class ShaclResult(ContractModel):
    """One violation, identified by node, path and shape — nothing else."""

    focus_node: MartesIri
    result_path: ShaclPath
    source_shape: MartesIri


class ShaclReport(ContractModel):
    """The ``martes.shacl_report/1`` record for one validation pass."""

    contract_id: ClassVar[str] = CONTRACT_ID

    conforms: bool
    shapes_version: VersionLabel
    results: Annotated[list[ShaclResult], Field(max_length=10_000)]

    @model_validator(mode="after")
    def _consistent(self) -> ShaclReport:
        if self.conforms != (not self.results):
            raise PydanticCustomError(
                "shacl_conforms_shape", "a conforming report carries no violations"
            )
        return self
