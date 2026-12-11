"""``martes.nomination/1``: the ``nominate`` entry's return to the in-request research loop (§4.9).

Not one of the ``des`` §5.1 record contracts: it is the typed return of ``nominate(spec, focus,
*, meter, run, services)``, split out of ``orchestrate/research.py`` so the ``triage``/``ask``
request can run the helper arm with the run's own meter and never call ``research_from_config``.
``nominated`` is the DOIs the helper arm returned, one entry each;
``search_fault`` records a search-provider fault, which the caller turns into a
``search_provider_unavailable`` gap and an ``incomplete`` status (exit 0).
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from .provider import Doi

CONTRACT_ID: Final = "martes.nomination/1"


class NominationOutcome(ContractModel):
    """The helper arm's result: the DOIs it nominated and whether search faulted."""

    contract_id: ClassVar[str] = CONTRACT_ID

    nominated: Annotated[list[Doi], Field(max_length=32)]
    search_fault: bool

    @model_validator(mode="after")
    def _unique(self) -> NominationOutcome:
        if len(self.nominated) != len(set(self.nominated)):
            raise PydanticCustomError("nomination_repeated", "a DOI is nominated once")
        return self
