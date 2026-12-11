"""``martes.markdown/1``: the metadata envelope of the canonical markdown body (design §2.2).

The body bytes are the CAS ``markdown`` object: sentences one per line, a fixed
``<!-- page: N -->`` marker at each page boundary, NFC-normalised, hashed by
``markdown_sha256``. This record carries only the hash and the counts, so it is a metadata
sink that cannot hold paper text.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final

from pydantic import Field

from ._base import ContractModel
from ._types import PublicationId, Sha256Hex

CONTRACT_ID: Final = "martes.markdown/1"


class Markdown(ContractModel):
    """The ``martes.markdown/1`` metadata record for one publication's canonical body."""

    contract_id: ClassVar[str] = CONTRACT_ID

    publication_id: PublicationId
    markdown_sha256: Sha256Hex
    page_count: Annotated[int, Field(ge=1, le=500)]
    sentence_count: Annotated[int, Field(ge=1)]
    byte_length: Annotated[int, Field(ge=1)]
