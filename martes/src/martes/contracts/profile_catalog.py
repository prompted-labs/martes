"""``martes.profile_catalog/1``: the extraction-profile catalog (design §4.8).

The catalog maps a material class to the shipped extraction profile that class uses:
``material_class -> (profile_id, file, version, sha256)``. The file is relative to the **prompts
root** (``src/martes/prompts/``), which is the common ancestor of M3's in-place
``m3_extraction_profile.json`` and the catalog's own ``extraction_profiles/`` subdirectory; the
hash pins its exact bytes, and the id pins the profile document's own ``profile_id`` — the two
checks the loader seam (MS-15) fails closed on.

A class with no entry is **not** an invalid catalog: the caller records ``gap(no_extraction_
profile)`` and researches no value gap for it. The catalog itself is versioned data, so a
malformed or missing entry is a ``ConfigInvalid("extraction_profiles")``, never a partial map.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints

from ._base import ContractModel
from ._types import Identifier, RecordId, Sha256Hex, VersionLabel

CONTRACT_ID: Final = "martes.profile_catalog/1"

# A profile file path relative to the prompts root: an optional snake_case subdirectory, a
# snake_case stem and ``.json``. No ``..`` and no absolute path, so it cannot leave the root;
# one subdirectory is the deepest the design needs (``extraction_profiles/``).
ProfileFile = Annotated[
    str,
    StringConstraints(
        pattern=r"^(?:[a-z][a-z0-9_]*/)?[a-z][a-z0-9_]*\.json$", min_length=6, max_length=128
    ),
]


class ProfileEntry(ContractModel):
    """One catalog entry: the profile's id, file, version and byte pin."""

    profile_id: RecordId
    file: ProfileFile
    version: VersionLabel
    sha256: Sha256Hex


class ProfileCatalog(ContractModel):
    """The ``martes.profile_catalog/1`` document: one entry per material class."""

    contract_id: ClassVar[str] = CONTRACT_ID

    schema_: Literal["martes.profile_catalog/1"] = Field(alias="schema")
    profiles: Annotated[dict[Identifier, ProfileEntry], Field(min_length=1)]
