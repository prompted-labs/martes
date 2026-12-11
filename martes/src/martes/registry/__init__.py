"""C-20 ``registry``: the property registry, material classes, presets and the lexicon.

Shipped data under ``registry/data/``, versioned with the package and hashed as one tree
(:func:`registry_tree_sha256`). Nothing here imports ``martes.contracts``: the contracts bind
to the registry, never the reverse.
"""

from __future__ import annotations

from ._load import (
    REGISTRY_FILES,
    Registry,
    RegistryInvalid,
    load_registry,
    package_registry,
    registry_tree_sha256,
)
from ._model import (
    Criterion,
    FuzzyTerm,
    HelperGroup,
    MaterialClass,
    Preset,
    Property,
    PropertySource,
)

__all__ = [
    "REGISTRY_FILES",
    "Criterion",
    "FuzzyTerm",
    "HelperGroup",
    "MaterialClass",
    "Preset",
    "Property",
    "PropertySource",
    "Registry",
    "RegistryInvalid",
    "load_registry",
    "package_registry",
    "registry_tree_sha256",
]
