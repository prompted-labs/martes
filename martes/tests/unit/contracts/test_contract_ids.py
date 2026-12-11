"""Every contract module's standalone model carries its module id (M2; SEC-A24-1).

``ContractModel.from_untrusted_json`` raises ``ContractInvalid(cls.contract_id, ...)`` on its
failure path *outside* the ``try`` (``_base.py:59,68``). A standalone-parsed model without
``contract_id`` therefore raises ``AttributeError`` for every malformed document, which escapes
every ``except ContractInvalid`` and, at the engine's loader, abandons the whole run.

This guard walks the modules under ``martes.contracts`` that define a module-level
``CONTRACT_ID`` and asserts each model carrying that id refuses an empty document with
``ContractInvalid`` — never ``AttributeError``. It is **scoped to id-carrying models**, not a
``ContractModel.__subclasses__()`` walk: nested models such as ``DocumentOrigin`` and
``InboxOaLocation`` carry no id by design and are never parsed standalone, so they are excluded.

Residual, stated: a future standalone model that omits **both** the module ``CONTRACT_ID`` and
the model ``contract_id`` still escapes this guard; it covers the convention-following case.
"""

from __future__ import annotations

import importlib
import pkgutil
import types

import pytest

import martes.contracts as contracts_package
from martes.contracts._base import ContractInvalid, ContractModel


def _modules_with_contract_id() -> list[types.ModuleType]:
    modules: list[types.ModuleType] = []
    for info in pkgutil.iter_modules(
        contracts_package.__path__, contracts_package.__name__ + "."
    ):
        module = importlib.import_module(info.name)
        if getattr(module, "CONTRACT_ID", None) is not None:
            modules.append(module)
    return modules


def _carriers(module: types.ModuleType) -> list[type[ContractModel]]:
    """The models in ``module`` that carry its ``CONTRACT_ID`` (the standalone-parsed ones)."""
    contract_id = vars(module)["CONTRACT_ID"]
    return [
        value
        for value in vars(module).values()
        if isinstance(value, type)
        and issubclass(value, ContractModel)
        and value is not ContractModel
        and getattr(value, "contract_id", None) == contract_id
    ]


MODULES = _modules_with_contract_id()


def test_the_guard_sees_the_visuals_module() -> None:
    assert "martes.contracts.visuals" in {module.__name__ for module in MODULES}


@pytest.mark.parametrize("module", MODULES, ids=lambda module: module.__name__)
def test_a_contract_module_has_a_model_carrying_its_id(module: types.ModuleType) -> None:
    # Removing ``Visuals.contract_id`` leaves ``visuals`` with a ``CONTRACT_ID`` and no carrier,
    # so this assertion reddens — the M2 mutation.
    assert _carriers(module), f"{module.__name__} defines CONTRACT_ID but no model carries it"


@pytest.mark.parametrize("module", MODULES, ids=lambda module: module.__name__)
def test_an_empty_document_raises_contract_invalid_not_attribute_error(
    module: types.ModuleType,
) -> None:
    for model in _carriers(module):
        # ``pytest.raises(ContractInvalid)`` fails on AttributeError (not a subclass), so this
        # is exactly the missing-``contract_id`` guard.
        with pytest.raises(ContractInvalid):
            model.from_untrusted_json(b"{}")
