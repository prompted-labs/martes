"""The daemon binding's pass label names every designed pass kind, and its membership is
load-critical (S88; F-D11, F-D15).

``pass_required`` is a ``bool`` at runtime (the transport checks presence only), so the label's
*content* is documentation. Two things keep it honest:

* the label must decode to a superset of ``PASS_KINDS`` -- adding a fifth kind to ``PASS_KINDS``
  without updating ``daemon_binding.json`` reddens this file (F-D11);
* the label must be a member of ``_PASS_VALUES`` -- an unknown label fails the **whole** daemon
  policy closed at load (``daemon_path_invalid``), so the four-kind label, ``PASS_KINDS`` and the
  JSON land atomically. Deleting the label from ``_PASS_VALUES`` reddens the shipped-load test;
  a label naming a kind the table does not know reddens the unknown-label test (F-D15).
"""

from __future__ import annotations

import copy
from typing import Any, cast

import pytest

from martes.egress import EgressPolicyInvalid
from martes.egress.passes import PASS_KINDS
from martes.egress.rules import (
    _PASS_VALUES,
    _binding_from,
    load_package_documents,
    load_package_policy,
)

CHAT = "/v1/chat/completions"


def _binding() -> dict[str, Any]:
    return cast(dict[str, Any], load_package_documents()["daemon_binding"])


def test_the_chat_label_names_every_designed_kind() -> None:
    label = _binding()["paths"][CHAT]["pass_required"]
    assert set(label.split("_or_")) >= set(PASS_KINDS)


def test_every_shipped_pass_label_is_in_the_rules_table() -> None:
    for path, entry in _binding()["paths"].items():
        assert entry["pass_required"] in _PASS_VALUES, path


def test_the_shipped_binding_loads_with_the_four_kind_label() -> None:
    policy = load_package_policy()
    assert policy.daemon.paths[CHAT].pass_required is True


def test_an_unknown_pass_label_fails_the_daemon_policy_closed() -> None:
    document = copy.deepcopy(_binding())
    # A label naming a designed kind the table does not know: the shape is plausible, the
    # membership is not, and the whole daemon policy must refuse rather than silently drop it.
    document["paths"][CHAT]["pass_required"] = "GatePass_or_DocumentPass"  # noqa: S105
    limits = load_package_policy().daemon.limits
    with pytest.raises(EgressPolicyInvalid) as caught:
        _binding_from(document, limits)
    assert caught.value.reason_code == "daemon_path_invalid"
