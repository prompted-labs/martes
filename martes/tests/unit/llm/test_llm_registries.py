"""The C-06 pass, prompt registry and role registry (S-06; design T-4 "Passes", check 4).

* ``StructuredInputPass`` is built from shipped fixtures only: free text, bytes, an empty pass
  and a fixture that is not the package's are refused at construction;
* the prompt registry verifies each template's SHA-256 and contract;
* the role registry refuses unrecordable tags, remote-backed local names, a missing or malformed
  digest pin and a tag shared across role classes, and marks the classifier pending.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import shutil
from importlib.resources import files
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from llm_support import EMBED_DIGEST, EMBED_TAG, REMOTE_TAG, load_site, site_text

from martes.config import REMOTE_ROLES, ROLES, ConfigInvalid, ConfigLocked
from martes.fixtures.loader import load_fixture_manifest, package_fixture_manifest
from martes.llm import CLASSIFIER_PENDING, StructuredInputPass, build_registry
from martes.llm.prompts import load_prompt_registry, package_prompt_registry
from martes.llm.roles import (
    PROMPT_ROLE_BINDINGS,
    ROLE_SPECS,
    full_tag,
    normalize_digest,
    remote_name_form,
)

URL = "http://127.0.0.1:9"


# ---------------------------------------------------------------- StructuredInputPass


def test_llm_pass_from_the_canary_fixture() -> None:
    granted = StructuredInputPass(package_fixture_manifest().load("canary.request_text"))
    assert granted.fixture_ids == ("canary.request_text",)
    assert granted.persist_text == "never"
    assert granted.payload_class == "fixture"


@pytest.mark.parametrize("part", ["free request text", b"bytes", 42, None])
def test_llm_pass_refuses_anything_but_shipped_fixtures(part: Any) -> None:
    with pytest.raises(TypeError):
        StructuredInputPass(part)


def test_llm_pass_refuses_empty() -> None:
    with pytest.raises(ValueError):
        StructuredInputPass()


def test_llm_pass_refuses_a_fixture_outside_the_package(tmp_path: Path) -> None:
    root = tmp_path / "fixtures"
    shutil.copytree(Path(str(files("martes.fixtures"))) / "canary", root / "canary")
    text = root / "canary" / "request_text.txt"
    text.write_bytes(b"different synthetic text\n")
    manifest = root / "canary" / "manifest.json"
    document = json.loads(manifest.read_text())

    document["entries"][0]["sha256"] = hashlib.sha256(text.read_bytes()).hexdigest()
    manifest.write_text(json.dumps(document))
    foreign = load_fixture_manifest(root).load("canary.request_text")
    with pytest.raises(TypeError):
        StructuredInputPass(foreign)


# ---------------------------------------------------------------- prompt registry


def test_llm_prompt_registry_verifies_every_template() -> None:
    registry = package_prompt_registry()
    assert "martes.prompt.crop_check" in registry
    template = registry.get("martes.prompt.crop_check")
    assert template.role == "ingestion" and template.step == "crop_check"
    assert len(template.sha256) == 64 and template.text


def test_llm_every_shipped_prompt_role_resolves_to_a_c06_binding() -> None:
    """S-97b: the invariant that would have caught the unbound ``research`` role at S-89.

    Under the identity mapping (the pre-S-97b behaviour) the five ``research`` prompts resolve to
    no C-06 role; the table binds them to ``helpers``.
    """
    registry = package_prompt_registry()
    unresolved = [
        (prompt_id, registry.get(prompt_id).role)
        for prompt_id in registry.ids()
        if PROMPT_ROLE_BINDINGS.get(registry.get(prompt_id).role, registry.get(prompt_id).role)
        not in ROLE_SPECS
    ]
    assert unresolved == []


def test_llm_research_prompt_taints_are_unchanged() -> None:
    """S-97b: admitting ``research`` onto ``helpers`` does not change what may be persisted."""
    registry = package_prompt_registry()
    taints = {
        prompt_id: registry.get(prompt_id).taint
        for prompt_id in registry.ids()
        if registry.get(prompt_id).role == "research"
    }
    assert taints == {
        "martes.prompt.research_plan": "untainted",
        "martes.prompt.research_brief": "tainted",
        "martes.prompt.research_angle_literature": "tainted",
        "martes.prompt.research_angle_handbooks": "tainted",
        "martes.prompt.research_angle_dataset": "tainted",
    }


def test_llm_prompt_registry_refuses_a_tampered_template(tmp_path: Path) -> None:
    root = tmp_path / "prompts"
    shutil.copytree(Path(str(files("martes.prompts"))), root)
    index = json.loads((root / "index.json").read_text())
    target = root / index["prompts"][0]["path"]
    target.write_text(target.read_text() + "\nappended\n")
    with pytest.raises(ConfigInvalid) as caught:
        load_prompt_registry(root)
    assert caught.value.key == "prompts.index"
    assert caught.value.reason_code == "prompt_sha256_mismatch"


@pytest.mark.parametrize(
    "prompt_id, path",
    [
        ("martes.prompt.closure_plan", "research/plan.md"),
        ("martes.prompt.closure_angles", "research/angles/overview.md"),
    ],
)
def test_llm_prompt_index_admits_the_research_subdirectories(
    tmp_path: Path, prompt_id: str, path: str
) -> None:
    """S-89a: the research role and each of its subdirectory forms load like any template.

    Synthetic entries in a tmp copy of the package tree: the index rewriter below keeps the first
    shipped entry's contract_id, input_format and fixture_prefix so the only variables under test
    are the path form and the role.
    """
    root, base = _prompt_tree(tmp_path)
    _write_prompt_index(
        root,
        [_prompt_entry(base, prompt_id, path, sha256=_write_template(root, path), role="research")],
    )
    registry = load_prompt_registry(root)
    assert registry.get(prompt_id).role == "research"


@pytest.mark.parametrize(
    "fields",
    [
        {"role": "helper"},
        {"path": "helpers/plan.md"},
        {"path": "research/angles/extra/plan.md"},
        {"path": "research/../plan.md"},
        {"path": "/research/plan.md"},
        {"path": "plan.txt"},
    ],
)
def test_llm_prompt_index_still_fails_closed(tmp_path: Path, fields: dict[str, Any]) -> None:
    """S-89a: an unknown role or any unlisted path form refuses the whole index (exit 6)."""
    root, base = _prompt_tree(tmp_path)
    entry = {
        **base,
        "id": "martes.prompt.closure_refused",
        "intent": "synthetic entry for the prompt-index closure test",
        **fields,
    }
    _write_prompt_index(root, [entry])
    with pytest.raises(ConfigInvalid) as caught:
        load_prompt_registry(root)
    assert caught.value.key == "prompts.index"
    assert caught.value.reason_code == "prompt_index_invalid"


def _prompt_tree(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    """A tmp copy of the package prompt tree and its index's first prompt entry as a template."""
    root = tmp_path / "prompts"
    shutil.copytree(Path(str(files("martes.prompts"))), root)
    return root, json.loads((root / "index.json").read_text())["prompts"][0]


def _prompt_entry(base: dict[str, Any], prompt_id: str, path: str, **fields: Any) -> dict[str, Any]:
    entry = {
        **base,
        "id": prompt_id,
        "path": path,
        "intent": "synthetic entry for the prompt-index closure test",
    }
    entry.update(fields)
    return entry


def _write_template(root: Path, path: str) -> str:
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("synthetic template text for the closure test\n", encoding="utf-8")
    return hashlib.sha256(file.read_bytes()).hexdigest()


def _write_prompt_index(root: Path, prompts: list[dict[str, Any]]) -> None:
    document = {"schema": "martes.prompt-index/1", "prompts": prompts}
    (root / "index.json").write_text(json.dumps(document), encoding="utf-8")


# ---------------------------------------------------------------- role registry


def _registry(tmp_path: Path, **kwargs: Any) -> Any:
    config = load_site(tmp_path, URL, site_text(data_dir=tmp_path / "data", **kwargs))
    return build_registry(config.snapshot)


def test_llm_role_registry_binds_every_role(tmp_path: Path) -> None:
    registry = _registry(tmp_path)
    assert registry.binding("ingestion").tag == REMOTE_TAG
    assert registry.binding("ingestion").spec.path == "/v1/chat/completions"
    embedding = registry.binding("embedding")
    assert embedding.tag == EMBED_TAG and embedding.digest_pin == EMBED_DIGEST
    assert embedding.spec.path == "/api/embed"
    classifier = registry.binding("classifier")
    assert not classifier.configured and classifier.status == CLASSIFIER_PENDING
    assert classifier.spec.path == "/v1/systemone"
    assert registry.zone_role_tags() == {
        "deepseek-v4.1-flash:cloud": "remote",
        REMOTE_TAG: "remote",
        EMBED_TAG: "embedding",
    }


# The prompt index's closed role enum (``prompts/index.schema.json``, ``llm/prompts.py``).
PROMPT_ROLES = {"martes", "ingestion", "classifier", "research"}


def test_llm_prompt_role_bindings_are_pinned() -> None:
    """S-97b: the table is a closed one-row map; a widening is a reviewed test change."""
    assert dict(PROMPT_ROLE_BINDINGS) == {"research": "helpers"}
    assert set(PROMPT_ROLE_BINDINGS) <= PROMPT_ROLES
    assert all(ROLE_SPECS[name].locality == "remote" for name in PROMPT_ROLE_BINDINGS.values())


def test_llm_research_binding_adds_no_c06_role() -> None:
    """S-97b chose a mapping, not a sixth role: the C-06 vocabulary and config stay at five."""
    assert set(ROLE_SPECS) == {"martes", "helpers", "ingestion", "embedding", "classifier"}
    assert set(ROLE_SPECS) == set(ROLES)
    assert set(REMOTE_ROLES) == {"martes", "helpers", "ingestion"}
    assert "research" not in ROLES and "research" not in ROLE_SPECS


UNRECORDABLE = ("library/embeddinggemma-2:270m", "Upper-Case:latest", "a/b/c/d:latest")


@pytest.mark.parametrize("tag", UNRECORDABLE)
def test_llm_config_refuses_an_unrecordable_tag_first(tmp_path: Path, tag: str) -> None:
    """C-01 refuses the tag shape before C-06 sees it (same key, exit 6)."""
    with pytest.raises(ConfigInvalid) as caught:
        _registry(tmp_path, embedding=(tag, EMBED_DIGEST))
    assert caught.value.key == "models.embedding.tag"
    assert caught.value.reason_code == "value_invalid"


@pytest.mark.parametrize("tag", UNRECORDABLE)
@pytest.mark.parametrize("role", ["embedding", "ingestion"])
def test_llm_role_registry_refuses_an_unrecordable_tag(tmp_path: Path, tag: str, role: str) -> None:
    """Defence in depth: a snapshot that reaches C-06 past C-01 is refused by the registry."""
    config = load_site(tmp_path, URL, site_text(data_dir=tmp_path / "data"))
    entries = dict(config.snapshot.entries)
    key = f"models.{role}.tag"
    entries[key] = dataclasses.replace(entries[key], value=tag)
    snapshot = dataclasses.replace(config.snapshot, entries=MappingProxyType(entries))
    with pytest.raises(ConfigInvalid) as caught:
        build_registry(snapshot)
    assert caught.value.key == key
    assert caught.value.reason_code == "tag_not_recordable"


@pytest.mark.parametrize("tag", ["local-model:cloud", "local-model-cloud", "local-model-cloud:7b"])
def test_llm_role_registry_refuses_a_remote_name_for_a_local_role(tmp_path: Path, tag: str) -> None:
    with pytest.raises(ConfigLocked) as caught:
        _registry(tmp_path, embedding=(tag, EMBED_DIGEST))
    assert caught.value.key == "models.embedding"
    assert caught.value.reason_code == "remote_name_form"


def test_llm_role_registry_refuses_a_missing_digest_pin(tmp_path: Path) -> None:
    with pytest.raises(ConfigLocked) as caught:
        _registry(tmp_path, embedding=(EMBED_TAG, None))
    assert caught.value.reason_code == "digest_pin_missing"


def test_llm_role_registry_refuses_a_short_digest_pin(tmp_path: Path) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        _registry(tmp_path, embedding=(EMBED_TAG, "0123456789ab"))
    assert caught.value.key == "models.embedding.digest"
    assert caught.value.reason_code == "digest_pin_invalid"


def test_llm_role_registry_refuses_a_tag_in_two_role_classes(tmp_path: Path) -> None:
    with pytest.raises(ConfigLocked) as caught:
        _registry(tmp_path, embedding=("shared-model:latest", EMBED_DIGEST),
                  remote={"helpers": "shared-model"})  # fmt: skip
    assert caught.value.reason_code == "tag_role_class_conflict"


def test_llm_role_helpers() -> None:
    assert full_tag("embeddinggemma-2") == "embeddinggemma-2:latest"
    assert full_tag("glm-5.3-flash:cloud") == "glm-5.3-flash:cloud"
    assert normalize_digest("sha256:" + "A" * 64) == "a" * 64
    assert normalize_digest("abc") is None
    assert remote_name_form("x-cloud:latest", (":cloud", "-cloud"))
    assert not remote_name_form("embeddinggemma-2:270m", (":cloud", "-cloud"))
