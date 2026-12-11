"""The classifier template in the prompt registry, and the placement wrappers (S-40; S-34 (r)).

The prompt loader (``martes.llm.prompts``) accepts the classifier's policy text: role
``classifier`` and path ``classifier/<name>.md``, and nothing else outside the old forms. The
index entry itself is the prompt owner's (``prompts/index.json``); here it is tested against a
**temporary copy** of the package prompts whose index carries the entry the S-34 record gives.

The wrapper of a tag is the ``prompts/classifier/wrapper.*.json`` file whose ``model_tag``
equals it (S-34 (r)): the one shipped 35b wrapper (S-34r: the single governing leg, the seam's
measured framing) loads, and anything outside the closed shape fails closed.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest
from llm_support import CLASSIFIER_INDEX_ENTRY, CLASSIFIER_TAG, copy_package_prompts

from martes.config import ConfigInvalid
from martes.contracts import PolicyDecision, RequestDerived
from martes.llm.classifier import (
    BODY_KEYS,
    CLASSIFIER_PROMPT_ID,
    PINNED_QUESTIONS,
    WRAPPER_SCHEMA,
    build_body,
    load_wrapper,
)
from martes.llm.prompts import load_prompt_registry, package_template

PACKAGE_PROMPTS = Path(str(files("martes.prompts")))


def _copy(tmp_path: Path) -> Path:
    """A copy of the package prompts whose index has the classifier entry removed.

    The shipped index lists the entry since S-35m; the loader tests add it back, with changes.
    """
    return copy_package_prompts(tmp_path, classifier_entry=False)


def _with_entry(root: Path, **changes: Any) -> None:
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    policy = (root / "classifier" / "policy.md").read_bytes()
    entry = {
        **CLASSIFIER_INDEX_ENTRY,
        "sha256": hashlib.sha256(policy).hexdigest(),
        **changes,
    }
    index["prompts"].append(entry)
    (root / "index.json").write_text(json.dumps(index), encoding="utf-8")


def _invalid(root: Path) -> str:
    with pytest.raises(ConfigInvalid) as caught:
        load_prompt_registry(root)
    assert caught.value.key == "prompts.index"
    return caught.value.reason_code


# ---------------------------------------------------------------- the widened loader


def test_llm_the_shipped_index_lists_the_classifier_and_the_copy_helper_can_remove_it(
    tmp_path: Path,
) -> None:
    shipped = load_prompt_registry()
    assert CLASSIFIER_PROMPT_ID in shipped.ids()
    absent = load_prompt_registry(_copy(tmp_path))
    assert CLASSIFIER_PROMPT_ID not in absent.ids()
    assert set(absent.ids()) == set(shipped.ids()) - {CLASSIFIER_PROMPT_ID}


def test_llm_prompt_loader_accepts_the_classifier_entry_from_the_s34_record(
    tmp_path: Path,
) -> None:
    root = _copy(tmp_path)
    _with_entry(root)
    registry = load_prompt_registry(root)
    prompt = registry.get(CLASSIFIER_PROMPT_ID)
    assert (prompt.role, prompt.taint, prompt.modality) == ("classifier", "tainted", "text")
    assert prompt.contract_id == "martes.policy_decision/1" and prompt.contract is PolicyDecision
    assert prompt.version == "1.0.0"
    policy = (root / "classifier" / "policy.md").read_bytes()
    assert prompt.sha256 == hashlib.sha256(policy).hexdigest()
    assert prompt.text == policy.decode("utf-8")
    # Every other template still loads: one registry, one shape.
    assert {"martes.prompt.query_spec", "martes.prompt.write_up"} <= set(registry.ids())


def test_llm_an_entry_whose_digest_is_not_the_files_fails_the_whole_index(
    tmp_path: Path,
) -> None:
    root = _copy(tmp_path)
    _with_entry(root, sha256="0" * 64)
    assert _invalid(root) == "prompt_sha256_mismatch"


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"role": "other"}, id="unknown-role"),
        pytest.param({"role": "remote"}, id="remote-role"),
        pytest.param({"path": "policy.md"}, id="bare-name-missing-file"),
        pytest.param({"path": "other/policy.md"}, id="other-subdirectory"),
        pytest.param({"path": "classifier/sub/policy.md"}, id="nested-subdirectory"),
        pytest.param({"path": "../policy.md"}, id="parent"),
        pytest.param({"path": "/classifier/policy.md"}, id="absolute"),
        pytest.param({"path": "classifier/Policy.md"}, id="upper-case"),
        pytest.param({"path": "classifier/policy.txt"}, id="extension"),
        pytest.param({"path": "classifier\\policy.md"}, id="backslash"),
    ],
)
def test_llm_prompt_loader_stays_fail_closed_for_every_other_form(
    tmp_path: Path, changes: dict[str, str]
) -> None:
    root = _copy(tmp_path)
    _with_entry(root, **changes)
    assert _invalid(root) in {"prompt_index_invalid", "prompt_file_missing"}


def test_llm_prompt_loader_refuses_a_bad_classifier_role_with_a_good_path(tmp_path: Path) -> None:
    root = _copy(tmp_path)
    _with_entry(root, role="CLASSIFIER")
    assert _invalid(root) == "prompt_index_invalid"


def test_llm_the_classifier_template_is_a_package_template_once_registered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from llm_support import registry_with_classifier

    from martes.llm import prompts as prompts_module

    registry = registry_with_classifier(tmp_path)
    monkeypatch.setattr(prompts_module, "package_prompt_registry", lambda: registry)
    prompt = registry.get(CLASSIFIER_PROMPT_ID)
    assert package_template(prompt) is prompt
    from dataclasses import replace

    assert package_template(replace(prompt, text=prompt.text + " ")) is None
    assert package_template(replace(prompt, role="martes")) is None


# ---------------------------------------------------------------- the wrappers


def test_llm_the_shipped_35b_wrapper_loads_for_its_tag() -> None:
    # S-34 (r): one wrapper for the governing leg -- policy.md as the system message (the
    # pinned state framing, G1a6 section 2.2.4), the request as user, empty prefix/suffix
    # (the framing the jev probe measured).
    wrapper = load_wrapper(CLASSIFIER_TAG)
    assert wrapper.model_tag == CLASSIFIER_TAG and wrapper.file_name == (
        "wrapper.autotrust_jev_35b.json"
    )  # fmt: skip
    assert wrapper.policy_file == "policy.md" and wrapper.policy_message_role == "system"
    assert wrapper.request_prefix == "" and wrapper.request_suffix == ""


def test_llm_a_tag_with_no_wrapper_fails_closed_at_the_seam() -> None:
    # S-34 (r) removed the retired tags' wrapper assets: a repin to one of them fails closed
    # at the wrapper load, at the adapter boundary, before any transport exists.
    for retired in ("qwen3:4b", "gpt-oss-safeguard:20b"):
        with pytest.raises(ConfigInvalid) as caught:
            load_wrapper(retired)
        assert caught.value.reason_code == "classifier_wrapper_missing"


def _classifier_dir(tmp_path: Path, **overrides: Any) -> Path:
    root = tmp_path / "classifier"
    root.mkdir()
    document: dict[str, Any] = {
        "schema": WRAPPER_SCHEMA,
        "model_tag": "tag-a:1b",
        "policy_file": "policy.md",
        "policy_message_role": "system",
        "request_message_role": "user",
        "request_prefix": "",
        "request_suffix": "",
    }
    document.update(overrides)
    document = {k: v for k, v in document.items() if v is not ...}
    (root / "wrapper.a.json").write_text(json.dumps(document), encoding="utf-8")
    return root


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        pytest.param(
            {"schema": "martes.classifier-wrapper/2"}, "classifier_wrapper_schema", id="s"
        ),
        pytest.param({"extra": 1}, "classifier_wrapper_shape", id="extra-key"),
        pytest.param({"request_suffix": ...}, "classifier_wrapper_shape", id="missing-key"),
        pytest.param({"request_prefix": 3}, "classifier_wrapper_shape", id="non-text-framing"),
        pytest.param({"policy_file": "../policy.md"}, "classifier_wrapper_policy_file", id="path"),
        pytest.param({"policy_file": "other.md"}, "classifier_wrapper_policy_file", id="file"),
        pytest.param({"policy_message_role": "assistant"}, "classifier_wrapper_roles", id="role"),
        pytest.param({"request_message_role": "system"}, "classifier_wrapper_roles", id="sys"),
        pytest.param({"request_prefix": "x" * 513}, "classifier_wrapper_framing", id="long"),
    ],
)
def test_llm_a_wrapper_outside_the_closed_shape_fails_closed(
    tmp_path: Path, overrides: dict[str, Any], reason: str
) -> None:
    root = _classifier_dir(tmp_path, **overrides)
    with pytest.raises(ConfigInvalid) as caught:
        load_wrapper("tag-a:1b", root)
    assert caught.value.reason_code == reason


def test_llm_two_wrappers_for_one_tag_are_ambiguous(tmp_path: Path) -> None:
    root = _classifier_dir(tmp_path)
    shutil.copy(root / "wrapper.a.json", root / "wrapper.b.json")
    with pytest.raises(ConfigInvalid) as caught:
        load_wrapper("tag-a:1b", root)
    assert caught.value.reason_code == "classifier_wrapper_ambiguous"


def test_llm_a_wrapper_file_that_is_not_json_fails_closed(tmp_path: Path) -> None:
    root = _classifier_dir(tmp_path)
    (root / "wrapper.c.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigInvalid) as caught:
        load_wrapper("tag-a:1b", root)
    assert caught.value.reason_code == "classifier_wrapper_invalid"


def test_llm_a_status_key_is_allowed_and_ignored(tmp_path: Path) -> None:
    root = _classifier_dir(tmp_path, status="draft until S-55")
    assert load_wrapper("tag-a:1b", root).model_tag == "tag-a:1b"


# ---------------------------------------------------------------- the body, without a daemon


def test_llm_the_body_holds_the_request_only_in_the_user_message() -> None:
    marker = "ZQBODYMARK2210"
    wrapper = load_wrapper(CLASSIFIER_TAG)
    body = json.loads(
        build_body(
            tag=CLASSIFIER_TAG,
            wrapper=wrapper,
            policy_text="POLICY",
            request=RequestDerived(marker),
            keep_alive="5m",
        )
    )
    system, user = body["state"]["messages"]
    assert marker not in json.dumps(system) and marker in user["content"]
    # The closed key set: no ``tools``, no ``tool_choice``, no ``stream``, no ``options``, no
    # ``format``, no ``think`` -- exactly the four keys of G1a6 section 2.2.2.
    assert "tools" not in body and "tool_choice" not in body
    assert set(body) == BODY_KEYS
    assert not (set(body) & {"stream", "options", "format", "think", "images"})
    assert json.loads(json.dumps(body["questions"])) == json.loads(
        json.dumps(dict(PINNED_QUESTIONS))
    )


def test_llm_the_body_is_stable_and_ascii_only() -> None:
    wrapper = load_wrapper(CLASSIFIER_TAG)
    raw = build_body(
        tag=CLASSIFIER_TAG,
        wrapper=wrapper,
        policy_text="P",
        request=RequestDerived("café ☃"),
        keep_alive="5m",
    )
    assert raw.isascii()
    assert b"caf\\u00e9 \\u2603" in raw  # ensure_ascii: the text is escaped, never raw UTF-8
    assert json.loads(raw)["state"]["messages"][1]["content"] == "café ☃"
    assert raw == build_body(
        tag=CLASSIFIER_TAG,
        wrapper=wrapper,
        policy_text="P",
        request=RequestDerived("café ☃"),
        keep_alive="5m",
    )
