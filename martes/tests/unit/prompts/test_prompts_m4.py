"""M4 prompt assets: index pins and the two structural taint properties (BLP-t).

These tests are deliberately independent of ``martes.llm.prompts`` and of
``martes.contracts.CONTRACTS``: the ``martes.answer/1`` row is registered here before B0S adds
``Answer`` to ``CONTRACTS``, so importing the loader would fail for a reason that is B0S's,
not this step's (plan:324, "any index <-> contract-registry check passes once B0S lands").
They read the package files directly and compute every digest themselves.

What is pinned:

* every ``sha256`` in ``index.json`` equals the sha256 of the file it names -- computed, never
  copied, so a template edit without an index update fails;
* the ``ask`` answer prompt's input carries no question field, and its index row is labelled
  ``untainted`` -- option A (proposal section 4.12): the question reaches no answer call;
* the write-up input carries no statement text -- typed paper items only (section 4.10).

Each structural rule is paired with a planted-violation test, so a rule that silently stopped
detecting anything would itself fail. ``test_*_detector_flags_a_planted_*`` runs the same parser
over a doctored copy; the shipped-tree tests run it over the real file.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import Any, Final, cast

import martes

PROMPTS: Final = Path(martes.__file__).resolve().parent / "prompts"
INDEX: Final = PROMPTS / "index.json"

_FIELD: Final = re.compile(r"^- `([a-z][a-z0-9_]*)`:", re.MULTILINE)
_BACKTICKED: Final = re.compile(r"`([a-z][a-z0-9_]*)`")
_SNAKE: Final = re.compile(r"^[a-z][a-z0-9_]*$")

# A question could only arrive under a field whose name is one of these. Matching is exact on
# the parsed key, so a legitimate field such as `query_spec` is not confused with `query`.
_QUESTION_KEYS: Final = frozenset(
    {
        "question",
        "question_text",
        "request",
        "request_text",
        "raw_request",
        "user_message",
        "query",
        "prompt",
        "text",
        "input_text",
    }
)


def _index() -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(INDEX.read_text("utf-8")))


def _rows() -> dict[str, dict[str, Any]]:
    return {row["id"]: row for row in _index()["prompts"]}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _section(text: str, heading: str) -> str:
    """The body of one ``# <heading>`` section, up to the next ``# `` heading."""
    marker = f"# {heading}"
    start = text.index(marker) + len(marker)
    rest = text[start:]
    end = rest.find("\n# ")
    return rest if end == -1 else rest[:end]


def _top_level_keys(text: str) -> set[str]:
    """Top-level input keys named as ``- `key`:`` bullets in the ``# Input`` section."""
    return set(_FIELD.findall(_section(text, "Input")))


def _bullet_fields(text: str, key: str) -> set[str]:
    """Backticked snake_case names inside the ``- `key`:`` bullet and its continuation lines."""
    lines = _section(text, "Input").splitlines()
    found: list[str] = []
    capturing = False
    for line in lines:
        if line.startswith(f"- `{key}`:"):
            capturing = True
        elif capturing and line.startswith("- `"):
            break
        if capturing:
            found.extend(_BACKTICKED.findall(line))
    return {name for name in found if _SNAKE.match(name)}


def _sha_mismatches(prompts: Path, index_path: Path) -> dict[str, str]:
    """Every index row whose declared sha256 differs from its file's measured sha256."""
    bad: dict[str, str] = {}
    for row in json.loads(index_path.read_text("utf-8"))["prompts"]:
        measured = _sha((prompts / row["path"]).read_bytes())
        if measured != row["sha256"]:
            bad[row["path"]] = measured
    return bad


# --------------------------------------------------------------------------- index pins


def test_every_index_sha_equals_its_file_sha() -> None:
    bad = _sha_mismatches(PROMPTS, INDEX)
    assert bad == {}, f"index sha does not match the file bytes: {bad}"


def test_sha_check_detects_a_changed_file(tmp_path: Path) -> None:
    """Plant one changed byte in a copy and prove the check notices it."""
    root = tmp_path / "prompts"
    shutil.copytree(PROMPTS, root)
    target = root / "write_up.md"
    original = target.read_bytes()
    target.write_bytes(original[:-1] + bytes([original[-1] ^ 0x01]))
    bad = _sha_mismatches(root, root / "index.json")
    assert set(bad) == {"write_up.md"}, "an untouched-byte change went undetected"
    # restore and prove the copy passes again, so the detector is not merely always-red
    target.write_bytes(original)
    assert _sha_mismatches(root, root / "index.json") == {}


def test_touched_prompts_are_registered_with_bumped_versions() -> None:
    rows = _rows()
    assert rows["martes.prompt.query_spec"]["version"] == "0.3.0"
    assert rows["martes.prompt.write_up"]["version"] == "0.3.0"
    assert rows["martes.prompt.answer"]["version"] == "0.1.0"
    listed = {row["path"] for row in _index()["prompts"]}
    for name in sorted(p.name for p in PROMPTS.glob("*.md")):
        assert name in listed, f"template on disk but not in the index: {name}"


# --------------------------------------------------- answer prompt: no question, untainted


def test_answer_row_is_untainted_and_names_the_answer_contract() -> None:
    row = _rows()["martes.prompt.answer"]
    assert row["taint"] == "untainted"
    assert row["contract_id"] == "martes.answer/1"
    assert row["input_format"] == "martes.prompt_input.answer/0"
    assert row["role"] == "martes"
    assert row["path"] == "answer.md"


def test_answer_input_has_no_question_field() -> None:
    text = (PROMPTS / "answer.md").read_text("utf-8")
    keys = _top_level_keys(text)
    assert keys == {"input", "query_spec", "evidence"}, keys
    assert keys & _QUESTION_KEYS == set(), f"answer input admits a question field: {keys}"
    # the prompt states the structural property, not merely omits the field
    assert "no question" in text.lower()
    assert "no field a question could arrive in" in text
    assert "martes.prompt_input.answer/0" in text


def test_question_field_detector_flags_a_planted_field() -> None:
    text = (PROMPTS / "answer.md").read_text("utf-8")
    doctored = text.replace(
        "- `evidence`: one JSON array",
        "- `question`: the scientist's question.\n- `evidence`: one JSON array",
        1,
    )
    assert doctored != text
    keys = _top_level_keys(doctored)
    assert keys & _QUESTION_KEYS, "a planted question field went undetected"


# ------------------------------------------------- write-up prompt: typed items, no statement


def test_write_up_input_carries_no_statement_text() -> None:
    text = (PROMPTS / "write_up.md").read_text("utf-8")
    fields = _bullet_fields(text, "evidence")
    assert fields, "could not parse the write-up evidence fields"
    assert "evidence_id" in fields
    assert "statement" not in fields, f"write-up evidence carries statement text: {sorted(fields)}"
    # and the rule is stated, not only absent from the field list
    assert "no statement text" in text.lower()


def test_statement_field_detector_flags_a_planted_field() -> None:
    text = (PROMPTS / "write_up.md").read_text("utf-8")
    doctored = text.replace(
        "carrying `evidence_id`, `kind`",
        "carrying `evidence_id`, `statement`, `kind`",
        1,
    )
    assert doctored != text
    assert "statement" in _bullet_fields(doctored, "evidence"), "a planted statement field passed"


# --------------------------------------------------------------- interpret prompt: QuerySpec/2


def test_interpret_prompt_describes_query_spec_two() -> None:
    text = (PROMPTS / "query_spec.md").read_text("utf-8")
    assert "martes.query_spec/2" in text
    assert "ask_targets" in text
    assert "answer_kind" in text
    for kind in ("value", "range", "comparison", "list"):
        assert f"`{kind}`" in text, f"answer_kind value not named: {kind}"
    # ask targets are typed selectors, not free text
    assert '`{kind: "formula", formula}`' in text
    assert '`{kind: "element_set", elements}`' in text
