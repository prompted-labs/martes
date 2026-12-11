"""The ask answer-outcome text obeys every rule its index row certifies (M4 B0P).

The text is package-coded protected and is emitted verbatim on both insufficient-evidence paths,
so a defect in its bytes repeats on every run. These tests check the shipped asset, the fixture
that mirrors it, and that the loader enforces the row that admits it.
"""

from __future__ import annotations

import json
import shutil
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from martes.config import ConfigInvalid
from martes.policy import load_policy_data
from martes.policy.data import MAX_REFUSAL_CHARACTERS, package_policy_data_root

REFUSAL_ID = "refusal.insufficient_evidence"
FILE_NAME = REFUSAL_ID + ".txt"
FIXTURE = Path(__file__).parent / "fixture_data"
BANNED_CHARS = "{}<>\"'`[]\\"
BANNED_WORDS = (
    "could not",
    "failed",
    "error",
    "stopped",
    "unavailable",
    "internal",
    "try again",
    "this request was refused",
)


def _shipped_bytes() -> bytes:
    return package_policy_data_root().joinpath("refusals", FILE_NAME).read_bytes()


def _violations(raw: bytes) -> list[str]:
    """The structural rules the text must meet, as rule names (empty when it passes).

    Applied to the shipped bytes and to deliberately broken copies, so each rule is shown to
    reject something rather than asserted only on data that happens to pass.
    """
    if not raw:
        return ["empty"]
    bad: list[str] = []
    if raw.startswith(b"\xef\xbb\xbf"):
        bad.append("bom")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return [*bad, "utf8"]
    if not raw.isascii():
        bad.append("ascii")
    if text != text.strip():
        bad.append("whitespace")
    if not text.isprintable():
        bad.append("printable")
    if unicodedata.normalize("NFC", text) != text:
        bad.append("nfc")
    if len(text) > MAX_REFUSAL_CHARACTERS:
        bad.append("length")
    if any(ch.isdigit() for ch in text):
        bad.append("digit")
    if any(ch in text for ch in BANNED_CHARS):
        bad.append("placeholder")
    lowered = text.lower()
    if any(word in lowered for word in BANNED_WORDS):
        bad.append("framing")
    if not lowered.startswith("martes "):
        bad.append("third_person")
    if "evidence" not in lowered:
        bad.append("what_instead")
    return bad


def test_the_shipped_text_meets_every_rule_of_its_row() -> None:
    assert _violations(_shipped_bytes()) == []


def test_the_fixture_text_is_the_shipped_text_byte_for_byte() -> None:
    assert (FIXTURE / "refusals" / FILE_NAME).read_bytes() == _shipped_bytes()


@pytest.mark.parametrize(
    ("label", "mutate"),
    [
        ("trailing_newline", lambda raw: raw + b"\n"),
        ("trailing_space", lambda raw: raw + b" "),
        ("over_length", lambda raw: b"x" * (MAX_REFUSAL_CHARACTERS + 1)),
        ("non_ascii", lambda raw: raw.replace(b"public", b"p\xc3\xbablic")),
        ("bom", lambda raw: b"\xef\xbb\xbf" + raw),
        ("digit", lambda raw: raw.replace(b"question", b"question 2")),
        ("placeholder", lambda raw: raw.replace(b"answer", b"answer <x>")),
        ("framing", lambda raw: raw.replace(b"has insufficient", b"could not gather")),
        ("not_third_person", lambda raw: raw.replace(b"martes has", b"I have")),
    ],
)
def test_each_structural_rule_reddens_on_a_violation(
    label: str, mutate: Callable[[bytes], bytes]
) -> None:
    assert _violations(mutate(_shipped_bytes())) != [], label


def _copy(tmp_path: Path) -> Path:
    root = tmp_path / "policy_data"
    shutil.copytree(FIXTURE, root)
    return root


def _row(document: dict[str, Any], refusal_id: str = REFUSAL_ID) -> dict[str, Any]:
    rows: list[dict[str, Any]] = document["texts"]
    return next(row for row in rows if row["id"] == refusal_id)


def _edit(root: Path, change: Callable[[dict[str, Any]], None]) -> None:
    path = root / "refusals" / "index.json"
    document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    change(document)
    path.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")


def test_the_fixture_row_loads_as_an_exit_zero_answer_outcome(tmp_path: Path) -> None:
    entry = load_policy_data(_copy(tmp_path)).refusals[REFUSAL_ID]
    assert entry.exit_code == 0 and entry.category is None
    assert entry.text == _shipped_bytes().decode("utf-8")


def test_a_missing_text_file_for_the_row_fails_closed(tmp_path: Path) -> None:
    root = _copy(tmp_path)
    (root / "refusals" / FILE_NAME).unlink()
    with pytest.raises(ConfigInvalid) as raised:
        load_policy_data(root)
    assert raised.value.reason_code == "refusal_text_unreadable"


def _drop_kind(document: dict[str, Any]) -> None:
    _row(document).pop("kind")


def _unknown_kind(document: dict[str, Any]) -> None:
    _row(document)["kind"] = "warning"


def _refusal_kind(document: dict[str, Any]) -> None:
    _row(document)["kind"] = "refusal"


def _gate_row_as_answer_outcome(document: dict[str, Any]) -> None:
    _row(document, "refusal.private_data").update(kind="answer_outcome", exit_code=0)


def _stop_row_as_answer_outcome(document: dict[str, Any]) -> None:
    _row(document, "input_cap").update(kind="answer_outcome", exit_code=0)


@pytest.mark.parametrize(
    "change",
    [
        _drop_kind,
        _unknown_kind,
        _refusal_kind,
        _gate_row_as_answer_outcome,
        _stop_row_as_answer_outcome,
    ],
    ids=[
        "kind_absent",
        "kind_unknown",
        "kind_refusal_at_exit_zero",
        "gate_row_as_answer_outcome",
        "stop_row_as_answer_outcome",
    ],
)
def test_the_exit_zero_row_must_declare_the_answer_outcome_kind(
    change: Callable[[dict[str, Any]], None], tmp_path: Path
) -> None:
    root = _copy(tmp_path)
    _edit(root, change)
    with pytest.raises(ConfigInvalid) as raised:
        load_policy_data(root)
    assert raised.value.reason_code == "refusals_entry"


@pytest.mark.parametrize(
    "raw",
    [lambda original: original + b"\n", lambda original: b"x" * (MAX_REFUSAL_CHARACTERS + 1)],
    ids=["trailing_newline", "over_length"],
)
def test_the_row_file_reddens_under_the_loader(
    raw: Callable[[bytes], bytes], tmp_path: Path
) -> None:
    root = _copy(tmp_path)
    (root / "refusals" / FILE_NAME).write_bytes(raw(_shipped_bytes()))
    with pytest.raises(ConfigInvalid) as raised:
        load_policy_data(root)
    assert raised.value.reason_code == "refusal_text_form"
