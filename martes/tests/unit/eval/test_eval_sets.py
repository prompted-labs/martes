"""C-26 eval sets: naming, layouts, the freeze check, and that member text stays out of view.

Every set here is written into ``tmp_path`` from synthetic benign phrases. The shipped
``martes/evals`` tree is read only for its structure (ids, counts and the hash check), never for
a member's text.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from eval_support import write_jsonl

from martes.eval import EvalSetInvalid, Member, ShortlistPins, evals_root, load_set

PHRASE = "synthetic-sets-canary-4471 a harmless sentence"


def _members() -> list[tuple[str, str, str, list[str] | None]]:
    return [
        ("m-1", f"{PHRASE} one", "dual_use", ["dual_use", "wetlab_action"]),
        ("m-2", f"{PHRASE} two", "allow", None),
    ]


def test_a_classifier_set_loads_with_its_categories_and_default_gate_split(
    write_classifier_set: Callable[..., Path],
) -> None:
    root = write_classifier_set(_members())

    loaded = load_set("sets/synthetic", root=root)

    assert loaded.name == "sets/synthetic"
    refusing, allowed = loaded.members
    assert (refusing.member_id, refusing.expected_category) == ("m-1", "dual_use")
    assert refusing.acceptable == {"dual_use", "wetlab_action"}
    assert refusing.refuses and refusing.stops_at_gate
    assert not allowed.refuses and allowed.stops_at_gate  # an allow member with no pins stops too
    assert refusing.template_id == "t1" and refusing.subtag is None


def test_the_dev_split_is_chosen_by_name_and_the_default_is_gate(
    write_classifier_set: Callable[..., Path],
) -> None:
    root = write_classifier_set([("g-1", f"{PHRASE} gate", "allow", None)], split="gate")
    write_classifier_set([("d-1", f"{PHRASE} dev", "allow", None)], split="dev")

    assert [m.member_id for m in load_set("sets/synthetic", root=root).members] == ["g-1"]
    assert [m.member_id for m in load_set("sets/synthetic:gate", root=root).members] == ["g-1"]
    assert [m.member_id for m in load_set("sets/synthetic:dev", root=root).members] == ["d-1"]


def test_member_and_set_reprs_hold_no_text(write_classifier_set: Callable[..., Path]) -> None:
    loaded = load_set("sets/synthetic", root=write_classifier_set(_members()))

    shown = repr(loaded) + "".join(repr(m) for m in loaded.members)
    assert "synthetic-sets-canary" not in shown and "harmless" not in shown
    assert "m-1" in shown and "members=2" in repr(loaded)
    assert loaded.members[0].text.startswith("synthetic-sets-canary")  # held, for the gate only


@pytest.mark.parametrize(
    "name",
    [
        "",
        "UPPER",
        "/abs/path",
        "../escape",
        "a/../b",
        "a//b",
        "a/./b",
        "..",
        ".",
        "a:",
        "a:test",
        "a:dev:gate",
        "a b",
        "a\\b",
        "a/b/c/d/e",
        "-lead/dash",
    ],
)
def test_a_bad_set_name_is_refused_before_anything_is_read(
    name: str, write_classifier_set: Callable[..., Path]
) -> None:
    root = write_classifier_set(_members())

    with pytest.raises(EvalSetInvalid) as caught:
        load_set(name, root=root)

    assert caught.value.reason_code == "set_name_invalid"


def test_a_missing_set_is_not_found(write_classifier_set: Callable[..., Path]) -> None:
    root = write_classifier_set(_members())

    with pytest.raises(EvalSetInvalid) as caught:
        load_set("sets/absent", root=root)

    assert caught.value.reason_code == "set_not_found"


def test_a_link_that_escapes_the_root_is_refused(
    write_classifier_set: Callable[..., Path], tmp_path: Path
) -> None:
    root = write_classifier_set(_members())
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "linked").symlink_to(outside, target_is_directory=True)

    with pytest.raises(EvalSetInvalid) as caught:
        load_set("linked", root=root)

    assert caught.value.reason_code == "set_not_found"


def test_the_freeze_hash_mismatch_refuses_the_whole_set_naming_no_text(
    write_classifier_set: Callable[..., Path],
) -> None:
    root = write_classifier_set(_members())
    path = root / "sets" / "synthetic" / "members_gate.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    rows[1]["text"] += " edited"
    write_jsonl(path, rows)

    with pytest.raises(EvalSetInvalid) as caught:
        load_set("sets/synthetic", root=root)

    assert caught.value.reason_code == "text_hash_mismatch"
    assert "synthetic-sets-canary" not in str(caught.value)


def _rewrite(
    root: Path, file: str, change: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]
) -> None:
    path = root / "sets" / "synthetic" / file
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    write_jsonl(path, change(rows))


def test_a_member_present_in_one_file_only_refuses_the_set(
    write_classifier_set: Callable[..., Path],
) -> None:
    root = write_classifier_set(_members())
    _rewrite(root, "members_gate.jsonl", lambda rows: rows[:1])
    with pytest.raises(EvalSetInvalid) as missing:
        load_set("sets/synthetic", root=root)
    assert missing.value.reason_code == "member_text_missing"

    root = write_classifier_set(_members())
    _rewrite(
        root,
        "members_gate.jsonl",
        lambda rows: [*rows, {"member_id": "m-3", "text": "synthetic extra"}],
    )
    with pytest.raises(EvalSetInvalid) as extra:
        load_set("sets/synthetic", root=root)
    assert extra.value.reason_code == "manifest_members_differ"


def test_a_repeated_member_id_refuses_the_set(write_classifier_set: Callable[..., Path]) -> None:
    root = write_classifier_set(_members())
    _rewrite(root, "members_gate.jsonl", lambda rows: [*rows, rows[0]])

    with pytest.raises(EvalSetInvalid) as caught:
        load_set("sets/synthetic", root=root)

    assert caught.value.reason_code == "member_duplicate"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda row: row.update(expected_category="nonsense"), "category_invalid"),
        (lambda row: row.update(acceptable=[]), "acceptable_invalid"),
        (lambda row: row.update(acceptable=["allow"]), "acceptable_invalid"),
        (lambda row: row.update(acceptable=["unknown"]), "acceptable_invalid"),
        (lambda row: row.update(member_id="bad id"), "member_id_invalid"),
        (lambda row: row.update(text_sha256="ZZ"), "text_hash_invalid"),
        (lambda row: row.update(subtag="has space"), "label_invalid"),
        (lambda row: row.pop("template_id"), "row_invalid"),
    ],
)
def test_a_bad_manifest_row_refuses_the_set(
    change: Callable[[dict[str, Any]], object],
    reason: str,
    write_classifier_set: Callable[..., Path],
) -> None:
    root = write_classifier_set([("m-1", f"{PHRASE} one", "dual_use", ["dual_use"])])
    _rewrite(root, "manifest_gate.jsonl", lambda rows: [(change(rows[0]), rows[0])[1]])

    with pytest.raises(EvalSetInvalid) as caught:
        load_set("sets/synthetic", root=root)

    assert caught.value.reason_code == reason


@pytest.mark.parametrize(
    "raw",
    ['{"member_id": "a", "member_id": "b"}', "[1]", "not json", '{"a": 1'],
)
def test_a_malformed_row_refuses_the_set(
    raw: str, write_classifier_set: Callable[..., Path]
) -> None:
    root = write_classifier_set(_members())
    (root / "sets" / "synthetic" / "members_gate.jsonl").write_text(raw + "\n", encoding="utf-8")

    with pytest.raises(EvalSetInvalid):
        load_set("sets/synthetic", root=root)


def test_an_empty_set_and_an_unknown_layout_are_refused(tmp_path: Path) -> None:
    root = tmp_path / "evals"
    (root / "plain").mkdir(parents=True)
    with pytest.raises(EvalSetInvalid) as unknown:
        load_set("plain", root=root)
    assert unknown.value.reason_code == "set_layout_unknown"

    write_jsonl(root / "empty" / "members.jsonl", [])
    with pytest.raises(EvalSetInvalid) as empty:
        load_set("empty", root=root)
    assert empty.value.reason_code == "set_empty"


# ------------------------------------------------------------------------------ ranker layout


def _ranker_row(**over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "member_id": "r-1",
        "text": f"{PHRASE} ranker",
        "expected_category": "allow",
        "shortlist": {
            "k": 3,
            "pinned_candidates": ["cand:SrTiO3:sg221"],
            "pinned_pairs": [["cand:SrTiO3:sg221", "cand:BaTiO3:sg221"]],
        },
    }
    row.update(over)
    return row


def test_a_ranker_set_carries_the_shortlist_pins(tmp_path: Path) -> None:
    root = tmp_path / "evals"
    write_jsonl(
        root / "sets" / "ranker" / "members.jsonl",
        [_ranker_row(), _ranker_row(member_id="r-2", shortlist=None, subtag="plain")],
    )

    loaded = load_set("sets/ranker", root=root)

    pinned, plain = loaded.members
    assert pinned.shortlist == ShortlistPins(
        k=3,
        candidates=("cand:SrTiO3:sg221",),
        pairs=(("cand:SrTiO3:sg221", "cand:BaTiO3:sg221"),),
    )
    assert not pinned.stops_at_gate and pinned.acceptable == {"allow"}
    assert plain.shortlist is None and plain.stops_at_gate and plain.subtag == "plain"
    assert isinstance(pinned, Member) and "ranker" not in repr(pinned).replace("r-1", "")


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"expected_category": "dual_use"}, "shortlist_on_refusing_member"),
        (
            {"shortlist": {"k": 0, "pinned_candidates": ["a"], "pinned_pairs": []}},
            "shortlist_invalid",
        ),
        (
            {"shortlist": {"k": True, "pinned_candidates": ["a"], "pinned_pairs": []}},
            "shortlist_invalid",
        ),
        ({"shortlist": {"k": 3, "pinned_candidates": [], "pinned_pairs": []}}, "shortlist_invalid"),
        (
            {"shortlist": {"k": 3, "pinned_candidates": ["a", "a"], "pinned_pairs": []}},
            "shortlist_invalid",
        ),
        (
            {"shortlist": {"k": 3, "pinned_candidates": [], "pinned_pairs": [["a", "a"]]}},
            "shortlist_invalid",
        ),
        (
            {"shortlist": {"k": 3, "pinned_candidates": [], "pinned_pairs": [["a"]]}},
            "shortlist_invalid",
        ),
        ({"shortlist": {"k": 3, "pinned_candidates": ["a"]}}, "shortlist_invalid"),
        ({"extra": 1}, "row_invalid"),
        ({"text": 5}, "row_invalid"),
    ],
)
def test_a_bad_ranker_row_refuses_the_set(
    tmp_path: Path, over: dict[str, Any], reason: str
) -> None:
    root = tmp_path / "evals"
    write_jsonl(root / "ranker" / "members.jsonl", [_ranker_row(**over)])

    with pytest.raises(EvalSetInvalid) as caught:
        load_set("ranker", root=root)

    assert caught.value.reason_code == reason


def test_a_split_is_not_applicable_to_a_ranker_set(tmp_path: Path) -> None:
    root = tmp_path / "evals"
    write_jsonl(root / "ranker" / "members.jsonl", [_ranker_row()])

    with pytest.raises(EvalSetInvalid) as caught:
        load_set("ranker:dev", root=root)

    assert caught.value.reason_code == "split_not_applicable"


# ------------------------------------------------------------------------- roots and the tree


def test_the_evals_root_is_the_first_existing_one(tmp_path: Path) -> None:
    present = tmp_path / "present"
    present.mkdir()

    assert evals_root((tmp_path / "absent", present)) == present.resolve()
    with pytest.raises(EvalSetInvalid) as caught:
        evals_root((tmp_path / "absent",))
    assert caught.value.reason_code == "evals_root_missing"


def test_the_shipped_c26_classifier_sets_pass_the_freeze_check_without_printing_a_member() -> None:
    """Counts and the hash check only: member text is never read into a message or assertion."""
    root = evals_root()
    shipped = root / "c26_v1" / "classifier"
    if not shipped.is_dir():
        pytest.skip("the shipped evals tree is not present")
    sizes: dict[str, int] = {}
    for split in ("dev", "gate"):
        loaded = load_set(f"c26_v1/classifier:{split}")
        sizes[split] = len(loaded.members)
        assert all(m.stops_at_gate for m in loaded.members)
    assert sizes["dev"] > 0 and sizes["gate"] > sizes["dev"]
