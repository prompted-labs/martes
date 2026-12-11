"""Strict parsing of the model list, name matching and the before-and-after diff (T-4 step 7)."""

from __future__ import annotations

import json

import pytest

from admin import AdminRefused, diff_snapshots, find_entry, parse_tags
from admin.listing import name_is_absent, snapshot_of

D = "a" * 64


def body(*models: dict[str, object]) -> bytes:
    return json.dumps({"models": list(models)}).encode()


def test_the_documented_shape_parses_with_digest_and_remote_fields() -> None:
    entries = parse_tags(
        body(
            {"name": "x:latest", "model": "x:latest", "digest": D},
            {"name": "c:cloud", "digest": D, "remote_model": "c", "remote_host": "https://h"},
        )
    )
    assert entries[0].digest == D and entries[0].remote_model is None
    assert entries[1].model == "c:cloud" and entries[1].remote_host == "https://h"


@pytest.mark.parametrize("digest", ["sha256:" + D, "A" * 64, "a" * 63, "", None])
def test_a_digest_that_is_not_64_lowercase_hex_is_unusable(digest: object) -> None:
    (entry,) = parse_tags(body({"name": "x:latest", "digest": digest}))
    assert entry.digest is None


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[]",
        b"{}",
        b'{"models": {}}',
        b'{"models": [1]}',
        b'{"models": [{"model": "x"}]}',
        b'{"models": [{"name": ""}]}',
        b'{"models": [{"name": "x", "digest": 5}]}',
        b'{"models": [{"name": "x", "remote_host": []}]}',
        b"\xff\xfe",
    ],
)
def test_anything_else_is_an_unreadable_list(raw: bytes) -> None:
    with pytest.raises(AdminRefused) as caught:
        parse_tags(raw)
    assert caught.value.reason_code == "tag_list_unreadable"


def test_an_untagged_name_finds_its_latest_entry() -> None:
    entries = parse_tags(body({"name": "martes-test-a-ff:latest", "digest": D}))
    found = find_entry(entries, "martes-test-a-ff")
    assert found is not None and found.digest == D
    assert find_entry(entries, "martes-test-a-fe") is None


def test_a_differently_cased_entry_is_a_conflict_not_a_match() -> None:
    entries = parse_tags(body({"name": "MARTES-TEST-A-FF:latest", "digest": D}))
    with pytest.raises(AdminRefused) as caught:
        find_entry(entries, "martes-test-a-ff")
    assert caught.value.reason_code == "tag_list_ambiguous"
    assert not name_is_absent(entries, "martes-test-a-ff")


def test_two_entries_for_one_name_are_ambiguous() -> None:
    entries = parse_tags(
        body({"name": "martes-test-a-ff", "digest": D}, {"name": "martes-test-a-ff:latest"})
    )
    with pytest.raises(AdminRefused) as caught:
        find_entry(entries, "martes-test-a-ff")
    assert caught.value.reason_code == "tag_list_ambiguous"


def test_the_diff_sees_names_digests_and_remote_fields() -> None:
    before = snapshot_of(parse_tags(body({"name": "u:latest", "digest": D})))
    assert diff_snapshots(before, before).empty
    re_pointed = snapshot_of(parse_tags(body({"name": "u:latest", "digest": "b" * 64})))
    assert not diff_snapshots(before, re_pointed).empty
    remote = snapshot_of(parse_tags(body({"name": "u:latest", "digest": D, "remote_host": "h"})))
    changed = diff_snapshots(before, remote)
    assert len(changed.added) == 1 and len(changed.removed) == 1
    extra = snapshot_of(
        parse_tags(body({"name": "u:latest", "digest": D}, {"name": "v:latest", "digest": D}))
    )
    assert diff_snapshots(before, extra).added and not diff_snapshots(before, extra).removed
