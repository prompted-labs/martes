"""Temporary-tag names, run ids and the two copy constants (S-12a; A13; C2)."""

from __future__ import annotations

import pytest

from admin import (
    COPY_SOURCE_CLOUD,
    COPY_SOURCE_EMBEDDING,
    COPY_SOURCES,
    AdminRefused,
    new_tag_name,
    tag_name_pattern,
)
from admin.names import check_run_id, listing_forms, run_id_of


def test_the_copy_sources_are_exactly_the_two_constants() -> None:
    assert COPY_SOURCES == frozenset({"glm-5.3-flash:cloud", "embeddinggemma-2:270m"})
    assert {COPY_SOURCE_CLOUD, COPY_SOURCE_EMBEDDING} == COPY_SOURCES
    assert COPY_SOURCE_CLOUD.endswith(":cloud")


def test_a_new_name_matches_its_own_run_only_and_is_fresh_each_time() -> None:
    first, second = new_tag_name("runa"), new_tag_name("runa")
    assert first != second
    assert first.startswith("martes-test-runa-")
    assert tag_name_pattern("runa").fullmatch(first)
    assert tag_name_pattern("runb").fullmatch(first) is None
    assert run_id_of(first) == "runa"


@pytest.mark.parametrize(
    "name",
    [
        "martes-test-runa-0123abcd\n",  # `$` would accept this; fullmatch does not
        "martes-test-runa-0123ABCD",
        "martes-test-runa-",
        "martes-test-runa-0123abcd:latest",
        "Martes-test-runa-0123abcd",
        " martes-test-runa-0123abcd",
        "martes-test-runa-01g3",
        "martes-test-runb-0123abcd",
        "xmartes-test-runa-0123abcd",
        "martes-test-runa-0123abcd/x",
        "embeddinggemma-2:270m",
        "martes-test-runa-０１２３",  # fullwidth digits are not ASCII hex
    ],
)
def test_the_run_pattern_refuses_every_near_miss(name: str) -> None:
    assert tag_name_pattern("runa").fullmatch(name) is None


@pytest.mark.parametrize("run_id", ["", "Run1", "run-1", "run_1", "r" * 65, None, 7])
def test_a_run_id_outside_the_c23_shape_is_refused(run_id: object) -> None:
    with pytest.raises(AdminRefused) as caught:
        check_run_id(run_id)
    assert caught.value.reason_code == "run_id_invalid"
    with pytest.raises(AdminRefused):
        tag_name_pattern(run_id)  # type: ignore[arg-type]


def test_run_id_of_reads_only_well_formed_names() -> None:
    assert run_id_of("martes-test-abc123-ff") == "abc123"
    assert run_id_of("martes-test-abc123-ff:latest") is None
    assert run_id_of("glm-5.3-flash:cloud") is None
    assert run_id_of(42) is None


def test_an_untagged_name_is_also_listed_with_latest() -> None:
    assert listing_forms("martes-test-a-ff") == {"martes-test-a-ff", "martes-test-a-ff:latest"}
    assert listing_forms("embeddinggemma-2:270m") == {"embeddinggemma-2:270m"}
