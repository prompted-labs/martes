"""The delete guard, point one (plan S-12a success criteria; A13; the driver's hard constraint).

The guard is a pure decision over data the caller has just read. These tests feed it each case
the plan names and the further fail-closed cases, and check that only the one fully recorded
case passes.
"""

from __future__ import annotations

import inspect
import json

import pytest

from admin import GUARD_PASSED, CreationIndex, CreationRecord, check_delete, parse_tags

NAME = "martes-test-runa-0123abcd"
D = "d" * 64


def record(tag_name: str = NAME, run_id: str = "runa", digest: str = D) -> CreationRecord:
    return CreationRecord(tag_name=tag_name, run_id=run_id, digest=digest, seq=1, row_hash="f" * 64)


def listing(*entries: tuple[str, object]) -> bytes:
    return json.dumps({"models": [{"name": n, "digest": d} for n, d in entries]}).encode()


def decide(
    name: object = NAME,
    *,
    records: dict[str, CreationRecord | str] | None = None,
    manifest: tuple[str, ...] = (NAME,),
    tags: bytes | None = None,
) -> str:
    decision = check_delete(
        name,
        records=CreationIndex({NAME: record()} if records is None else records),
        manifest_names=manifest,
        listing=parse_tags(tags if tags is not None else listing((NAME + ":latest", D))),
    )
    assert decision.allowed == (decision.reason_code == GUARD_PASSED)
    return decision.reason_code


def test_a_recorded_listed_unchanged_temporary_tag_passes() -> None:
    assert decide() == GUARD_PASSED


@pytest.mark.parametrize(
    "name",
    [
        "embeddinggemma-2:270m",
        "glm-5.3-flash:cloud",
        "llama-user",
        "martes-test-runa-0123abcd:latest",
        NAME + "\n",
        NAME.upper(),
        "martes-test-run-a-0123abcd",
        "",
        None,
        3,
    ],
)
def test_a_non_prefixed_or_malformed_name_is_refused(name: object) -> None:
    manifest = (name,) if isinstance(name, str) else ()
    assert decide(name, manifest=manifest) == "name_not_test_tag"


def test_another_runs_id_is_refused() -> None:
    # The row was written under run "runa", but the name carries run "runb".
    other = "martes-test-runb-0123abcd"
    assert (
        decide(
            other,
            records={other: record(tag_name=other, run_id="runa")},
            manifest=(other,),
            tags=listing((other + ":latest", D)),
        )
        == "run_id_mismatch"
    )


def test_a_changed_digest_is_refused() -> None:
    assert decide(tags=listing((NAME + ":latest", "e" * 64))) == "digest_mismatch"


def test_a_name_absent_from_the_manifest_is_refused() -> None:
    assert decide(manifest=()) == "not_in_manifest"
    assert decide(manifest=("martes-test-runa-ffff",)) == "not_in_manifest"


def test_a_manifest_name_with_no_chained_row_is_refused() -> None:
    assert decide(records={}) == "creation_record_missing"


@pytest.mark.parametrize("reason", ["creation_record_ambiguous", "creation_record_invalid"])
def test_an_unusable_row_is_refused(reason: str) -> None:
    assert decide(records={NAME: reason}) == reason


@pytest.mark.parametrize(
    ("tags", "reason"),
    [
        (listing(("llama-user:latest", D)), "tag_absent"),
        (listing((NAME + ":latest", None)), "digest_unverifiable"),
        (listing((NAME + ":latest", "sha256:" + D)), "digest_unverifiable"),
        (listing((NAME.upper() + ":latest", D)), "tag_list_ambiguous"),
        (listing((NAME, D), (NAME + ":latest", D)), "tag_list_ambiguous"),
    ],
)
def test_the_current_listing_must_hold_exactly_that_tag_with_a_usable_digest(
    tags: bytes, reason: str
) -> None:
    assert decide(tags=tags) == reason


def test_the_guard_takes_data_only_and_no_override() -> None:
    parameters = inspect.signature(check_delete).parameters
    assert list(parameters) == ["tag_name", "records", "manifest_names", "listing"]
    assert all(p.default is inspect.Parameter.empty for p in parameters.values())
