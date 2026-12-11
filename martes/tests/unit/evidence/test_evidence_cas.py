"""The content store (DoD 3): content-addressed, private, and it refuses request-derived content."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

import pytest

from martes.contracts import QuerySpec, RequestDerived
from martes.contracts.query_spec import ElementFilter
from martes.evidence import (
    CAS_KINDS,
    CasCorrupt,
    CasRefused,
    ContentStore,
    FetchBody,
    plan_fetch,
)
from martes.state import DataDirectory, prepare_data_directory


@pytest.fixture
def directory(tmp_path: Path) -> DataDirectory:
    return prepare_data_directory(tmp_path / "data")


@pytest.fixture
def store(directory: DataDirectory) -> ContentStore:
    return ContentStore(directory)


def test_an_object_is_kept_under_the_hash_of_its_bytes_and_read_back(store: ContentStore) -> None:
    data = b"%PDF-1.7 a public paper"
    digest = store.put(data, kind="pdf", tainted=False)
    assert digest == hashlib.sha256(data).hexdigest()
    assert store.get(digest) == data
    assert store.has(digest)
    path = store.root / digest[:2] / digest
    assert path.read_bytes() == data
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.root.stat().st_mode) == 0o700
    # the same bytes again: the same name, nothing duplicated, no temporary left behind
    assert store.put(data, kind="render", tainted=False) == digest
    assert [p.name for p in path.parent.iterdir()] == [digest]
    assert store.put(b"", kind="markdown", tainted=False) == hashlib.sha256(b"").hexdigest()


def test_the_kinds_are_the_designs(store: ContentStore) -> None:
    assert set(CAS_KINDS) == {
        "pdf",
        "render",
        "crop",
        "markdown",
        "llm_text",
        "parse",
        "visuals",
        "jsonld",
        "shacl",
        "paper_vocabulary",
    }
    for kind in CAS_KINDS:
        store.put(kind.encode(), kind=kind, tainted=False)
    with pytest.raises(CasRefused) as exc:
        store.put(b"x", kind="request", tainted=False)
    assert exc.value.reason_code == "kind_unknown"


def test_request_derived_content_is_refused_and_nothing_is_written(
    store: ContentStore, directory: DataDirectory
) -> None:
    secret = "find me a lead-free ceramic CANARY-qz81"  # noqa: S105 -- canary text, not a secret
    spec = QuerySpec(
        material_class="oxide_dielectric",
        hard_filters=[ElementFilter(symbol="O", presence="required")],
        preferences=[],
        fuzzy_defaults=[],
        mode="triage",
    )
    for tainted_value in (
        RequestDerived(secret),
        FetchBody(service="materials-project", params=(("elements", "O"),)),
        plan_fetch(spec),
    ):
        with pytest.raises(CasRefused) as exc:
            store.put(tainted_value, kind="llm_text", tainted=False)
        assert exc.value.reason_code == "request_derived"
        assert "CANARY" not in str(exc.value)
    assert not (directory.root / "cas").exists()


def test_tainted_must_be_stated_false(store: ContentStore, directory: DataDirectory) -> None:
    with pytest.raises(CasRefused) as exc:
        store.put(b"an interpret output", kind="llm_text", tainted=True)
    assert exc.value.reason_code == "tainted"
    with pytest.raises(CasRefused):
        store.put(b"undeclared", kind="llm_text", tainted=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        store.put(b"undeclared", kind="llm_text")  # type: ignore[call-arg]
    assert not (directory.root / "cas").exists()


def test_only_exact_bytes_are_accepted(store: ContentStore) -> None:
    class Bytes(bytes):
        __slots__ = ()

    for bad in ("a string", bytearray(b"x"), memoryview(b"x"), Bytes(b"x"), None, 3):
        with pytest.raises(CasRefused) as exc:
            store.put(bad, kind="pdf", tainted=False)
        assert exc.value.reason_code == "not_bytes"


def test_a_tampered_object_is_not_returned(store: ContentStore) -> None:
    digest = store.put(b"original", kind="pdf", tainted=False)
    path = store.root / digest[:2] / digest
    path.write_bytes(b"edited")
    with pytest.raises(CasCorrupt):
        store.get(digest)
    with pytest.raises(CasCorrupt):  # and a put of the original refuses to trust the edit
        store.put(b"original", kind="pdf", tainted=False)


def test_a_planted_link_or_loose_mode_is_refused(store: ContentStore, tmp_path: Path) -> None:
    digest = store.put(b"original", kind="pdf", tainted=False)
    path = store.root / digest[:2] / digest
    path.chmod(0o644)
    with pytest.raises(CasCorrupt):
        store.get(digest)
    path.chmod(0o600)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_bytes(b"original")
    path.unlink()
    os.symlink(elsewhere, path)
    with pytest.raises(CasCorrupt):
        store.get(digest)


def test_digests_are_checked_and_a_missing_object_is_a_key_error(store: ContentStore) -> None:
    for bad in ("", "abc", "A" * 64, "../" + "a" * 61, None, 5):
        with pytest.raises(CasRefused) as exc:
            store.get(bad)  # type: ignore[arg-type]
        assert exc.value.reason_code == "digest_invalid"
        with pytest.raises(CasRefused):
            store.has(bad)  # type: ignore[arg-type]
    with pytest.raises(KeyError):
        store.get("a" * 64)
    assert store.has("a" * 64) is False
