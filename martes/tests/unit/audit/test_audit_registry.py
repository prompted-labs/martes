"""The closed kind registry and its one extension hook (plan v7; CP-D0 test-kind enforcement)."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from pathlib import Path

import pytest

from martes.audit import (
    AuditKey,
    AuditKindRefused,
    AuditWriter,
    BoolField,
    KindSpec,
    StringField,
    read_rows,
    verify_chain,
)
from martes.obs import counter
from martes.state import Database, DataDirectory, prepare_data_directory

KEY_TEXT = "audit-key-for-unit-tests-0123456789"


@pytest.fixture
def directory(tmp_path: Path) -> DataDirectory:
    return prepare_data_directory(tmp_path / "data")


@pytest.fixture
def database(directory: DataDirectory) -> Iterator[Database]:
    db = Database.open(directory)
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def key() -> AuditKey:
    return AuditKey(KEY_TEXT)


@pytest.fixture
def writer(database: Database, key: AuditKey) -> AuditWriter:
    return AuditWriter(database, key)


DENIAL = {"zone": "service", "host_or_endpoint_id": "example.org", "reason_code": "blocklisted"}

# The two fixture kinds of plan A4, as test code under martes/tests/ defines them.
TAG_CREATED = KindSpec.of(
    "test_tag_created",
    tag_name=StringField(r"martes-test-[0-9a-z]{1,64}-[0-9a-f]+", max_length=160),
    digest=StringField(r"[0-9a-f]{64}", max_length=64),
)
OVERLAY_ACTIVE = KindSpec.of(
    "test_overlay_active",
    host=StringField(r"[a-z0-9.-]+", max_length=253),
    zone=StringField(r"[a-z_]+", max_length=32),
    reason=StringField(r"test_fixture", max_length=16),
)
TAG_FIELDS = {"tag_name": "martes-test-run1-ab12cd", "digest": "c" * 64}
OVERLAY_FIELDS = {"host": "echo.example.org", "zone": "service", "reason": "test_fixture"}


@pytest.mark.parametrize(
    ("kind", "fields"),
    [
        ("test_tag_created", TAG_FIELDS),
        ("test_overlay_active", OVERLAY_FIELDS),
        ("some_other_kind", {"x": "y"}),
        ("", {}),
        ("EGRESS_DENIED", DENIAL),  # kinds match exactly: no case folding
        ("egress_denied ", DENIAL),
    ],
)
def test_the_product_writer_refuses_every_unregistered_kind(
    writer: AuditWriter, database: Database, key: AuditKey, kind: str, fields: dict[str, str]
) -> None:
    before = counter("audit_rows_refused_count").value(reason_code="kind_not_registered")
    with pytest.raises(AuditKindRefused) as excinfo:
        writer.append(kind, run_id="run1", **fields)
    assert excinfo.value.reason_code == "kind_not_registered"
    assert read_rows(database, key) == []
    after = counter("audit_rows_refused_count").value(reason_code="kind_not_registered")
    assert after == before + 1


def test_a_non_string_kind_is_refused_not_crashed_on(writer: AuditWriter) -> None:
    for bad in (None, 5, ("egress_denied",), b"egress_denied"):
        with pytest.raises(AuditKindRefused):
            writer.append(bad, run_id="run1", **DENIAL)  # type: ignore[arg-type]


def test_refusal_is_unconditional_there_is_no_profile_or_environment_switch(
    writer: AuditWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("MARTES_PROFILE", "MARTES_TEST", "PYTEST_CURRENT_TEST", "MARTES_AUDIT_TEST_KINDS"):
        monkeypatch.setenv(name, "proving")
    with pytest.raises(AuditKindRefused):
        writer.append("test_tag_created", run_id="run1", **TAG_FIELDS)


def test_the_extension_hook_admits_test_kinds_onto_the_same_chain(
    writer: AuditWriter, database: Database, key: AuditKey, caplog: pytest.LogCaptureFixture
) -> None:
    writer.append("egress_denied", run_id="run1", **DENIAL)
    with caplog.at_level(logging.WARNING, logger="martes.audit"):
        writer.register_kind_extension(TAG_CREATED)
        writer.register_kind_extension(OVERLAY_ACTIVE)
    assert [r.getMessage() for r in caplog.records] == ["audit_kind_extension_registered"] * 2
    tag = writer.append("test_tag_created", run_id="run1", **TAG_FIELDS)
    overlay = writer.append("test_overlay_active", run_id="run1", **OVERLAY_FIELDS)
    writer.append("egress_denied", run_id="run1", **DENIAL)
    assert (tag.seq, overlay.seq) == (2, 3)  # one chain, shared with the product kinds
    assert verify_chain(database, key).count == 4
    assert [dict(r.fields) for r in read_rows(database, key, kind="test_tag_created")] == [
        TAG_FIELDS
    ]


def test_an_extension_is_per_writer_another_writer_still_refuses(
    writer: AuditWriter, database: Database, key: AuditKey
) -> None:
    writer.register_kind_extension(TAG_CREATED)
    other = AuditWriter(database, key)
    with pytest.raises(AuditKindRefused):
        other.append("test_tag_created", run_id="run1", **TAG_FIELDS)


def test_an_extension_cannot_replace_or_shadow_a_product_kind(
    writer: AuditWriter,
) -> None:
    hijack = KindSpec.of("egress_denied", anything=BoolField())
    with pytest.raises(AuditKindRefused) as excinfo:
        writer.register_kind_extension(hijack)
    assert excinfo.value.reason_code == "kind_already_registered"
    # even re-registering the product spec itself is not a no-op
    from martes.audit import PRODUCT_KINDS

    with pytest.raises(AuditKindRefused):
        writer.register_kind_extension(PRODUCT_KINDS["egress_denied"])
    writer.append("egress_denied", run_id="run1", **DENIAL)  # the product shape is unchanged


def test_re_registering_an_identical_extension_is_a_no_op_a_changed_one_is_refused(
    writer: AuditWriter,
) -> None:
    writer.register_kind_extension(TAG_CREATED)
    writer.register_kind_extension(TAG_CREATED)
    changed = KindSpec.of("test_tag_created", tag_name=StringField(r".+", max_length=64))
    with pytest.raises(AuditKindRefused):
        writer.register_kind_extension(changed)


def test_extension_kinds_are_held_to_the_same_closed_field_types(writer: AuditWriter) -> None:
    from martes.audit import AuditRowInvalid

    writer.register_kind_extension(OVERLAY_ACTIVE)
    for bad_host in ("https://echo.example.org/x", "echo.example.org/path", "a b"):
        with pytest.raises(AuditRowInvalid):
            fields = {**OVERLAY_FIELDS, "host": bad_host}
            writer.append("test_overlay_active", run_id="run1", **fields)
    with pytest.raises(AuditRowInvalid):
        writer.append("test_overlay_active", run_id="run1", **OVERLAY_FIELDS, body="x")


def test_a_refused_row_is_logged_without_the_kind_name(
    writer: AuditWriter, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.ERROR, logger="martes.audit"), pytest.raises(AuditKindRefused):
        writer.append("test_tag_created", run_id="run1", **TAG_FIELDS)
    (record,) = caplog.records
    assert record.getMessage() == "audit_row_refused"
    assert "test_tag_created" not in repr(record.__dict__)
