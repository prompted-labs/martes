"""The ``test_tag_created`` creation row: written from test code, read back chain-verified (C2)."""

from __future__ import annotations

import pytest
from admin_fake_daemon import tamper

from admin import (
    TEST_TAG_CREATED_KIND,
    AdminRefused,
    creation_writer,
    new_tag_name,
    read_creation_records,
    record_creation,
)
from martes.audit import (
    AuditKey,
    AuditKindRefused,
    AuditWriter,
    KindSpec,
    StringField,
)
from martes.state import Database, DataDirectory

D = "d" * 64


def test_the_product_writer_alone_refuses_the_kind(database: Database, key: AuditKey) -> None:
    with pytest.raises(AuditKindRefused):
        AuditWriter(database, key).append(
            TEST_TAG_CREATED_KIND, run_id="runa", tag_name="martes-test-runa-ff", digest=D
        )


def test_a_creation_row_reads_back_with_its_run_and_digest(
    database: Database, key: AuditKey
) -> None:
    writer = creation_writer(database, key)
    name = new_tag_name("runa")
    written = record_creation(writer, run_id="runa", tag_name=name, digest=D)
    found = read_creation_records(database, key).lookup(name)
    assert (found.tag_name, found.run_id, found.digest) == (name, "runa", D)
    assert found.row_hash == written.row_hash


def test_a_name_with_no_row_is_missing(database: Database, key: AuditKey) -> None:
    creation_writer(database, key)
    with pytest.raises(AdminRefused) as caught:
        read_creation_records(database, key).lookup("martes-test-runa-ff")
    assert caught.value.reason_code == "creation_record_missing"


def test_a_name_recorded_twice_has_no_single_digest(database: Database, key: AuditKey) -> None:
    writer = creation_writer(database, key)
    record_creation(writer, run_id="runa", tag_name="martes-test-runa-ff", digest=D)
    record_creation(writer, run_id="runa", tag_name="martes-test-runa-ff", digest="e" * 64)
    with pytest.raises(AdminRefused) as caught:
        read_creation_records(database, key).lookup("martes-test-runa-ff")
    assert caught.value.reason_code == "creation_record_ambiguous"


@pytest.mark.parametrize(
    ("tag_name", "digest", "reason"),
    [
        ("martes-test-runb-ff", D, "creation_name_invalid"),
        ("embeddinggemma-2:270m", D, "creation_name_invalid"),
        ("martes-test-runa-ff", "sha256:" + D, "digest_unverifiable"),
        ("martes-test-runa-ff", "D" * 64, "digest_unverifiable"),
    ],
)
def test_record_creation_refuses_another_runs_name_and_a_bad_digest(
    database: Database, key: AuditKey, tag_name: str, digest: str, reason: str
) -> None:
    writer = creation_writer(database, key)
    with pytest.raises(AdminRefused) as caught:
        record_creation(writer, run_id="runa", tag_name=tag_name, digest=digest)
    assert caught.value.reason_code == reason
    assert len(read_creation_records(database, key)) == 0


def test_an_edited_row_makes_the_whole_chain_unverifiable(
    database: Database, key: AuditKey, directory: DataDirectory
) -> None:
    writer = creation_writer(database, key)
    record_creation(writer, run_id="runa", tag_name="martes-test-runa-ff", digest=D)
    record_creation(writer, run_id="runa", tag_name="martes-test-runa-ee", digest=D)
    tamper(directory, "UPDATE audit_chain SET fields_json = replace(fields_json, 'ddd', 'eee')"
                      " WHERE seq = 1")  # fmt: skip
    with pytest.raises(AdminRefused) as caught:
        read_creation_records(database, key)
    assert caught.value.reason_code == "chain_unverifiable"


def test_a_database_without_the_chain_is_unreadable(database: Database, key: AuditKey) -> None:
    with pytest.raises(AdminRefused) as caught:
        read_creation_records(database, key)
    assert caught.value.reason_code == "chain_unreadable"


def test_a_row_of_another_shape_under_the_kind_name_is_unusable(
    database: Database, key: AuditKey
) -> None:
    other = AuditWriter(database, key)
    other.register_kind_extension(
        KindSpec.of(
            TEST_TAG_CREATED_KIND,
            tag_name=StringField(r"martes-test-[0-9a-z]+-[0-9a-f]+"),
            digest=StringField(r"[0-9a-z]{1,64}"),
        )
    )
    other.append(TEST_TAG_CREATED_KIND, run_id="runa", tag_name="martes-test-runa-ff", digest="x")
    with pytest.raises(AdminRefused) as caught:
        read_creation_records(database, key).lookup("martes-test-runa-ff")
    assert caught.value.reason_code == "creation_record_invalid"
