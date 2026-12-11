"""Every audit event is a valid ``martes.log/1`` line and carries no kind, field or value."""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from martes.audit import (
    AuditChainBroken,
    AuditKey,
    AuditKeyMissing,
    AuditKindRefused,
    AuditRowInvalid,
    AuditWriter,
    KindSpec,
    StringField,
    verify_chain,
)
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import validate_log_record
from martes.state import Database, DataDirectory, prepare_data_directory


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


def lines(caplog: pytest.LogCaptureFixture) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for record in caplog.records:
        parsed = json.loads(MartesFormatter().format(record))
        assert validate_log_record(parsed) == [], parsed
        assert parsed["event"] == record.getMessage()  # not replaced by the fallback line
        out.append(parsed)
    return out


def test_audit_events_validate_and_hold_only_reason_and_type(
    database: Database, directory: DataDirectory, caplog: pytest.LogCaptureFixture
) -> None:
    key = AuditKey("audit-key-for-unit-tests-0123456789")
    writer = AuditWriter(database, key)
    with caplog.at_level(logging.DEBUG, logger="martes.audit"):
        writer.append(
            "egress_denied",
            run_id="run1",
            zone="service",
            host_or_endpoint_id="example.org",
            reason_code="blocklisted",
        )
        with pytest.raises(AuditKindRefused):
            writer.append("test_tag_created", run_id="run1")
        with pytest.raises(AuditRowInvalid):
            writer.append("egress_denied", run_id="run1", zone="service")
        writer.register_kind_extension(KindSpec.of("probe_kind", x=StringField(r"[a-z]+")))
        conn = sqlite3.connect(directory.db_path)
        try:
            conn.execute("DROP TRIGGER audit_chain_no_update")
            conn.execute("UPDATE audit_chain SET run_id = 'forged'")
            conn.commit()
        finally:
            conn.close()
        with pytest.raises(AuditChainBroken):
            verify_chain(database, key)
    out = lines(caplog)
    assert [(e["event"], e["level"]) for e in out] == [
        ("audit_row_appended", "debug"),
        ("audit_row_refused", "error"),
        ("audit_row_refused", "error"),
        ("audit_kind_extension_registered", "warning"),
        ("audit_chain_broken", "error"),
    ]
    reasons = [e.get("reason_code") for e in out]
    assert reasons == [None, "kind_not_registered", "field_missing", None, "audit_chain_broken"]
    blob = json.dumps(out)
    for leaked in ("test_tag_created", "probe_kind", "example.org", "egress_denied"):
        assert leaked not in blob


def test_key_events_validate_and_hold_only_a_reason_code(
    database: Database, directory: DataDirectory, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from martes.audit import provision_key

    key_file = tmp_path / "keys" / "audit.key"
    with caplog.at_level(logging.DEBUG, logger="martes.audit"):
        key = provision_key(key_file, data_dir=directory.root)
        with pytest.raises(AuditKeyMissing):
            AuditWriter(database, None).append("egress_denied", run_id="run1")
        with pytest.raises(AuditKeyMissing):
            verify_chain(database, None)
        AuditWriter(database, key)
    out = lines(caplog)
    assert [(e["event"], e["level"]) for e in out] == [
        ("audit_key_generated", "info"),
        ("audit_row_refused", "error"),
        ("audit_verify_refused", "error"),
    ]
    assert [e.get("reason_code") for e in out] == [None, "audit_key_absent", "audit_key_absent"]
    blob = json.dumps(out)
    secret = key_file.read_text(encoding="ascii").strip()
    for leaked in (secret, str(key_file), key.key_id):
        assert leaked not in blob
