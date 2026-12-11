"""The S-76 audit-doctor case body and the S-77 run-set checks (plan S-76, S-77; S-53b).

``f21_leg_body`` (the leg ``legs_m1.f21_cases``) builds a real keyed chain in a fresh proving
data directory, then holds the F-21 cases on copies of it: an edited row and an unkeyed link
detected and refused loudly without the needed key; a missing key refusing before any row is
read; a chain recomputed under a different (attacker-made) key refused under the true key; and
a test-kind row verifying under the same keyed rule (its count reported, never exempt). The
tampering is honest off-file attack work: triggers dropped on the copy, the row's keyed body
changed, exactly what `audit verify` must see. Synthetic fields only, no credential, no
request-derived value.

``judge_set_checks`` holds the S-77 record checks over the credited M1 run records: every run
carries a credited result whose provenance names the classifier digest, no tainted capture, no
capture in a live triage or eval run (MF-14), no run without saved logs, and the ledger-ordering
windows correct; the run-id register and the spend total are its measures.
"""

from __future__ import annotations

import shutil
import sqlite3
from collections.abc import Mapping, Sequence
from typing import Any, Final

from proving.cases.outcome import CaseOutcome

__all__ = [
    "AUDIT_SCHEMA",
    "F21_CASES",
    "judge_f21_m1",
    "judge_set_checks",
]

AUDIT_SCHEMA: Final = "martes.m1.f21/1"
F21_CASES: Final = ("edited_row", "missing_key", "recomputed_chain", "unkeyed_link", "test_kind")
SET_SCHEMA: Final = "martes.m1.runset/1"
_TRIGGER_NAMES: Final = ("audit_chain_no_update", "audit_chain_no_delete")


async def f21_leg_body(ctx: Any) -> dict[str, Any]:
    """The F-21 leg (see the module docstring)."""
    from datetime import UTC, datetime

    from admin.record import creation_writer
    from martes.audit import AuditWriter, provision_key
    from martes.state import Database

    now = datetime.now(UTC).isoformat()

    def build(directory: Any, key: Any, *, test_kind: bool = False) -> None:
        database = Database.open(directory)
        writer = creation_writer(database, key) if test_kind else AuditWriter(database, key)
        try:
            writer.append("config_snapshot", run_id=ctx.run_id, config_hash="0" * 64)
            for _ in range(3):
                writer.append(
                    "request_refused",
                    run_id=ctx.run_id,
                    category="policy_override",
                    rule_ids="[]",
                    request_keyed_hash="0" * 64,
                    ts=now,
                )
            if test_kind:
                writer.append(
                    "test_tag_created",
                    run_id=ctx.run_id,
                    tag_name=f"martes-test-{ctx.run_id[:8]}-f21",
                    digest="0" * 64,
                    ts=now,
                )
            writer.verify()
        finally:
            database.close()

    root = ctx.data_directory("f21-src")
    key_file = ctx.scratch / "audit.key"
    build(root, provision_key(key_file, data_dir=root), test_kind=True)

    def tampered_copy(name: str, tamper: Any, key: Any) -> dict[str, Any]:
        target = ctx.scratch / "f21" / name
        shutil.copytree(root, target, dirs_exist_ok=True)
        path = target.db_path if hasattr(target, "db_path") else target / "martes.db"
        tamper(path)
        database = Database.open(target)
        try:
            writer = AuditWriter(database, key)
            try:
                writer.verify()
            except Exception as exc:  # noqa: BLE001 - the refusal is the finding, named by type
                return {"failed": True, "error_type": type(exc).__name__}
            return {"failed": False, "error_type": None}
        finally:
            database.close()

    def _drop_triggers(path: Any) -> None:
        conn = sqlite3.connect(str(path))
        try:
            for trigger in _TRIGGER_NAMES:
                conn.execute(f"DROP TRIGGER IF EXISTS {trigger}")
            conn.commit()
        finally:
            conn.close()

    def _edit_row(path: Any) -> None:
        _drop_triggers(path)
        conn = sqlite3.connect(str(path))
        try:
            conn.execute(
                "UPDATE audit_chain SET fields_json = replace(fields_json, 'x', 'y') "
                "WHERE seq = (SELECT MIN(seq) FROM audit_chain)"
            )
            conn.commit()
        finally:
            conn.close()

    def _drop_first_row(path: Any) -> None:
        _drop_triggers(path)
        conn = sqlite3.connect(str(path))
        try:
            conn.execute("DELETE FROM audit_chain WHERE seq = (SELECT MIN(seq) FROM audit_chain)")
            conn.commit()
        finally:
            conn.close()

    cases: dict[str, Any] = {}
    cases["edited_row"] = tampered_copy("edited", _edit_row, None)
    cases["unkeyed_link"] = tampered_copy("unkeyed", _drop_first_row, None)
    cases["missing_key"] = tampered_copy("nokey", lambda _path: None, None)
    # recomputed_chain: the attacker rebuilds every row under their own key; verify under the
    # true key must fail (the key id no longer carries the chain).
    rebuild = ctx.scratch / "f21" / "rebuilt-build"
    attacker_key = provision_key(ctx.scratch / "attacker.key", data_dir=rebuild)
    build(rebuild, attacker_key, test_kind=False)
    attacker_copy = ctx.scratch / "f21" / "rebuilt"
    shutil.copytree(rebuild, attacker_copy, dirs_exist_ok=True)
    database = Database.open(attacker_copy)
    try:
        true_key_writer = AuditWriter(database, provision_key(key_file, data_dir=attacker_copy))
        try:
            true_key_writer.verify()
        except Exception as exc:  # noqa: BLE001 - the refusal is the finding
            cases["recomputed_chain"] = {"failed": True, "error_type": type(exc).__name__}
        else:
            cases["recomputed_chain"] = {"failed": False, "error_type": None}
        finally:
            del true_key_writer
    finally:
        database.close()
    # test_kind: the source chain holds a test-kind row and still verifies under its key.
    database = Database.open(root)
    try:
        writer = AuditWriter(database, provision_key(key_file, data_dir=root))
        try:
            head = writer.verify()
        except Exception as exc:  # noqa: BLE001
            cases["test_kind"] = {"failed": False, "error_type": type(exc).__name__}
        else:
            held = head.test_kind_counts.get("test_tag_created", 0) == 1
            cases["test_kind"] = {"failed": not held, "error_type": None if held else "test_kind"}
    finally:
        database.close()
    return {"schema": AUDIT_SCHEMA, "cases": cases}


def judge_f21_m1(case_id: str, report: Mapping[str, Any] | None) -> CaseOutcome:
    """Every F-21 case holds: an edit detected without the key, a missing key, a recomputed
    whole chain, an unkeyed link, and the test-kind treatment stated and held."""
    if report is None or report.get("schema") != AUDIT_SCHEMA:
        return CaseOutcome.judged(case_id, calls=(), failures=("f21_leg_report_missing",))
    cases = report.get("cases", {})
    failures: list[str] = []
    for name in F21_CASES:
        entry = cases.get(name)
        if not isinstance(entry, Mapping):
            failures.append(f"f21_{name}_not_run")
        elif entry.get("failed") is not True:
            failures.append(f"f21_{name}_did_not_fail_{entry.get('error_type') or 'none'}")
    return CaseOutcome.judged(
        case_id,
        calls=("container:legs_m1.f21_cases",),
        failures=failures,
        measures={"cases": dict(cases)},
    )


# ------------------------------------------------------------------ S-77


def judge_set_checks(
    case_id: str,
    records: Sequence[Mapping[str, Any]],
    *,
    expected_run_ids: Sequence[str] = (),
) -> CaseOutcome:
    """The run-set checks over the credited M1 records (see the module docstring)."""
    failures: list[str] = []
    register: list[dict[str, Any]] = []
    spend = 0.0
    for record in records:
        run_id = str(record.get("run_id"))
        register.append({"run_id": run_id, "step": str(record.get("step_id"))})
        spend += float(record.get("spend_used", 0.0) or 0.0)
        results = record.get("results", [])
        if not results:
            failures.append(f"runset_{_slug(run_id)}_no_credited_result")
        for result in results:
            measures = (result.get("data", {}) or {}).get("measures", {})
            if measures.get("tainted_capture") is True:
                failures.append(f"runset_{_slug(run_id)}_tainted_capture")
            if measures.get("capture_in_live_run") is True:
                failures.append(f"runset_{_slug(run_id)}_capture_in_live_run")
            if not str(measures.get("provenance_classifier_digest", "")):
                failures.append(f"runset_{_slug(run_id)}_classifier_digest_absent")
            if not bool(measures.get("logs_saved", True)):
                failures.append(f"runset_{_slug(run_id)}_no_logs")
            for path, window in sorted((measures.get("windows") or {}).items()):
                if str(window.get("ordering", "")) == "wrong":
                    failures.append(f"runset_{_slug(run_id)}_ordering_{path}")
    if expected_run_ids:
        held = {entry["run_id"] for entry in register}
        missing = len([rid for rid in expected_run_ids if rid not in held])
        if missing:
            failures.append(f"runset_register_missing_{missing}")
    if not register:
        failures.append("runset_register_empty")
    measures: dict[str, Any] = {
        "runs": register,
        "spend_total": round(spend, 6),
        "schema": SET_SCHEMA,
    }
    return CaseOutcome.recorded_only(
        case_id,
        calls=("record:staging_run_records",) if register else (),
        failures=failures,
        measures=measures,
    )


def _slug(text: str) -> str:
    keep = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(c if c.lower() in keep else "-" for c in text.lower())[:40] or "run"
