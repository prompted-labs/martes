"""``martes audit verify``: verify the keyed audit chain (design C-25, C-22; plan S-48).

The key is read from ``audit.key_file`` and never created here (``verify_chain_with_key_file``): a
missing key file is ``AuditKeyMissing`` and an unusable one ``AuditKeyUnreadable``, both exit 6
through the CLI table, raised before any row is read. A chain that does not verify is
``AuditChainBroken`` (the audit error classes the table leaves at exit 70, as an integrity fault).

The command takes the engine lock (waiting for it, as every CLI command does) so no writer appends
while the chain is read. It writes one ``martes.result/1`` record: the verified row count, the
key id and the per-kind counts; the head hash is a hash, not a secret. No row content is printed.
"""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import ExitStack
from pathlib import Path
from typing import Final

from martes.audit import verify_chain_with_key_file
from martes.config import LoadedConfig
from martes.obs import emit_result
from martes.obs.results import ResultValue
from martes.state import Database, acquire_engine_lock, prepare_data_directory

__all__ = ["COMMAND", "run"]

COMMAND: Final = "audit_verify"


def run(arguments: Sequence[str], config: LoadedConfig) -> int:
    """Verify the chain; write one record; exit 0 (an error raised here maps through the table)."""
    del arguments  # the command takes none; the CLI refuses extra arguments before loading
    with ExitStack() as stack:
        directory = prepare_data_directory(config.data_dir)
        stack.enter_context(acquire_engine_lock(directory, wait_seconds=None))
        database = Database.open(directory)
        stack.callback(database.close)
        head = verify_chain_with_key_file(
            database, Path(config.snapshot.text("audit.key_file")), data_dir=config.data_dir
        )
    fields: dict[str, ResultValue] = {
        "status": "verified",
        "audit_rows": head.count,
        "audit_chain_verified": True,
        "key_id": head.key_id,
        "head_hash": head.head_hash,
        "test_kind_rows": sum(head.test_kind_counts.values()),
    }
    for kind, count in sorted(head.kind_counts.items()):
        fields[f"kind_{kind}"] = count
    emit_result(COMMAND, fields)
    return 0
