"""C-22 ``audit``: the append-only, HMAC-chained audit table (plan S-06a, S-41).

* ``AuditWriter`` -- appends rows of the registered kinds, failing closed without a key
  (``martes.audit.chain``);
* ``verify_chain``, ``verify_chain_with_key_file``, ``read_rows`` -- the keyed, chain-verifying
  primitives behind ``audit verify``;
* ``AuditKey``, ``provision_key``, ``read_key_file`` -- the audit key, its id, and the key file
  that martes generates on first use (``martes.audit.key``);
* ``KindSpec`` and the field types -- the closed row shapes (``martes.audit.kinds``).

The links are keyed (see ``martes.audit.chain`` for the scoped claim). The key file path and the
data directory are passed in by the caller; this package reads no configuration.
"""

from martes.audit.chain import (
    AUDIT_COMPONENT,
    GENESIS_HASH,
    AuditRow,
    AuditWriter,
    ChainHead,
    read_rows,
    verify_chain,
    verify_chain_with_key_file,
)
from martes.audit.errors import (
    AuditChainBroken,
    AuditError,
    AuditKeyInvalid,
    AuditKeyMissing,
    AuditKeyUnreadable,
    AuditKindRefused,
    AuditRowInvalid,
)
from martes.audit.key import AuditKey, provision_key, read_key_file
from martes.audit.kinds import (
    PRODUCT_KINDS,
    BoolField,
    EnumField,
    FieldSpec,
    HostField,
    IntField,
    KindSpec,
    ModelTagField,
    StringField,
)

__all__ = [
    "AUDIT_COMPONENT",
    "GENESIS_HASH",
    "PRODUCT_KINDS",
    "AuditChainBroken",
    "AuditError",
    "AuditKey",
    "AuditKeyInvalid",
    "AuditKeyMissing",
    "AuditKeyUnreadable",
    "AuditKindRefused",
    "AuditRow",
    "AuditRowInvalid",
    "AuditWriter",
    "BoolField",
    "ChainHead",
    "EnumField",
    "FieldSpec",
    "HostField",
    "IntField",
    "KindSpec",
    "ModelTagField",
    "StringField",
    "provision_key",
    "read_key_file",
    "read_rows",
    "verify_chain",
    "verify_chain_with_key_file",
]
