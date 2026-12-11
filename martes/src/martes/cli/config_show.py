"""``martes config show``: the effective configuration with layer provenance (T-4; plan S-04).

Every line is a ``martes.result/1`` record written through ``martes.obs.emit_result``; nothing
prints (a recorded change, item 4). The command writes:

* one ``summary`` record: profile, data directory, the layers present, ``effective_config_hash``,
  the effective and package-only policy hashes (CP-D0 C1 / N-3), the endpoint's form, and
  **credential presence only** -- one ``<name>_present`` boolean per credential, with no prefix,
  suffix or hash (CP-D0 C5);
* one ``key`` record per key: the key, its value (or, for a list too long for one line, its
  count and SHA-256), the layer it came from, and whether it is protected, site-extendable or
  site-locked.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Final

from martes.cli.compose import site_extension_fields
from martes.config import CREDENTIAL_SET, Entry, LoadedConfig
from martes.obs import emit_result
from martes.obs.results import ResultValue

__all__ = ["COMMAND", "key_fields", "run", "summary_fields"]

COMMAND: Final = "config_show"
_MAX_VALUE_CHARS: Final = 1024


def summary_fields(config: LoadedConfig) -> dict[str, ResultValue]:
    """The ``summary`` record's fields."""
    snapshot = config.snapshot
    fields: dict[str, ResultValue] = {
        "record": "summary",
        "profile": config.profile,
        "data_dir": str(config.data_dir),
        "layers_present": ",".join(snapshot.layers_present),
        "keys": len(snapshot.entries),
        "effective_config_hash": snapshot.config_hash,
        "effective_policy_hash": snapshot.policy_hash,
        "package_policy_hash": snapshot.package_policy_hash,
        "policy_hash_matches_package": snapshot.policy_hash == snapshot.package_policy_hash,
        **site_extension_fields(config),
        "daemon_endpoint_form": config.endpoint.form,
    }
    presence = config.credentials.presence()
    for name in CREDENTIAL_SET:
        fields[f"{name.lower()}_present"] = presence[name]
    return fields


def key_fields(entry: Entry) -> dict[str, ResultValue]:
    """One ``key`` record's fields."""
    fields: dict[str, ResultValue] = {
        "record": "key",
        "setting": entry.key,
        "layer": entry.layer,
        "protected": entry.protected,
        "site_may_extend": entry.site_may_extend,
        "locked": entry.locked,
    }
    value = entry.value
    if isinstance(value, tuple):
        text = json.dumps(list(value), separators=(",", ":"))
        fields["value_count"] = len(value)
        if len(text) <= _MAX_VALUE_CHARS:
            fields["value"] = text
    else:
        fields["value"] = value
    if entry.source is not None:
        fields["source"] = entry.source
    if entry.digest is not None:
        fields["value_sha256"] = entry.digest
    return fields


def run(arguments: Sequence[str], config: LoadedConfig) -> int:
    """Write the summary record, then one record per key. Exit 0."""
    del arguments  # the command takes none; the CLI refuses extra arguments before loading
    emit_result(COMMAND, summary_fields(config))
    for entry in config.snapshot.entries.values():
        emit_result(COMMAND, key_fields(entry))
    return 0
