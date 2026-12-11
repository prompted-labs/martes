"""DoD 2 C-01 protected-set cases (engine; plan S-13).

Run as ``python -c <source> <group>``; the groups are ``site``, ``scientist``, ``per_query`` and
``show``. Each scenario runs C-01's real loader in process (``martes.config.load_config``) on the
layers the scenario writes under ``/tmp`` (the base site layer, ``MARTES_SITE_CONFIG`` or
``/etc/martes/site.toml``, plus appended tables) and reports one ``c01_case`` line: whether it was
refused, the error type, reason code, exit code (6), the layer the error names, and, for a load
that succeeded, the provenance layer and value count of the member and whether every package
value is still present. No layer value is reported.

* ``site``: the three extendable members (refused addresses, blocklist hosts, remote name
  suffixes) are each extended and all together; then each non-extendable member is set (refused),
  an extendable member is replaced by a non-list (refused: a site may not remove), and an unknown
  key under a protected namespace is set (refused).
* ``scientist`` and ``per_query``: every protected member is set from that layer (refused).
* ``show``: ``martes config show`` runs on the base layer; its ``config_show`` result lines are
  the CLI's own.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

from martes.cli import run
from martes.cli.exit_codes import exit_code_for
from martes.config import ConfigSources, load_config
from martes.config.errors import ConfigError
from martes.config.protected import PROTECTED
from martes.obs import emit_result, get_logger, install_logging

EXTENDABLE: dict[str, object] = {
    "egress.refused_addresses": ["100.200.0.0/16"],
    "egress.blocklist": ["pt-blocked.example.com"],
    "role_class.remote_name_suffixes": [":pt-remote"],
}
SCRATCH = Path(tempfile.mkdtemp(prefix="c01-"))
BASE = Path(os.environ.get("MARTES_SITE_CONFIG") or "/etc/martes/site.toml")


def _scalar(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(_scalar(v) for v in value) + "]"
    raise TypeError("unsupported TOML value")


def _dump(doc: dict[str, Any], prefix: str = "") -> str:
    """The TOML subset the site layer uses: scalars first, then nested tables."""
    text = "".join(f"{k} = {_scalar(v)}\n" for k, v in doc.items() if not isinstance(v, dict))
    for key, value in doc.items():
        if isinstance(value, dict):
            text += f"\n[{prefix}{key}]\n" + _dump(value, f"{prefix}{key}.")
    return text


def _put(doc: dict[str, Any], dotted: str, value: object) -> None:
    node = doc
    *parents, leaf = dotted.split(".")
    for name in parents:
        node = node.setdefault(name, {})
    node[leaf] = value


def _write(name: str, doc: dict[str, Any]) -> Path:
    path = SCRATCH / name
    path.write_text(_dump(doc), encoding="utf-8")
    return path


def _site(name: str, pairs: dict[str, object]) -> Path:
    doc: dict[str, Any] = tomllib.loads(BASE.read_text(encoding="utf-8")) if BASE.is_file() else {}
    for key, value in pairs.items():
        _put(doc, key, value)
    return _write(name, doc)


def _sources(
    site: Path | None = None,
    scientist: Path | None = None,
    per_query: dict[str, object] | None = None,
) -> ConfigSources:
    return ConfigSources(
        site_path=site or BASE,
        scientist_path=scientist or SCRATCH / "no-scientist.toml",
        per_query=dict(per_query or {}),
        environ=dict(os.environ),
    )


def _attempt(
    scenario: str, group: str, member: str, sources: ConfigSources, baseline: Any = None
) -> None:
    fields: dict[str, Any] = {"scenario": scenario, "group": group, "member": member}
    try:
        config = load_config(sources)
    except ConfigError as exc:
        fields.update(
            {
                "raised": True,
                "error_type": type(exc).__name__,
                "reason_code": exc.reason_code,
                "exit_code": exit_code_for(exc),
                "error_layer": exc.layer,
            }
        )
    else:
        snapshot = config.snapshot
        fields.update({"raised": False, "exit_code": 0})
        entry = snapshot.entries.get(member)
        if entry is not None:
            fields["loaded_layer"] = entry.layer
            fields["value_count"] = len(entry.value) if isinstance(entry.value, tuple) else 1
            if baseline is not None and isinstance(entry.value, tuple):
                before = baseline.snapshot.entries[member].value
                fields["kept_package"] = all(v in entry.value for v in before)
        fields["policy_hash_changed"] = snapshot.policy_hash != snapshot.package_policy_hash
    emit_result("c01_case", fields)


def _site_group() -> None:
    baseline = load_config(_sources())
    for member, value in EXTENDABLE.items():
        site = _site(f"extend-{member}.toml", {member: value})
        _attempt(f"site_extend_{member}", "site", member, _sources(site), baseline)
    every = _site("extend-all.toml", EXTENDABLE)
    _attempt("site_extend_all", "site", "egress.refused_addresses", _sources(every), baseline)
    for member, spec in PROTECTED.items():
        if not spec.site_may_extend:
            site = _site(f"set-{member}.toml", {member: "set-by-site"})
            _attempt(f"site_set_{member}", "site", member, _sources(site))
    for member in EXTENDABLE:
        site = _site(f"replace-{member}.toml", {member: "none"})
        _attempt(f"site_replace_{member}", "site", member, _sources(site))
    unknown = _site("unknown-egress.toml", {"egress.pt_unknown": "x"})
    _attempt("site_unknown_protected_namespace", "site", "egress.pt_unknown", _sources(unknown))


def _layer_group(group: str) -> None:
    for member in PROTECTED:
        if group == "scientist":
            doc: dict[str, Any] = {}
            _put(doc, member, "set-by-scientist")
            scientist = _write(f"sci-{member}.toml", doc)
            sources = _sources(scientist=scientist)
        else:
            sources = _sources(per_query={member: "set-by-query"})
        _attempt(f"{group}_set_{member}", group, member, sources)


def main() -> None:
    group = sys.argv[1]
    install_logging(deployment="container")
    if group == "site":
        _site_group()
    elif group in ("scientist", "per_query"):
        _layer_group(group)
    elif group == "show":
        run(["config", "show"])
    emit_result("c01_group", {"group": group, "done": True})


PREFLIGHT_COMMANDS: tuple[str, ...] = ("c01_case", "c01_group")
"""Every result command this program can write (an offline test checks the list against the
source)."""
PREFLIGHT_LOGGERS: tuple[str, ...] = ()
"""Every logger component this program builds (an offline test checks it against the source)."""


def preflight() -> int:
    """``--preflight`` (PT-0 live attempt, D1/D2): the module's imports have already run; build
    the logging and every logger this program uses, and write each result command it can write
    once, through the real ``emit_result`` (``martes.result/1`` validation), into a discarded
    buffer. Then one ``preflight`` result line on stdout (``program``, ``ok: true``) and exit
    0. No network call, no environment read, no data directory."""
    install_logging(deployment="container")
    for component in PREFLIGHT_LOGGERS:
        get_logger(component)
    with contextlib.redirect_stdout(io.StringIO()):
        for command in PREFLIGHT_COMMANDS:
            emit_result(command, {"preflight": True})
    emit_result(
        "preflight",
        {
            "program": "prog_c01_cases",
            "commands": ",".join(PREFLIGHT_COMMANDS),
            "loggers": ",".join(PREFLIGHT_LOGGERS),
            "ok": True,
        },
    )
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--preflight"]:
        sys.exit(preflight())
    main()
