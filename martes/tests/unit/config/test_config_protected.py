"""The M0 protected set (S-04; design T-3 "Package-coded protected set"; F-22 M0 part).

* A scientist or per-query layer that sets any M0 protected member gets ``ConfigLocked``, exit 6.
* F-22: with no site layer, a scientist layer that sets each protected key (including the
  role-class, endpoint and telemetry rules) changes nothing: every attempt is refused.
* A site layer can extend an extendable member but not remove from it, and cannot set any other
  member.
* The policy files are referenced by key; a missing or invalid one fails closed.
* The effective policy hash equals the package-only hash unless the site adds to the egress
  policy (CP-D0 C1 / N-3).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from config_support import POLICY_DOCUMENTS, REFUSED_ADDRESSES, sources, write_policy

from martes.config import PROTECTED, ConfigInvalid, ConfigLocked, is_protected_name, load_config

MEMBERS = sorted(PROTECTED)

# Attempts that are not members themselves but lie where only a protected absence may be:
# telemetry switches, a host for a role (no cloud classifier or embedding host), a daemon
# endpoint key, and sub-keys of members.
ABSENCES = [
    "telemetry.console",
    "telemetry.send_to_logfire",
    "telemetry.base_url",
    "telemetry.data_dir",
    "models.embedding.host",
    "models.embedding.base_url",
    "models.classifier.url",
    "models.classifier.remote_host",
    "models.martes.endpoint",
    "daemon.url",
    "daemon.endpoint",
    "egress.zones.web",
    "egress.refused_addresses.remove",
    "role_class.local_roles_extra",
    "request_derived.persist_text_override",
    "environment.allowed",
]


def _attempt_value(key: str) -> object:
    return ["192.0.2.0/24"] if key in PROTECTED else "https://cloud.example.invalid"


def _toml_for(key: str, value: object) -> str:
    *table, leaf = key.split(".")
    header = f"[{'.'.join(table)}]\n" if table else ""
    return f"{header}{leaf} = {json.dumps(value)}\n"


@pytest.mark.parametrize("key", MEMBERS + ABSENCES)
def test_f22_scientist_layer_without_site_sets_each_protected_key(tmp_path: Path, key: str) -> None:
    baseline = load_config(sources(tmp_path / "base")).snapshot
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path / "s", scientist=_toml_for(key, _attempt_value(key))))
    assert caught.value.key == key
    assert caught.value.layer == "scientist"
    assert caught.value.reason_code == "protected_key"
    assert caught.value.exit_code == 6
    # Nothing changed: the package values stand.
    again = load_config(sources(tmp_path / "again")).snapshot
    assert again.config_hash == baseline.config_hash


@pytest.mark.parametrize("key", MEMBERS + ABSENCES)
def test_per_query_layer_sets_each_protected_key(tmp_path: Path, key: str) -> None:
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, per_query={key: _attempt_value(key)}))
    assert caught.value.key == key
    assert caught.value.layer == "per_query"


def test_f22_covers_role_class_endpoint_and_telemetry_rules() -> None:
    for key in (
        "role_class.local_roles",
        "role_class.remote_name_suffixes",
        "role_class.local_role_hosts",
        "daemon.endpoint_rule",
        "telemetry.policy",
        "environment.refused",
        "request_derived.persist_text",
        "egress.refused_addresses",
        "egress.blocklist",
        "egress.zones",
        "egress.daemon_binding",
    ):
        assert key in PROTECTED
    assert all(is_protected_name(key) for key in ABSENCES)
    assert not is_protected_name("telemetry.target")
    assert not is_protected_name("models.embedding.tag")


@pytest.mark.parametrize(
    "key",
    [k for k in MEMBERS if not PROTECTED[k].site_may_extend],
)
def test_site_may_not_set_a_non_extendable_member(tmp_path: Path, key: str) -> None:
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, site=_toml_for(key, ["anything"])))
    assert caught.value.key == key
    assert caught.value.layer == "site"


def test_site_extends_refused_addresses_but_cannot_remove(tmp_path: Path) -> None:
    # The site lists one new range and omits every package range: the package ranges stay.
    site = '[egress]\nrefused_addresses = ["198.51.100.0/24"]\n'
    config = load_config(sources(tmp_path, site=site))
    entry = config.snapshot.entries["egress.refused_addresses"]
    package_ranges = REFUSED_ADDRESSES["ipv4"] + REFUSED_ADDRESSES["ipv6"]
    assert isinstance(entry.value, tuple)
    assert set(package_ranges) <= set(entry.value)
    assert "198.51.100.0/24" in entry.value
    assert entry.layer == "package+site"
    assert entry.protected and entry.site_may_extend


def test_site_removal_shapes_are_refused(tmp_path: Path) -> None:
    removal = '[egress.refused_addresses]\nremove = ["10.0.0.0/8"]\n'
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path / "a", site=removal))
    assert caught.value.key == "egress.refused_addresses.remove"
    replace = '[egress]\nrefused_addresses = "198.51.100.0/24"\n'
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path / "b", site=replace))
    assert caught.value.reason_code == "protected_extend_only"


def test_site_extends_blocklist_and_name_forms(tmp_path: Path) -> None:
    site = (
        '[egress]\nblocklist = ["Tracker.Example.INVALID"]\n'
        '[role_class]\nremote_name_suffixes = ["-remote"]\n'
    )
    config = load_config(sources(tmp_path, site=site))
    assert config.snapshot.value("egress.blocklist") == ("tracker.example.invalid",)
    suffixes = config.snapshot.value("role_class.remote_name_suffixes")
    assert suffixes == (":cloud", "-cloud", "-remote")


@pytest.mark.parametrize(
    "site",
    [
        '[egress]\nrefused_addresses = ["10.0.0.1/8"]\n',  # host bits set
        '[egress]\nrefused_addresses = ["not-a-network"]\n',
        '[egress]\nblocklist = ["no spaces allowed.example"]\n',
        '[role_class]\nremote_name_suffixes = ["cloud"]\n',
    ],
)
def test_invalid_site_additions_fail_closed(tmp_path: Path, site: str) -> None:
    with pytest.raises(ConfigInvalid):
        load_config(sources(tmp_path, site=site))


def test_policy_hash_equals_package_hash_without_site_additions(tmp_path: Path) -> None:
    plain = load_config(sources(tmp_path / "a")).snapshot
    assert plain.policy_hash == plain.package_policy_hash
    # A site that repeats a package range adds nothing.
    same = load_config(
        sources(tmp_path / "b", site='[egress]\nrefused_addresses = ["10.0.0.0/8"]\n')
    )
    assert same.snapshot.policy_hash == plain.policy_hash
    extended = load_config(
        sources(tmp_path / "c", site='[egress]\nrefused_addresses = ["198.51.100.0/24"]\n')
    ).snapshot
    assert extended.policy_hash != extended.package_policy_hash
    assert extended.package_policy_hash == plain.package_policy_hash


def test_policy_hash_follows_the_policy_file_bytes(tmp_path: Path) -> None:
    plain = load_config(sources(tmp_path / "a")).snapshot
    changed = copy.deepcopy(POLICY_DOCUMENTS)
    changed["zones.json"]["version"] = 2
    root = write_policy(tmp_path / "changed", changed)
    other = load_config(sources(tmp_path / "b", policy_root=root)).snapshot
    assert other.package_policy_hash != plain.package_policy_hash


def _broken(file: str, mutate: Any) -> dict[str, dict[str, Any]]:
    documents = copy.deepcopy(POLICY_DOCUMENTS)
    mutate(documents[file])
    return documents


@pytest.mark.parametrize(
    ("file", "mutate", "reason"),
    [
        ("refused_addresses.json", lambda d: d.update(schema="other/1"), "policy_schema_mismatch"),
        ("refused_addresses.json", lambda d: d.pop("ipv4"), "policy_key_missing"),
        ("refused_addresses.json", lambda d: d.update(ipv6=["nope"]), "policy_value_invalid"),
        (
            "refused_addresses.json",
            lambda d: d.update(site_may_extend=False),
            "policy_value_invalid",
        ),
        ("refused_addresses.json", lambda d: d.update(version="1"), "policy_version_invalid"),
        ("zones.json", lambda d: d["zones"].pop("daemon"), "policy_key_missing"),
        ("zones.json", lambda d: d.pop("zones"), "policy_key_missing"),
        ("zones.json", lambda d: d["zones"].update(extra={}), "policy_value_invalid"),
        ("zones.json", lambda d: d["zones"].update(web="not-an-object"), "policy_value_invalid"),
        ("daemon_binding.json", lambda d: d.pop("paths"), "policy_key_missing"),
        ("daemon_binding.json", lambda d: d.update(strip_headers=[]), "policy_value_invalid"),
    ],
)
def test_invalid_policy_files_fail_closed(
    tmp_path: Path, file: str, mutate: Any, reason: str
) -> None:
    root = write_policy(tmp_path / "policy", _broken(file, mutate))
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path, policy_root=root))
    assert caught.value.key == f"egress.policy.{file.removesuffix('.json')}"
    assert caught.value.reason_code == reason
    assert caught.value.exit_code == 6


def test_missing_or_malformed_policy_files_fail_closed(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path / "a", policy_root=empty))
    assert caught.value.reason_code == "policy_file_unreadable"
    root = write_policy(tmp_path / "dup")
    (root / "zones.json").write_text('{"schema": "x", "schema": "y"}', encoding="utf-8")
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path / "b", policy_root=root))
    assert caught.value.reason_code == "policy_file_invalid"


@pytest.mark.parametrize("role", ["embedding", "classifier"])
@pytest.mark.parametrize(
    "tag", ["embeddinggemma-2:cloud", "some-model-cloud", "x:CLOUD", "x-cloud:latest", "x-cloud:v1"]
)
def test_local_role_with_a_remote_name_form_is_locked(tmp_path: Path, role: str, tag: str) -> None:
    site = f'[models.{role}]\ntag = "{tag}"\n'
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, site=site))
    assert caught.value.key == f"models.{role}"
    assert caught.value.reason_code == "remote_name_form"
    assert caught.value.exit_code == 6


def test_site_extended_name_form_applies_and_correct_tags_start(tmp_path: Path) -> None:
    extended = (
        '[role_class]\nremote_name_suffixes = ["-remote"]\n[models.embedding]\ntag = "e-remote"\n'
    )
    with pytest.raises(ConfigLocked):
        load_config(sources(tmp_path / "a", site=extended))
    correct = (
        '[models.embedding]\ntag = "embeddinggemma-2:270m"\ndigest = "0123456789abcdef"\n'
        '[models.ingestion]\ntag = "glm-5.3-flash:cloud"\n'
    )
    config = load_config(sources(tmp_path / "b", site=correct))
    assert config.snapshot.value("models.embedding.tag") == "embeddinggemma-2:270m"
    assert config.snapshot.value("models.ingestion.tag") == "glm-5.3-flash:cloud"


def test_request_derived_rule_and_environment_list_are_package_values(tmp_path: Path) -> None:
    snapshot = load_config(sources(tmp_path)).snapshot
    assert snapshot.value("request_derived.persist_text") == ("never",)
    rules = snapshot.value("environment.refused")
    assert isinstance(rules, tuple)
    assert "prefix:OLLAMA_" in rules
    assert "prefix:OPENAI_" in rules
    assert any(rule.startswith("prefix:LOGFIRE_ except") for rule in rules)
    assert snapshot.value("role_class.local_role_hosts") == ()
    for key in (
        "egress.zones",
        "egress.daemon_binding",
        "daemon.endpoint_rule",
        "telemetry.policy",
    ):
        entry = snapshot.entries[key]
        assert entry.protected and not entry.site_may_extend
        assert entry.digest is not None and len(entry.digest) == 64
        assert entry.source is not None
