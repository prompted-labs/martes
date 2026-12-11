"""``martes/deploy/site.example.toml``: the M0 and M1 keys, with placeholder values except
the classifier's pinned 35b designation."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from config_support import sources

import martes
from martes.cli.compose import effective_egress_policy
from martes.config import KEYS, PROTECTED, ConfigLocked, load_config
from martes.config.loader import LOCKED_KEY, read_layer_file

EXAMPLE = Path(martes.__file__).resolve().parents[2] / "deploy" / "site.example.toml"

# The 35b designation (a recorded decision): the tag and the full digest
# of the pulled build that record notes. The example carries them; the real site file is
# the operator's pin record (C-8).
CLASSIFIER_TAG = "autotrust-jev:35b"
CLASSIFIER_DIGEST = "973a7b9bdf9faa82a21359b151945f67184a131e143a07839a32301a63abc178"


def test_the_example_is_valid_toml_and_loads_as_a_site_layer(tmp_path: Path) -> None:
    tomllib.loads(EXAMPLE.read_text(encoding="utf-8"))
    config = load_config(sources(tmp_path, site=EXAMPLE.read_text(encoding="utf-8")))
    assert "site" in config.snapshot.layers_present
    assert config.snapshot.policy_hash == config.snapshot.package_policy_hash


# Keys unset at package level that the example leaves out (named in its comments), and the keyed
# families it describes in a comment rather than setting a value that would change ranking. The
# probe's two keys are also left out (commented): the package ships neither value.
OPTIONAL_UNSET = {
    "rank.preset",
    "output.terminology_map",
    "hazards.list_path",
    "spend.price_table",
    "startup_probe.timeout_seconds",
    "startup_probe.cold_load_reference_ms",
}
FAMILIES = ("rank.weights.", "rank.missing_rule.", "hazards.mode.")


def test_the_example_holds_exactly_the_site_settable_keys() -> None:
    flat = read_layer_file(EXAMPLE, "site")
    assert flat is not None
    keys = set(flat) - {LOCKED_KEY}
    site_keys = {name for name, spec in KEYS.items() if "site" in spec.settable_by}
    site_keys = {k for k in site_keys if not k.startswith(FAMILIES)} - OPTIONAL_UNSET
    extendable = {name for name, member in PROTECTED.items() if member.site_may_extend}
    assert keys == site_keys | extendable
    assert flat[LOCKED_KEY] == []


def test_the_example_names_every_left_out_key_and_family_in_a_comment() -> None:
    comments = "\n".join(
        line for line in EXAMPLE.read_text(encoding="utf-8").splitlines() if line.startswith("#")
    )
    for name in OPTIONAL_UNSET:
        assert name in comments
    for family in FAMILIES:
        assert f"{family}<" in comments


def test_the_example_values_are_the_package_values_except_the_placeholders(
    tmp_path: Path,
) -> None:
    flat = read_layer_file(EXAMPLE, "site")
    assert flat is not None
    snapshot = load_config(sources(tmp_path)).snapshot
    placeholders = {"deployment.data_dir", "audit.key_file", "daemon.gateway_address"}
    for key in ("output.style", "output.format", "output.verbosity", "progress.interval_seconds"):
        assert flat[key] == snapshot.value(key)
    for key in flat:
        if key.startswith(("alerts.", "spend.")) or key.startswith("daemon.k"):
            assert flat[key] == snapshot.value(key), key
    assert placeholders <= set(flat)


def test_the_example_audit_key_file_is_a_placeholder_outside_the_data_dir(tmp_path: Path) -> None:
    config = load_config(sources(tmp_path, site=EXAMPLE.read_text(encoding="utf-8")))
    entry = config.snapshot.entries["audit.key_file"]
    assert entry.layer == "site" and entry.protected and entry.present is False
    assert "/path/to/" in config.snapshot.text("audit.key_file")


def test_the_classifier_comment_is_current_and_names_the_pin_record() -> None:
    text = EXAMPLE.read_text(encoding="utf-8")
    head, _, _ = text.partition("\n[models.classifier]")
    comment = head.rsplit("\n\n", 1)[-1]
    assert "a recorded decision" in comment and "autotrust-jev:35b" in comment
    # The disclosed tested alternative and the retired candidate are named.
    assert "gpt-oss-safeguard:20b" in comment and "qwen3:4b" in comment
    assert "martes/deploy/site.toml" in text
    assert "sha256 at the pin record" in text.replace("\n# ", " ")


def test_the_example_carries_the_35b_designation_and_it_validates(tmp_path: Path) -> None:
    flat = read_layer_file(EXAMPLE, "site")
    assert flat is not None
    assert flat["models.classifier.tag"] == CLASSIFIER_TAG
    assert flat["models.classifier.digest"] == f"sha256:{CLASSIFIER_DIGEST}"
    config = load_config(sources(tmp_path, site=EXAMPLE.read_text(encoding="utf-8")))
    assert config.snapshot.text("models.classifier.tag") == CLASSIFIER_TAG
    assert config.snapshot.text("models.classifier.digest") == f"sha256:{CLASSIFIER_DIGEST}"
    # The tag + digest pin passes the keys' checks in both digest forms (64 hex, or the same
    # with the optional "sha256:" prefix the key comment allows).
    assert KEYS["models.classifier.tag"].validate(CLASSIFIER_TAG) == CLASSIFIER_TAG
    digest = KEYS["models.classifier.digest"].validate
    assert digest(CLASSIFIER_DIGEST) == CLASSIFIER_DIGEST
    assert digest(f"sha256:{CLASSIFIER_DIGEST}") == f"sha256:{CLASSIFIER_DIGEST}"


def test_a_classifier_tag_with_a_remote_name_form_is_refused_at_config_time(tmp_path: Path) -> None:
    # F-31 stays unchanged for the 35b family: the :cloud and -cloud name forms, as the tag,
    # as its name part alone, and as their :latest forms, are refused by C-01's role-class
    # name-form check (the same derivations test_config_protected covers for other tags).
    for tag in ("autotrust-jev:cloud", "autotrust-jev-cloud", "autotrust-jev-cloud:latest"):
        site = f'[models.classifier]\ntag = "{tag}"\n'
        with pytest.raises(ConfigLocked) as caught:
            load_config(sources(tmp_path, site=site))
        assert caught.value.reason_code == "remote_name_form"
        assert caught.value.key == "models.classifier"


def test_the_example_carries_no_credential_value() -> None:
    text = EXAMPLE.read_text(encoding="utf-8")
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        assert "MARTES_" not in line
        assert "LOGFIRE_" not in line
    flat = read_layer_file(EXAMPLE, "site")
    assert flat is not None
    for key, value in flat.items():
        if key.startswith("models.") and key.endswith(".tag"):
            if key == "models.classifier.tag":
                assert value == CLASSIFIER_TAG  # the designation, not a placeholder
            else:
                assert isinstance(value, str) and value.startswith("set-this-")
        if key == "models.embedding.digest":
            assert value == "sha256:" + "0" * 64  # the placeholder, replaced before first start
        if key == "models.classifier.digest":
            assert value == f"sha256:{CLASSIFIER_DIGEST}"


def test_local_roles_have_distinct_tags_and_none_matches_a_remote_tag() -> None:
    flat = read_layer_file(EXAMPLE, "site")
    assert flat is not None
    embedding, classifier = flat["models.embedding.tag"], flat["models.classifier.tag"]
    assert embedding != classifier
    remote = {flat[f"models.{role}.tag"] for role in ("martes", "helpers", "ingestion")}
    assert not remote & {embedding, classifier}
    assert set(remote) == {"set-this-remote-tag"}


def test_the_example_is_shape_valid_for_config_and_the_model_layer(tmp_path: Path) -> None:
    # Unconditional (the seam adapter rewrite): the import fails loudly if the
    # config -> roles -> llm chain ever breaks again, instead of a silent skip.
    from martes.llm.roles import build_registry

    config = load_config(sources(tmp_path, site=EXAMPLE.read_text(encoding="utf-8")))
    registry = build_registry(config.snapshot)  # no tag_role_class_conflict, all recordable
    # As the daemon lists it: "autotrust-jev:35b" already names a :tag, so :latest is not added.
    assert registry.bindings["classifier"].tag == CLASSIFIER_TAG
    assert registry.bindings["embedding"].tag == "set-this-embedding-tag:latest"


def test_the_blocklist_comment_says_the_additions_are_applied_and_names_fields() -> None:
    # The applied state (the `web`/`acquire` zones enforce the blocklist): the
    # comment names the member as applied, keeps the report fields in shape, and carries no
    # value, key, contact address or IP.
    text = EXAMPLE.read_text(encoding="utf-8")
    head, _, _ = text.partition("\nblocklist = []")
    comment = head.rsplit("\n\n", 1)[-1]
    assert "UNAPPLIED at M0" not in comment
    assert "applied" in comment
    assert "site_added_count" in comment
    assert "site_unapplied_additions" in comment and "site_unapplied_members" in comment
    assert "config show" in comment and "doctor" in comment


def test_the_example_with_a_blocklist_entry_loads_an_applied_addition(
    tmp_path: Path,
) -> None:
    text = EXAMPLE.read_text(encoding="utf-8").replace(
        "blocklist = []", 'blocklist = ["blocked.example.org"]'
    )
    config = load_config(sources(tmp_path, site=text))
    assert config.snapshot.additions("egress.blocklist") == ("blocked.example.org",)
    assert config.snapshot.policy_hash != config.snapshot.package_policy_hash
    # Applied, not just accepted: the composition the transports take refuses the host.
    assert effective_egress_policy(config).blocked_hosts == ("blocked.example.org",)
