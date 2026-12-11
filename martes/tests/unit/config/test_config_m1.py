"""The M1 configuration keys and protected set (S-38).

* the new keys are layered: package default, site, scientist, per-query, each only where its
  layer may set it, and every one of them is read back (no key is silently ignored);
* the four adjustable aspects each change at the three layers;
* the keyed families follow the C-20 registry; the alert keys follow S-31's data;
* ``audit.key_file`` is protected, site-only, outside the data directory and reported by
  presence only (the file is never opened);
* at M1: a scientist or per-query layer that sets any M1 protected key is refused with
  ``ConfigLocked``, exit 6; ``hazards.mode.<preset>`` is site layer only, so a scientist cannot
  downgrade an exclude-class candidate (S44-02 option A), and a site ``locked`` entry for it is
  refused as not lockable (there is nothing to lock).
"""

from __future__ import annotations

import json
import stat
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest
from config_support import CONTAINER_URL, SYNTHETIC_AUDIT_KEY, base_environ, sources

from martes.config import (
    KEYS,
    PROTECTED,
    ConfigInvalid,
    ConfigLocked,
    is_protected_name,
    load_config,
)
from martes.contracts.policy_decision import REFUSAL_IDS, RESERVED_REFUSAL_IDS
from martes.registry import package_registry

REGISTRY = package_registry()
PROPERTY = REGISTRY.property_ids[0]
PRESET = REGISTRY.preset_ids[0]
OTHER_PRESET = REGISTRY.preset_ids[1]
ALERTS: dict[str, Any] = json.loads(
    files("martes.obs.schema").joinpath("m1_alerts.json").read_text(encoding="utf-8")
)
M1_PREFIXES = ("rank.", "output.", "hazards.", "alerts.", "progress.", "spend.", "audit.")
M1_DAEMON = ("daemon.keep_alive", "daemon.classifier_timeout_seconds")


def _is_m1_key(key: str) -> bool:
    return key.startswith(M1_PREFIXES) or key in M1_DAEMON


def _toml(key: str, value: object) -> str:
    *table, leaf = key.split(".")
    header = f"[{'.'.join(table)}]\n" if table else ""
    return f"{header}{leaf} = {json.dumps(value)}\n"


# One valid value per M1 key that has no package value, to read each key back.
SAMPLES: dict[str, object] = {
    "rank.preset": PRESET,
    "output.terminology_map": "plain_language",
    "hazards.list_path": "/path/to/hazards",
    "spend.price_table": "/path/to/prices.json",
    "audit.key_file": "/path/to/secrets/audit.key",
}
SAMPLES.update({f"rank.weights.{p}": 0.25 for p in REGISTRY.property_ids})
SAMPLES.update({f"rank.missing_rule.{p}": "ignore" for p in REGISTRY.property_ids})
SAMPLES.update({f"hazards.mode.{p}": "exclude" for p in REGISTRY.preset_ids})
CHANGED: dict[str, object] = {
    "output.style": "audit",
    "output.format": "md",
    "output.verbosity": "full",
    "progress.interval_seconds": 5,
    "spend.cap_per_run": 1.5,
    "spend.cap_per_batch": 9,
    "daemon.keep_alive": "30m",
    "daemon.classifier_timeout_seconds": 30,
    "alerts.window_runs": 7,
}


def _sample(key: str) -> object:
    if key in SAMPLES:
        return SAMPLES[key]
    if key in CHANGED:
        return CHANGED[key]
    spec = KEYS[key]
    assert key.startswith("alerts."), key
    return 0 if isinstance(spec.default, int) else 0.5


M1_KEYS = sorted(key for key in KEYS if _is_m1_key(key))


def test_the_m1_key_set_is_the_plan_s38_list() -> None:
    families = {
        "rank.weights.": REGISTRY.property_ids,
        "rank.missing_rule.": REGISTRY.property_ids,
        "hazards.mode.": REGISTRY.preset_ids,
    }
    expected = {
        "rank.preset",
        "output.style",
        "output.format",
        "output.verbosity",
        "output.terminology_map",
        "hazards.list_path",
        "progress.interval_seconds",
        "spend.cap_per_run",
        "spend.cap_per_batch",
        "spend.price_table",
        "audit.key_file",
        *M1_DAEMON,
        ALERTS["window"]["key"],
        *(a["key"] for a in ALERTS["alerts"] if not a["absent"]),
    }
    expected |= {f"{prefix}{name}" for prefix, names in families.items() for name in names}
    assert set(M1_KEYS) == expected
    assert not any(a["key"] in KEYS for a in ALERTS["alerts"] if a["absent"])


@pytest.mark.parametrize("key", M1_KEYS)
def test_every_m1_key_is_read_back_from_a_layer_that_may_set_it(key: str, tmp_path: Path) -> None:
    spec = KEYS[key]
    value = _sample(key)
    layer = "site" if "site" in spec.settable_by else sorted(spec.settable_by)[0]
    text = _toml(key, value)
    if key == "audit.key_file":
        text = _toml("deployment.data_dir", str(tmp_path / "data")) + text
    config = load_config(sources(tmp_path, **{layer: text}))
    entry = config.snapshot.entries[key]
    assert entry.layer == layer
    assert entry.value == value
    assert type(entry.value) is type(spec.validate(value))
    assert entry.protected is spec.protected


def test_m1_package_values(tmp_path: Path) -> None:
    snapshot = load_config(sources(tmp_path)).snapshot
    assert snapshot.value("output.style") == "pi"
    assert snapshot.value("output.format") == "terminal"
    assert snapshot.value("output.verbosity") == "standard"
    assert snapshot.value("rank.preset") is None
    assert snapshot.value("daemon.keep_alive") == "5m"
    assert snapshot.number("daemon.classifier_timeout_seconds") == 60
    assert snapshot.real("spend.cap_per_run") > 0
    assert snapshot.real("spend.cap_per_batch") >= snapshot.real("spend.cap_per_run")
    for row in ALERTS["alerts"]:
        if not row["absent"]:
            assert snapshot.real(row["key"]) == float(row["default"])
    assert snapshot.number("alerts.window_runs") == 20
    assert all(snapshot.entries[key].layer == "package" for key in M1_KEYS)


# --- four aspects x three layers ---------------------------------------------------

LAYERS = ("site", "scientist", "per_query")
ASPECTS = {
    "ranking": ("rank.weights." + PROPERTY, "rank.preset"),
    "verbosity": ("output.verbosity",),
    "terminology": ("output.terminology_map",),
    "format": ("output.format", "output.style"),
}


def _layer_kwargs(layer: str, key: str, value: object) -> dict[str, Any]:
    return {"per_query": {key: value}} if layer == "per_query" else {layer: _toml(key, value)}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("rank.preset", OTHER_PRESET),
        ("output.verbosity", "brief"),
        ("output.terminology_map", "plain_language"),
        ("output.format", "html"),
        ("output.style", "audit"),
    ],
)
@pytest.mark.parametrize("layer", LAYERS)
def test_each_adjustable_aspect_changes_at_each_layer_with_provenance(
    layer: str, key: str, value: object, tmp_path: Path
) -> None:
    base = load_config(sources(tmp_path / "a")).snapshot
    config = load_config(sources(tmp_path / "b", **_layer_kwargs(layer, key, value)))
    entry = config.snapshot.entries[key]
    assert entry.value == value and entry.layer == layer
    assert config.snapshot.config_hash != base.config_hash


@pytest.mark.parametrize("layer", ["site", "scientist"])
def test_ranking_weights_change_at_the_site_and_scientist_layers(
    layer: str, tmp_path: Path
) -> None:
    key = f"rank.weights.{PROPERTY}"
    config = load_config(sources(tmp_path, **_layer_kwargs(layer, key, 0.7)))
    assert config.snapshot.entries[key].value == 0.7
    assert config.snapshot.entries[key].layer == layer


def test_a_later_layer_wins_for_the_aspect_keys(tmp_path: Path) -> None:
    config = load_config(
        sources(
            tmp_path,
            site='[output]\nverbosity = "full"\n',
            scientist='[output]\nverbosity = "brief"\n',
            per_query={"output.verbosity": "standard"},
        )
    )
    entry = config.snapshot.entries["output.verbosity"]
    assert (entry.value, entry.layer) == ("standard", "per_query")


def test_the_per_query_terminology_flag_takes_a_name_never_a_path(tmp_path: Path) -> None:
    for value in ("/etc/passwd", "../x", "a b", "", "Plain", 5):
        with pytest.raises(ConfigInvalid) as caught:
            load_config(sources(tmp_path, per_query={"output.terminology_map": value}))
        assert caught.value.reason_code == "value_invalid"
    path = "/path/to/terms.json"
    config = load_config(sources(tmp_path, scientist=_toml("output.terminology_map", path)))
    assert config.snapshot.text("output.terminology_map") == path


@pytest.mark.parametrize(
    "key",
    [
        "alerts.refusal_rate",
        "alerts.window_runs",
        "spend.cap_per_run",
        "spend.cap_per_batch",
        "spend.price_table",
        "hazards.list_path",
        f"hazards.mode.{PRESET}",
        f"hazards.mode.{OTHER_PRESET}",
        "daemon.keep_alive",
        "daemon.classifier_timeout_seconds",
    ],
)
def test_site_only_m1_keys_are_refused_to_the_scientist_and_per_query_layers(
    key: str, tmp_path: Path
) -> None:
    for layer in ("scientist", "per_query"):
        with pytest.raises(ConfigLocked) as caught:
            load_config(sources(tmp_path / layer, **_layer_kwargs(layer, key, _sample(key))))
        assert (caught.value.reason_code, caught.value.layer) == ("layer_not_permitted", layer)
        assert caught.value.exit_code == 6


def test_the_per_query_layer_may_not_set_ranking_weights_or_the_hazard_mode(
    tmp_path: Path,
) -> None:
    for key, value in ((f"rank.weights.{PROPERTY}", 0.5), (f"hazards.mode.{PRESET}", "exclude")):
        with pytest.raises(ConfigLocked) as caught:
            load_config(sources(tmp_path, per_query={key: value}))
        assert caught.value.reason_code == "layer_not_permitted"


# --- value domains ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "[daemon]\nclassifier_timeout_seconds = 61\n",
        "[daemon]\nclassifier_timeout_seconds = 0\n",
        '[daemon]\nclassifier_timeout_seconds = "60"\n',
        "[daemon]\nclassifier_timeout_seconds = 30.5\n",
        '[daemon]\nkeep_alive = "0s"\n',
        '[daemon]\nkeep_alive = "0m"\n',
        '[daemon]\nkeep_alive = "-1"\n',
        '[daemon]\nkeep_alive = "5 m"\n',
        "[daemon]\nkeep_alive = 300\n",
        "[alerts]\nrefusal_rate = 1.5\n",
        "[alerts]\nrefusal_rate = -0.1\n",
        "[alerts]\nrefusal_rate = nan\n",
        "[alerts]\nrefusal_rate = true\n",
        '[alerts]\nrefusal_rate = "0.1"\n',
        "[alerts]\nclassifier_unavailable = 1.5\n",
        "[alerts]\nclassifier_unavailable = -1\n",
        "[alerts]\nwindow_runs = 0\n",
        "[spend]\ncap_per_run = -1\n",
        "[spend]\ncap_per_run = inf\n",
        '[spend]\nprice_table = "relative/prices.json"\n',
        '[spend]\nprice_table = "/a/../b"\n',
        "[progress]\ninterval_seconds = 0\n",
        '[output]\nstyle = "fancy"\n',
        '[output]\nformat = "pdf"\n',
        '[output]\nverbosity = "loud"\n',
        '[rank]\npreset = "not_a_preset"\n',
        f"[rank.weights]\n{PROPERTY} = 1.5\n",
        f"[rank.weights]\n{PROPERTY} = -0.1\n",
        f'[rank.weights]\n{PROPERTY} = "0.5"\n',
        f'[rank.missing_rule]\n{PROPERTY} = "zero"\n',
        f'[hazards.mode]\n{PRESET} = "ignore"\n',
        '[hazards]\nlist_path = "hazards"\n',
        '[audit]\nkey_file = "audit.key"\n',
        '[audit]\nkey_file = "/a/../b"\n',
    ],
)
def test_invalid_m1_values_fail_closed(text: str, tmp_path: Path) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path, site=text))
    assert caught.value.reason_code == "value_invalid"
    assert caught.value.exit_code == 6


def test_the_classifier_timeout_can_only_tighten_the_pin(tmp_path: Path) -> None:
    for seconds in (1, 30, 60):
        config = load_config(
            sources(
                tmp_path / str(seconds), site=_toml("daemon.classifier_timeout_seconds", seconds)
            )
        )
        assert config.snapshot.number("daemon.classifier_timeout_seconds") == seconds


def test_alert_thresholds_are_stored_as_numbers_of_their_domain_type(tmp_path: Path) -> None:
    config = load_config(
        sources(tmp_path, site="[alerts]\nrefusal_rate = 0\nclassifier_unavailable = 0\n")
    )
    assert config.snapshot.value("alerts.refusal_rate") == 0.0
    assert isinstance(config.snapshot.value("alerts.refusal_rate"), float)
    assert isinstance(config.snapshot.value("alerts.classifier_unavailable"), int)


def test_a_float_value_changes_the_config_hash(tmp_path: Path) -> None:
    a = load_config(sources(tmp_path / "a", site="[alerts]\nrefusal_rate = 0.1\n"))
    b = load_config(sources(tmp_path / "b", site="[alerts]\nrefusal_rate = 0.2\n"))
    assert a.snapshot.config_hash != b.snapshot.config_hash


# --- hazard mode: site layer only (S44-02 option A) ---------------------------------


@pytest.mark.parametrize("preset", REGISTRY.preset_ids)
@pytest.mark.parametrize("layer", ["scientist", "per_query"])
def test_a_scientist_or_per_query_downgrade_of_the_hazard_mode_is_refused(
    layer: str, preset: str, tmp_path: Path
) -> None:
    """A downgrade to ``caveat`` would let an exclude-class candidate through; it is refused."""
    key = f"hazards.mode.{preset}"
    site_texts = (f'[hazards.mode]\n{preset} = "exclude"\n', None)
    for index, site in enumerate(site_texts):
        layered = sources(tmp_path / str(index), site=site, **_layer_kwargs(layer, key, "caveat"))
        with pytest.raises(ConfigLocked) as caught:
            load_config(layered)
        assert (caught.value.reason_code, caught.value.layer) == ("layer_not_permitted", layer)
        assert caught.value.exit_code == 6


def test_the_site_sets_the_hazard_mode_and_it_reads_back_as_the_site_layer(tmp_path: Path) -> None:
    site = f'[hazards.mode]\n{PRESET} = "caveat"\n'
    entry = load_config(sources(tmp_path, site=site)).snapshot.entries[f"hazards.mode.{PRESET}"]
    assert (entry.value, entry.layer) == ("caveat", "site")
    unset = load_config(sources(tmp_path / "unset")).snapshot.entries[f"hazards.mode.{PRESET}"]
    assert (unset.value, unset.layer) == (None, "package")


def test_the_hazard_mode_is_not_lockable_and_the_site_lock_list_is_checked(tmp_path: Path) -> None:
    """The site sets the mode itself, so a ``locked`` entry for it is refused (nothing to lock)."""
    assert not KEYS[f"hazards.mode.{PRESET}"].site_lockable
    for locked in (
        f'["hazards.mode.{PRESET}"]',
        '["hazards.mode.not_a_preset"]',
        '["hazards.list_path"]',
        '["audit.key_file"]',
    ):
        with pytest.raises(ConfigInvalid) as caught:
            load_config(sources(tmp_path, site=f"locked = {locked}\n"))
        assert caught.value.reason_code == "locked_key_not_lockable"


# --- audit.key_file -----------------------------------------------------------


def test_audit_key_file_default_is_outside_the_data_dir(tmp_path: Path) -> None:
    config = load_config(sources(tmp_path))
    key_file = Path(config.snapshot.text("audit.key_file"))
    assert key_file.is_absolute() and config.data_dir not in key_file.parents
    assert config.snapshot.entries["audit.key_file"].layer == "package"
    container = load_config(
        sources(
            tmp_path / "c",
            site='[deployment]\nprofile = "container"\n',
            environ=base_environ(MARTES_OLLAMA_URL=CONTAINER_URL),
        )
    )
    assert container.snapshot.text("audit.key_file") == "/run/secrets/martes_audit_key"
    assert "/var/lib/martes" not in container.snapshot.text("audit.key_file")


@pytest.mark.parametrize("layer", ["scientist", "per_query"])
def test_audit_key_file_is_protected_and_site_only(layer: str, tmp_path: Path) -> None:
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, **_layer_kwargs(layer, "audit.key_file", "/x/audit.key")))
    assert (caught.value.reason_code, caught.value.layer) == ("protected_key", layer)
    assert caught.value.key == "audit.key_file" and caught.value.exit_code == 6


@pytest.mark.parametrize("relative", ["", "audit.key", "nested/audit.key"])
def test_audit_key_file_inside_the_data_dir_is_refused(relative: str, tmp_path: Path) -> None:
    data = tmp_path / "data"
    target = (data / relative) if relative else data
    site = _toml("deployment.data_dir", str(data)) + _toml("audit.key_file", str(target))
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, site=site))
    assert caught.value.reason_code == "key_file_in_data_dir"
    assert caught.value.key == "audit.key_file" and caught.value.layer == "site"


def test_audit_key_file_reached_through_a_symlink_into_the_data_dir_is_refused(
    tmp_path: Path,
) -> None:
    data = tmp_path / "data"
    data.mkdir()
    link = tmp_path / "elsewhere"
    link.symlink_to(data, target_is_directory=True)
    site = _toml("deployment.data_dir", str(data)) + _toml(
        "audit.key_file", str(link / "audit.key")
    )
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, site=site))
    assert caught.value.reason_code == "key_file_in_data_dir"


def test_a_sibling_directory_with_the_same_prefix_is_outside_the_data_dir(tmp_path: Path) -> None:
    site = _toml("deployment.data_dir", str(tmp_path / "data")) + _toml(
        "audit.key_file", str(tmp_path / "data-secrets" / "audit.key")
    )
    config = load_config(sources(tmp_path, site=site))
    assert config.snapshot.entries["audit.key_file"].layer == "site"


def test_config_reports_key_file_presence_and_never_opens_the_file(tmp_path: Path) -> None:
    key_file = tmp_path / "secrets" / "audit.key"
    site = _toml("deployment.data_dir", str(tmp_path / "data")) + _toml(
        "audit.key_file", str(key_file)
    )
    absent = load_config(sources(tmp_path / "a", site=site))
    assert absent.snapshot.entries["audit.key_file"].present is False
    key_file.parent.mkdir()
    key_file.write_text(SYNTHETIC_AUDIT_KEY, encoding="utf-8")
    key_file.chmod(0)  # unreadable: a start that opened it would fail
    try:
        present = load_config(sources(tmp_path / "b", site=site))
    finally:
        key_file.chmod(stat.S_IRUSR | stat.S_IWUSR)
    entry = present.snapshot.entries["audit.key_file"]
    assert entry.present is True and entry.protected is True
    assert SYNTHETIC_AUDIT_KEY not in repr(present.snapshot) + repr(entry)
    assert all(
        e.present is None for k, e in present.snapshot.entries.items() if k != "audit.key_file"
    )
    assert present.snapshot.config_hash == absent.snapshot.config_hash


def test_a_directory_at_the_key_file_path_is_not_a_present_key_file(tmp_path: Path) -> None:
    directory = tmp_path / "secrets" / "audit.key"
    directory.mkdir(parents=True)
    site = _toml("deployment.data_dir", str(tmp_path / "data")) + _toml(
        "audit.key_file", str(directory)
    )
    config = load_config(sources(tmp_path, site=site))
    assert config.snapshot.entries["audit.key_file"].present is False


# --- protected keys at M1 ----------------------------------------------------------------

M1_PROTECTED_MEMBERS = {"refusal.ids", "refusal.texts", "policy.classified_first"}
# Keys under the protected namespaces and any daemon.classifier.* key: no layer may set them.
M1_PROTECTED_ABSENCES = [
    "refusal.insufficient_evidence",
    "refusal.private_data",
    "refusal.dual_use.text",
    "refusal.input_cap",
    "refusal.classifier_unavailable",
    "policy.classified_first_override",
    "policy.order",
    "daemon.classifier.seed",
    "daemon.classifier.temperature",
    "daemon.classifier.think",
    "daemon.classifier.options",
]
# The role-class rule is an M0 member and stays an M1 protected key.
M1_PROTECTED = sorted(
    M1_PROTECTED_MEMBERS | {"role_class.local_roles", "role_class.local_role_hosts"}
)


def test_the_m1_protected_members_are_in_the_set() -> None:
    assert M1_PROTECTED_MEMBERS <= set(PROTECTED)
    for name in M1_PROTECTED_MEMBERS:
        assert is_protected_name(name) and not PROTECTED[name].site_may_extend
    assert all(is_protected_name(key) for key in M1_PROTECTED_ABSENCES)
    assert not any(key in KEYS for key in M1_PROTECTED_ABSENCES)


def test_refusal_ids_are_the_seven_categories_plus_the_three_reserved_ids(
    tmp_path: Path,
) -> None:
    snapshot = load_config(sources(tmp_path)).snapshot
    ids = snapshot.value("refusal.ids")
    assert ids == (*REFUSAL_IDS, *RESERVED_REFUSAL_IDS)
    assert len(ids) == 10 and "classifier_unavailable" in ids and "input_cap" in ids
    # B0P reserves the insufficient-evidence id outside the classifier's closed seven.
    assert "refusal.insufficient_evidence" in ids
    assert all(
        e.protected and e.layer == "package"
        for k, e in snapshot.entries.items()
        if k in M1_PROTECTED_MEMBERS
    )
    assert snapshot.entries["refusal.texts"].source is not None
    assert "policy_data/refusals/" in snapshot.entries["refusal.texts"].source  # type: ignore[operator]
    assert snapshot.value("policy.classified_first") == (
        "layer_1_rules",
        "layer_2_classifier",
        "gate_pass_issued",
        "remote_roles",
    )


def _attempt_value(key: str) -> object:
    return ["x"] if key in PROTECTED else "x"


@pytest.mark.parametrize("layer", ["scientist", "per_query"])
@pytest.mark.parametrize(
    "key",
    M1_PROTECTED + M1_PROTECTED_ABSENCES + ["audit.key_file", "locked"],
)
def test_f22_a_lower_layer_setting_an_m1_protected_key_raises_config_locked(
    key: str, layer: str, tmp_path: Path
) -> None:
    value = ["audit.key_file"] if key == "locked" else _attempt_value(key)
    if key == "audit.key_file":
        value = "/x/audit.key"
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, **_layer_kwargs(layer, key, value)))
    assert caught.value.exit_code == 6
    assert caught.value.layer == layer
    assert caught.value.reason_code in {"protected_key"}


def test_f22_the_site_may_not_set_or_extend_the_new_members(tmp_path: Path) -> None:
    for key in sorted(M1_PROTECTED_MEMBERS):
        for value in (["extra"], "extra"):
            with pytest.raises(ConfigLocked) as caught:
                load_config(sources(tmp_path, site=_toml(key, value)))
            assert caught.value.layer == "site"
            assert caught.value.reason_code in {"protected_key", "protected_extend_only"}
    for key in M1_PROTECTED_ABSENCES:
        with pytest.raises(ConfigLocked):
            load_config(sources(tmp_path, site=_toml(key, "x")))


def test_f22_a_refused_attempt_leaves_the_effective_configuration_unchanged(
    tmp_path: Path,
) -> None:
    before = load_config(sources(tmp_path / "a", scientist='log_level = "debug"\n')).snapshot
    for key in M1_PROTECTED_ABSENCES + sorted(M1_PROTECTED_MEMBERS):
        with pytest.raises(ConfigLocked):
            load_config(
                sources(
                    tmp_path / "b",
                    scientist=f'log_level = "debug"\n{_toml(key, _attempt_value(key))}',
                )
            )
    after = load_config(sources(tmp_path / "c", scientist='log_level = "debug"\n')).snapshot
    assert before.config_hash == after.config_hash
    assert before.policy_hash == after.policy_hash


def test_the_audit_key_has_no_environment_requirement(tmp_path: Path) -> None:
    # MARTES_AUDIT_KEY is retired (S-41): an environment without it loads, and the audit
    # key's one source is audit.key_file (the package default here, never created by a load).
    env = {"MARTES_OLLAMA_URL": "http://127.0.0.1:11434"}
    config = load_config(sources(tmp_path, environ=env))
    assert config.credentials.presence()["MARTES_AUDIT_KEY"] is False
    entry = config.snapshot.entries["audit.key_file"]
    assert entry.layer == "package"
    assert Path(config.snapshot.text("audit.key_file")).is_absolute()


def test_a_stray_audit_variable_is_never_read_as_the_key(tmp_path: Path) -> None:
    stray = {"MARTES_OLLAMA_URL": "http://127.0.0.1:11434", "MARTES_AUDIT_KEY": SYNTHETIC_AUDIT_KEY}
    config = load_config(sources(tmp_path, environ=stray))
    assert config.credentials.get("MARTES_AUDIT_KEY") is None
    assert SYNTHETIC_AUDIT_KEY not in repr(config.snapshot) + repr(config.credentials)
