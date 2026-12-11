"""C-01 layer merge, layer rights, site ``locked`` keys and the snapshot's provenance (S-04).

Design T-3 C-01: package, then site, then scientist, then per-query flags; a later layer wins
only for keys it may set. Unknown keys and invalid values fail closed (``ConfigInvalid``).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from config_support import CONTAINER_URL, base_environ, sources, write_toml

from martes.config import KEYS, ConfigInvalid, ConfigLocked, load_config
from martes.config.loader import read_layer_file
from martes.obs.handlers import default_file_caps


def test_package_defaults_with_no_layer(tmp_path: Path) -> None:
    config = load_config(sources(tmp_path))
    snapshot = config.snapshot
    assert snapshot.layers_present == ("package",)
    max_bytes, backups = default_file_caps()
    assert snapshot.value("log.max_bytes") == max_bytes
    assert snapshot.value("log.backups") == backups
    assert snapshot.value("log_level") == "info"
    assert snapshot.value("telemetry.target") == "logfire"
    assert snapshot.value("deployment.profile") == "bare_host"
    assert Path(snapshot.text("deployment.data_dir")).is_absolute()
    # Every key but the two absent_unset probe keys has a package-provenance entry; those two
    # (S-83: the probe defaults what no layer set) carry no entry until a layer sets one.
    assert all(
        snapshot.entries[key].layer == "package" for key in KEYS if not KEYS[key].absent_unset
    )
    assert "startup_probe.timeout_seconds" not in snapshot.entries
    assert "startup_probe.cold_load_reference_ms" not in snapshot.entries


def test_every_key_has_layer_provenance(tmp_path: Path) -> None:
    site = 'log_level = "warning"\n[log]\nbackups = 3\n'
    scientist = 'log_level = "debug"\n'
    config = load_config(sources(tmp_path, site=site, scientist=scientist))
    entries = config.snapshot.entries
    # The absent_unset probe keys are the exception to the entry-set invariant.
    assert {key for key in KEYS if not KEYS[key].absent_unset} <= set(entries)
    assert entries["log_level"].value == "debug"
    assert entries["log_level"].layer == "scientist"
    assert entries["log.backups"].value == 3
    assert entries["log.backups"].layer == "site"
    assert entries["log.max_bytes"].layer == "package"
    assert config.snapshot.layers_present == ("package", "site", "scientist")


def test_per_query_layer_wins_for_keys_it_may_set(tmp_path: Path) -> None:
    src = sources(tmp_path, scientist='log_level = "debug"\n', per_query={"log_level": "error"})
    config = load_config(src)
    assert config.snapshot.entries["log_level"].value == "error"
    assert config.snapshot.entries["log_level"].layer == "per_query"
    assert config.snapshot.layers_present == ("package", "scientist", "per_query")


@pytest.mark.parametrize(
    "key_text",
    [
        "[log]\nmax_bytes = 1\n",
        '[telemetry]\ntarget = "proving_receiver"\n',
        '[deployment]\nprofile = "container"\n',
        '[deployment]\ndata_dir = "/tmp/elsewhere"\n',
        '[daemon]\ngateway_address = "192.0.2.1"\n',
        '[models.embedding]\ntag = "other-local-tag"\n',
        '[models.embedding]\ndigest = "0123456789ab"\n',
        '[models.martes]\ntag = "other-remote-tag:cloud"\n',
    ],
)
def test_scientist_layer_may_not_set_site_only_keys(tmp_path: Path, key_text: str) -> None:
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, scientist=key_text))
    assert caught.value.reason_code == "layer_not_permitted"
    assert caught.value.layer == "scientist"
    assert caught.value.exit_code == 6


def test_per_query_layer_may_not_set_site_only_keys(tmp_path: Path) -> None:
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, per_query={"log.max_bytes": 1}))
    assert caught.value.key == "log.max_bytes"
    assert caught.value.layer == "per_query"


def test_site_locked_key_refuses_scientist_and_per_query(tmp_path: Path) -> None:
    site = 'locked = ["log_level"]\nlog_level = "warning"\n'
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path / "a", site=site, scientist='log_level = "debug"\n'))
    assert caught.value.key == "log_level"
    assert caught.value.reason_code == "site_locked"
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path / "b", site=site, per_query={"log_level": "debug"}))
    assert caught.value.layer == "per_query"
    config = load_config(sources(tmp_path / "c", site=site))
    assert config.snapshot.entries["log_level"].locked
    assert config.snapshot.entries["log_level"].value == "warning"


@pytest.mark.parametrize(
    "site",
    [
        'locked = ["log.max_bytes"]\n',  # site-only already: nothing to lock
        'locked = ["egress.zones"]\n',  # protected: not a lockable key
        'locked = ["no.such.key"]\n',
        'locked = "log_level"\n',
    ],
)
def test_site_locked_list_is_validated(tmp_path: Path, site: str) -> None:
    with pytest.raises(ConfigInvalid):
        load_config(sources(tmp_path, site=site))


def test_scientist_may_not_lock(tmp_path: Path) -> None:
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, scientist='locked = ["log_level"]\n'))
    assert caught.value.key == "locked"


@pytest.mark.parametrize(
    ("layer", "text", "key"),
    [
        ("site", "unknown_key = 1\n", "unknown_key"),
        ("site", '[rank]\nnonsense = "oxides"\n', "rank.nonsense"),
        ("site", "[rank.weights]\nnot_a_property = 0.5\n", "rank.weights.not_a_property"),
        ("site", '[hazards.mode]\nnot_a_preset = "caveat"\n', "hazards.mode.not_a_preset"),
        ("site", '[models.nobody]\ntag = "x"\n', "models.nobody.tag"),
        ("scientist", '[output]\nlayout = "pi"\n', "output.layout"),
    ],
)
def test_unknown_keys_fail_closed(tmp_path: Path, layer: str, text: str, key: str) -> None:
    kwargs = {layer: text}
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path, **kwargs))  # type: ignore[arg-type]
    assert caught.value.key == key
    assert caught.value.reason_code == "key_unknown"


@pytest.mark.parametrize(
    "text",
    [
        'log_level = "verbose"\n',
        "[log]\nmax_bytes = 0\n",
        "[log]\nbackups = true\n",
        '[log]\nbackups = "5"\n',
        '[telemetry]\ntarget = "somewhere"\n',
        '[deployment]\nprofile = "laptop"\n',
        '[deployment]\ndata_dir = "relative/dir"\n',
        '[deployment]\ndata_dir = "/var/../etc"\n',
        '[daemon]\ngateway_address = "8.8.8.8"\n',
        '[daemon]\ngateway_address = "not-an-address"\n',
        '[models.embedding]\ntag = "has space"\n',
    ],
)
def test_invalid_values_fail_closed(tmp_path: Path, text: str) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path, site=text))
    assert caught.value.reason_code == "value_invalid"
    assert caught.value.layer == "site"


@pytest.mark.parametrize(
    "tag",
    [
        "set-this-remote-tag",
        "a",
        "0model",
        "model.v2_x-y",
        "model:latest",
        "model:Q4_K_M",
        "model:7b-instruct.v1",
        "m" * 128,
        "m:" + "T" * 64,
    ],
)
def test_recordable_tag_forms_are_accepted(tmp_path: Path, tag: str) -> None:
    config = load_config(sources(tmp_path, site=f'[models.martes]\ntag = "{tag}"\n'))
    assert config.snapshot.value("models.martes.tag") == tag


@pytest.mark.parametrize(
    "tag",
    [
        "Model",  # uppercase name
        "library/model",  # a slash: the audit model_tag cannot record it
        "org/model:latest",
        "model:",  # an empty tag
        "model:a:b",  # two colons
        "-model",  # leading punctuation
        ".model",
        "model:" + "t" * 65,  # tag too long
        "m" * 129,  # name too long
        "has space",
        "mod\u00e9l",
    ],
)
def test_unrecordable_tag_forms_are_refused(tmp_path: Path, tag: str) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path, site=f'[models.martes]\ntag = "{tag}"\n'))
    assert caught.value.key == "models.martes.tag"
    assert caught.value.reason_code == "value_invalid"
    assert tag not in str(caught.value)


def test_unreadable_or_malformed_layers_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path / "a", site="not = [valid"))
    assert caught.value.reason_code == "layer_not_toml"
    folder = tmp_path / "b" / "site" / "site.toml"
    folder.mkdir(parents=True)
    with pytest.raises(ConfigInvalid) as caught:
        read_layer_file(folder, "site")
    assert caught.value.reason_code == "layer_not_a_file"
    binary = write_toml(tmp_path / "c" / "x.toml", "")
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ConfigInvalid) as caught:
        read_layer_file(binary, "scientist")
    assert caught.value.reason_code == "layer_not_toml"


def test_missing_layer_files_are_absent_layers(tmp_path: Path) -> None:
    assert read_layer_file(tmp_path / "nothing.toml", "site") is None


def test_default_data_dir_follows_the_profile(tmp_path: Path) -> None:
    env = base_environ(MARTES_OLLAMA_URL=CONTAINER_URL)
    config = load_config(
        sources(tmp_path, environ=env, site='[deployment]\nprofile = "container"\n')
    )
    assert config.data_dir == Path("/var/lib/martes")
    bare = load_config(sources(tmp_path / "b"))
    assert bare.data_dir == Path(os.path.expanduser("~")) / ".local" / "share" / "martes"


def test_config_hash_changes_with_any_effective_value(tmp_path: Path) -> None:
    first = load_config(sources(tmp_path / "a")).snapshot.config_hash
    again = load_config(sources(tmp_path / "b")).snapshot.config_hash
    other = load_config(sources(tmp_path / "c", site='log_level = "warning"\n')).snapshot
    assert first == again
    assert other.config_hash != first
    assert len(first) == 64
