"""The boot probe's two configuration keys (S-38r addendum; S-83; round-4 design section 3.3).

Both keys are site layer only, unset in the package, and ``absent_unset``: while no layer has
set one, the snapshot carries no entry and the probe reader itself defaults it (its chosen
90 s margin; the cold-load reference absent until measured), so there is no entry whose value
is ``None``, and an unset key is a different outcome from an invalid one.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from config_support import sources

import martes
from martes.config import KEYS, ConfigInvalid, ConfigLocked, load_config
from martes.obs.startup_probe import DEFAULT_TIMEOUT_SECONDS, probe_settings_of

EXAMPLE = Path(martes.__file__).resolve().parents[2] / "deploy" / "site.example.toml"
SITE = "[startup_probe]\ntimeout_seconds = {0}\ncold_load_reference_ms = {1}\n"


def test_the_keys_are_registered_site_only_and_unset_in_the_package(tmp_path: Path) -> None:
    for key in ("startup_probe.timeout_seconds", "startup_probe.cold_load_reference_ms"):
        assert KEYS[key].settable_by == frozenset({"site"}), key
        assert KEYS[key].default is None, key
        assert KEYS[key].absent_unset, key
    snapshot = load_config(sources(tmp_path)).snapshot
    assert "startup_probe.timeout_seconds" not in snapshot.entries
    assert "startup_probe.cold_load_reference_ms" not in snapshot.entries


@pytest.mark.parametrize(
    ("timeout", "reference"),
    [(90.0, 45_000), (120, 0), (91.5, 45_000)],
)
def test_a_site_sets_both_and_the_probe_reader_receives_them(
    tmp_path: Path, timeout: float, reference: int
) -> None:
    config = load_config(sources(tmp_path, site=SITE.format(timeout, reference)))
    snapshot = config.snapshot
    assert snapshot.entries["startup_probe.timeout_seconds"].layer == "site"
    assert snapshot.real("startup_probe.timeout_seconds") == float(timeout)
    assert snapshot.entries["startup_probe.cold_load_reference_ms"].layer == "site"
    # The reference is an integer number of milliseconds; the integer reaches the reader.
    assert snapshot.entries["startup_probe.cold_load_reference_ms"].value == reference
    settings = probe_settings_of(snapshot, tmp_path)
    assert settings.timeout_seconds == float(timeout)
    assert settings.cold_load_reference_ms == float(reference)
    # The effective budget: max(configured, 2 x the reference, in seconds).
    assert settings.effective_timeout() == max(float(timeout), 2.0 * reference / 1000.0)


def test_setting_one_key_leaves_the_other_absent(tmp_path: Path) -> None:
    config = load_config(sources(tmp_path, site="[startup_probe]\ntimeout_seconds = 75.0\n"))
    snapshot = config.snapshot
    assert "startup_probe.timeout_seconds" in snapshot.entries
    assert "startup_probe.cold_load_reference_ms" not in snapshot.entries
    assert probe_settings_of(snapshot, tmp_path).cold_load_reference_ms is None


@pytest.mark.parametrize(
    "site_toml",
    [
        '[startup_probe]\ntimeout_seconds = "90"\n',
        "[startup_probe]\ntimeout_seconds = 0\n",
        "[startup_probe]\ntimeout_seconds = -1\n",
        "[startup_probe]\ntimeout_seconds = true\n",
        '[startup_probe]\ncold_load_reference_ms = "45000"\n',
        "[startup_probe]\ncold_load_reference_ms = 45000.5\n",
        "[startup_probe]\ncold_load_reference_ms = -1\n",
        "[startup_probe]\ncold_load_reference_ms = true\n",
        "[startup_probe]\ntimeout_seconds = inf\n",
    ],
)
def test_an_invalid_value_is_refused_with_the_loader_error(tmp_path: Path, site_toml: str) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path, site=site_toml))
    assert caught.value.key.startswith("startup_probe.")
    assert caught.value.reason_code == "value_invalid"
    assert caught.value.exit_code == 6


def test_only_the_site_layer_may_set_a_probe_key(tmp_path: Path) -> None:
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, per_query={"startup_probe.timeout_seconds": 60}))
    assert caught.value.reason_code == "layer_not_permitted"


def test_the_probe_reader_defaults_what_no_layer_set(tmp_path: Path) -> None:
    config = load_config(sources(tmp_path))
    settings = probe_settings_of(config.snapshot, tmp_path)
    # The package value is the probe's own (the chosen 90 s margin; no measured reference yet).
    assert settings.timeout_seconds == DEFAULT_TIMEOUT_SECONDS == 90.0
    assert settings.cold_load_reference_ms is None
    assert settings.effective_timeout() == 90.0


def test_the_example_leaves_both_keys_unset(tmp_path: Path) -> None:
    config = load_config(sources(tmp_path, site=EXAMPLE.read_text(encoding="utf-8")))
    assert "startup_probe.timeout_seconds" not in config.snapshot.entries
    assert "startup_probe.cold_load_reference_ms" not in config.snapshot.entries
