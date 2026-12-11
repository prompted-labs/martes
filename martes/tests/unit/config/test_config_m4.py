"""The ``research.enabled`` configuration key and the boolean validator behind it.

* the package value is true, and the key is registered as a site-layer-only setting: the site may
  set it either way, the scientist and per-query layers are refused with ``layer_not_permitted``
  (``ConfigLocked``, exit 6), and a site ``locked`` entry for it is refused as not lockable;
* the validator accepts real booleans only: a string, an integer, a float, ``None`` or a
  container is refused, and through a layer file that refusal is ``ConfigInvalid`` with reason
  ``value_invalid`` naming the layer;
* ``martes config show`` lists the key with its value and the layer that supplied it.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, Final

import pytest
from config_support import base_environ, sources

from martes.config import KEYS, ConfigInvalid, ConfigLocked, load_config

KEY: Final = "research.enabled"
_CLI_SUPPORT: Final = Path(__file__).resolve().parents[1] / "cli" / "cli_support.py"


def _toml(key: str, value: object) -> str:
    *table, leaf = key.split(".")
    header = f"[{'.'.join(table)}]\n" if table else ""
    return f"{header}{leaf} = {json.dumps(value)}\n"


def _cli_support() -> ModuleType:
    """The CLI test runner, loaded by path so this file runs on its own as well as in the suite."""
    spec = importlib.util.spec_from_file_location("research_config_cli_support", _CLI_SUPPORT)
    if spec is None or spec.loader is None:
        raise ImportError("cli_support")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # its dataclass needs the module registered while it runs
    spec.loader.exec_module(module)
    return module


def test_the_package_value_is_true_and_the_key_is_site_layer_only(tmp_path: Path) -> None:
    spec = KEYS[KEY]
    assert spec.default is True
    assert spec.settable_by == frozenset({"site"})
    assert not spec.protected and not spec.site_lockable
    entry = load_config(sources(tmp_path)).snapshot.entries[KEY]
    assert entry.value is True
    assert entry.layer == "package"


@pytest.mark.parametrize("value", [True, False])
def test_the_site_layer_sets_the_key_either_way_and_it_reads_back(
    value: bool, tmp_path: Path
) -> None:
    config = load_config(sources(tmp_path, site=_toml(KEY, value)))
    entry = config.snapshot.entries[KEY]
    assert entry.layer == "site"
    assert entry.value is value
    assert config.snapshot.value(KEY) is value


@pytest.mark.parametrize("layer", ["scientist", "per_query"])
def test_a_layer_other_than_the_site_cannot_set_the_key(layer: str, tmp_path: Path) -> None:
    # False is the value that matters: either layer switching the research arm off would
    # change what a run searches and spends, so the layer is refused whatever it sets.
    kwargs: dict[str, Any] = (
        {"scientist": _toml(KEY, False)} if layer == "scientist" else {"per_query": {KEY: False}}
    )
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, **kwargs))
    assert caught.value.key == KEY
    assert caught.value.layer == layer
    assert caught.value.reason_code == "layer_not_permitted"
    assert caught.value.exit_code == 6


def test_a_site_lock_entry_for_the_key_is_refused_as_not_lockable(tmp_path: Path) -> None:
    # Only the site sets it, so there is nobody to lock it from.
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path, site=f'locked = ["{KEY}"]\n'))
    assert caught.value.reason_code == "locked_key_not_lockable"


# Values a TOML file can carry that are not booleans: a string (including the spellings of a
# boolean), the integers a boolean is easily confused with, a float and a container.
NON_BOOLEAN_TOML: Final[list[object]] = [
    "true",
    "false",
    "True",
    "yes",
    "",
    1,
    0,
    2,
    1.0,
    0.5,
    [],
    [True],
]


@pytest.mark.parametrize("value", NON_BOOLEAN_TOML, ids=repr)
def test_a_non_boolean_site_value_is_refused_as_invalid(value: object, tmp_path: Path) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path, site=_toml(KEY, value)))
    assert caught.value.key == KEY
    assert caught.value.layer == "site"
    assert caught.value.reason_code == "value_invalid"
    assert caught.value.exit_code == 6


# The validator itself, with the values a layer file cannot carry (None) added to the table.
BAD_VALUES: Final[list[object]] = [*NON_BOOLEAN_TOML, None, {}, {"enabled": True}, b"true", (True,)]


@pytest.mark.parametrize("value", BAD_VALUES, ids=repr)
def test_the_boolean_validator_refuses_everything_that_is_not_a_boolean(value: object) -> None:
    with pytest.raises(ValueError, match="not a boolean"):
        KEYS[KEY].check(value)
    with pytest.raises(ValueError, match="not a boolean"):
        KEYS[KEY].validate(value, "site")


@pytest.mark.parametrize("value", [True, False])
def test_the_boolean_validator_returns_the_boolean_unchanged(value: bool) -> None:
    result = KEYS[KEY].check(value)
    assert result is value


def _container_site(tmp: Path, extra: str = "") -> str:
    """The container profile with its data directory under ``tmp``, then ``extra`` text."""
    return f'[deployment]\nprofile = "container"\ndata_dir = "{tmp / "data"}"\n{extra}'


def _show(tmp: Path, extra: str = "") -> dict[str, Any]:
    support = _cli_support()
    result = support.run_cli(
        tmp,
        ["config", "show"],
        environ=base_environ(MARTES_OLLAMA_URL="http://host.docker.internal:11434"),
        site=_container_site(tmp, extra),
    )
    assert result.returncode == 0, result.stderr
    keys = {
        r["fields"]["setting"]: r["fields"]
        for r in result.results()
        if r["fields"].get("record") == "key"
    }
    assert KEY in keys
    entry: dict[str, Any] = keys[KEY]
    return entry


def test_config_show_lists_the_key_with_its_package_value_and_layer(tmp_path: Path) -> None:
    entry = _show(tmp_path)
    assert entry["value"] is True
    assert entry["layer"] == "package"


def test_config_show_lists_the_site_value_and_names_the_site_layer(tmp_path: Path) -> None:
    entry = _show(tmp_path, "[research]\nenabled = false\n")
    assert entry["value"] is False
    assert entry["layer"] == "site"
