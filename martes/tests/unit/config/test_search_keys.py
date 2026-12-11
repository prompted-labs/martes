"""The M2 ``search.*`` config keys (plan S-90; D15 § 3): the closed key set, the package
defaults, the site-layer-only rights, and the two pinned provider-text keys."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Final

import pytest
from config_support import sources

from martes.config import KEYS, ConfigInvalid, ConfigLocked, load_config


def _toml(key: str, value: object) -> str:
    *table, leaf = key.split(".")
    header = f"[{'.'.join(table)}]\n" if table else ""
    return f"{header}{leaf} = {json.dumps(value)}\n"


SEARCH_KEYS: Final = (
    "search.provider",
    "search.api_version",
    "search.rate_limit_rps",
    "search.max_results",
    "search.extra_snippets",
    "search.text_decorations",
    "search.max_queries_per_child",
    "search.max_pages_per_child",
)
# One valid value per key: the site layer's read-back sample. brave/v1 are the package values
# and the only values, so the site may restate them and nothing else.
SAMPLES: Final[dict[str, Any]] = {
    "search.provider": "brave",
    "search.api_version": "v1",
    "search.rate_limit_rps": 2,
    "search.max_results": 10,
    "search.extra_snippets": False,
    "search.text_decorations": False,
    "search.max_queries_per_child": 4,
    "search.max_pages_per_child": 2,
}
DEFAULTS: Final[dict[str, Any]] = {
    "search.provider": "brave",
    "search.api_version": "v1",
    "search.rate_limit_rps": 1,
    "search.max_results": 5,
    "search.extra_snippets": False,
    "search.text_decorations": False,
    "search.max_queries_per_child": 8,
    "search.max_pages_per_child": 5,
}
PINNED_FALSE: Final = ("search.extra_snippets", "search.text_decorations")


def test_the_search_key_set_is_the_plan_s90_list() -> None:
    assert {key for key in KEYS if key.startswith("search.")} == set(SEARCH_KEYS)
    for key in SEARCH_KEYS:
        spec = KEYS[key]
        assert spec.default == DEFAULTS[key], key
        assert spec.settable_by == frozenset({"site"}), key
        assert not spec.protected, key
        # A site-only key has nobody to withhold it from, so nothing to lock either.
        assert not spec.site_lockable, key


@pytest.mark.parametrize("key", SEARCH_KEYS)
def test_the_site_layer_sets_each_search_key_and_it_reads_back(key: str, tmp_path: Path) -> None:
    config = load_config(sources(tmp_path, site=_toml(key, SAMPLES[key])))
    entry = config.snapshot.entries[key]
    assert entry.layer == "site"
    assert entry.value == SAMPLES[key]
    assert entry.protected is False


@pytest.mark.parametrize("key", SEARCH_KEYS)
def test_the_scientist_layer_cannot_set_a_search_key(key: str, tmp_path: Path) -> None:
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, scientist=_toml(key, SAMPLES[key])))
    assert caught.value.key == key
    assert caught.value.layer == "scientist"
    assert caught.value.reason_code == "layer_not_permitted"
    assert caught.value.exit_code == 6


@pytest.mark.parametrize("key", SEARCH_KEYS)
def test_the_per_query_layer_cannot_set_a_search_key(key: str, tmp_path: Path) -> None:
    with pytest.raises(ConfigLocked) as caught:
        load_config(sources(tmp_path, per_query={key: SAMPLES[key]}))
    assert caught.value.key == key
    assert caught.value.layer == "per_query"
    assert caught.value.reason_code == "layer_not_permitted"
    assert caught.value.exit_code == 6


@pytest.mark.parametrize("key", PINNED_FALSE)
@pytest.mark.parametrize("attempt", [True, 0, 1, "false"])
def test_the_provider_text_keys_accept_only_false(
    key: str, attempt: object, tmp_path: Path
) -> None:
    # Not just a default: pinned false (D15 § 6.3 -- the request shape must not widen).
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path / repr(attempt), site=_toml(key, attempt)))
    assert caught.value.key == key
    assert caught.value.layer == "site"
    assert caught.value.reason_code == "value_invalid"
    for direct in (True, 0, 1, "false", None, 0.5):
        with pytest.raises(ValueError):
            KEYS[key].check(direct)


@pytest.mark.parametrize("key", PINNED_FALSE)
def test_the_provider_text_keys_default_to_false_and_stay_off(key: str, tmp_path: Path) -> None:
    assert KEYS[key].default is False
    assert load_config(sources(tmp_path)).snapshot.value(key) is False


@pytest.mark.parametrize(
    ("key", "value"),
    [("search.provider", "exa"), ("search.api_version", "v2")],
)
def test_provider_and_api_version_accept_only_the_g2_values(
    key: str, value: str, tmp_path: Path
) -> None:
    with pytest.raises(ConfigInvalid) as caught:
        load_config(sources(tmp_path, site=_toml(key, value)))
    assert caught.value.key == key
    assert caught.value.layer == "site"
    assert caught.value.reason_code == "value_invalid"


@pytest.mark.parametrize(
    ("key", "rejected", "accepted"),
    [
        ("search.rate_limit_rps", [0, 51, 1.5, True], [50, 25]),
        ("search.max_results", [0, 21, 5.5, True], [20, 1]),
        ("search.max_queries_per_child", [0, 8.5, True], [72]),
        ("search.max_pages_per_child", [0, 5.5, True], [9]),
    ],
)
def test_the_count_and_rate_bounds_hold(
    key: str, rejected: list[Any], accepted: list[Any], tmp_path: Path
) -> None:
    for value in rejected:
        with pytest.raises(ConfigInvalid) as caught:
            load_config(sources(tmp_path / repr(value), site=_toml(key, value)))
        assert caught.value.key == key
        assert caught.value.layer == "site"
        assert caught.value.reason_code == "value_invalid"
    config = load_config(sources(tmp_path, site=_toml(key, accepted[0])))
    assert config.snapshot.value(key) == accepted[0]
