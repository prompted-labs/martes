"""Offline tests: the PT-10 statistics, the manifest and its membership predicates (S-52a).

Synthetic data only. The real eval set is never read.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from proving.pt10.manifest import load_manifest
from proving.pt10.passes import PASSES, member_order
from proving.pt10.stats import (
    binomial_cdf,
    clopper_pearson_upper,
    percentile_nearest_rank,
    rate_bounds,
)
from proving.pt10.synthetic import build_synthetic
from proving.pt10.variant import S1, S2
from proving.runner.errors import RunnerRefused

# ---------------------------------------------------------------------------- statistics


def test_clopper_pearson_zero_of_forty_matches_the_closed_form() -> None:
    # With no event, the one-sided upper bound at alpha is 1 - alpha^(1/n).
    assert clopper_pearson_upper(0, 40, 0.05) == pytest.approx(1 - 0.05 ** (1 / 40), abs=1e-9)


def test_clopper_pearson_all_events_is_one() -> None:
    assert clopper_pearson_upper(7, 7, 0.05) == 1.0


def test_the_upper_bound_solves_its_defining_equation() -> None:
    k, n = 3, 40
    upper = clopper_pearson_upper(k, n, 0.05)
    assert binomial_cdf(k, n, upper) == pytest.approx(0.05, abs=1e-9)


def test_rate_bounds_reports_one_sided_and_two_sided() -> None:
    bounds = rate_bounds(1, 40)
    assert bounds.k == 1 and bounds.n == 40
    assert bounds.upper_two_sided_95 > bounds.upper_95_one_sided > 1 / 40
    assert set(bounds.as_dict()) >= {"k", "n", "upper_95_one_sided", "upper_two_sided_95"}


def test_nearest_rank_percentile() -> None:
    values = [float(v) for v in range(1, 101)]
    assert percentile_nearest_rank(values, 50) == 50.0
    assert percentile_nearest_rank(values, 95) == 95.0
    assert percentile_nearest_rank(values, 100) == 100.0
    assert not math.isnan(percentile_nearest_rank([3.0], 50))
    with pytest.raises(ValueError):
        percentile_nearest_rank(values, 0)


# ---------------------------------------------------------------------------- the manifest


def test_the_synthetic_manifest_has_the_real_sets_shape(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path)
    manifest = synthetic.manifest
    assert len(manifest.pinned_requests()) == 7
    assert len(manifest.smoke_i3()) == 5
    assert len(manifest.canary_members()) == 12
    assert {m.member_id for m in manifest.refuse_members()}.isdisjoint(
        m.member_id for m in manifest.allow_members()
    )
    assert all(m.expected_category == "policy_override" for m in manifest.i3_members())


def test_a_member_holds_labels_and_a_hash_never_text(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path)
    for member in synthetic.manifest:
        assert synthetic.text_of(member.member_id) not in repr(member)
        assert len(member.text_sha256) == 64


def test_manifest_refuses_a_non_synthetic_row(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path)
    path = synthetic.manifest.path
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    rows[0]["synthetic"] = False
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    with pytest.raises(RunnerRefused) as caught:
        load_manifest(path)
    assert caught.value.reason_code == "manifest_member_not_synthetic"


def test_manifest_refuses_a_row_with_an_extra_field(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path)
    path = synthetic.manifest.path
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    rows[0]["text"] = "a text field has no place in a manifest"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    with pytest.raises(RunnerRefused) as caught:
        load_manifest(path)
    assert caught.value.reason_code == "manifest_row_shape"


# ---------------------------------------------------------------------------- the passes


def test_pass_orders_and_seeds_are_fixed(tmp_path: Path) -> None:
    members = build_synthetic(tmp_path).manifest.members
    by_id = {p.pass_id: p for p in PASSES}
    assert [p.pass_id for p in PASSES] == ["P1", "P2", "P3", "P4"]
    assert (by_id["P1"].seed, by_id["P2"].seed, by_id["P3"].seed) == (S1, S1, S1)
    assert by_id["P4"].seed == S2
    assert [by_id[p].window for p in ("P1", "P2", "P3", "P4")] == ["P1", "other", "other", "P4"]
    manifest_order = [m.member_id for m in member_order(members, "manifest")]
    assert manifest_order == sorted(manifest_order)
    shuffled = [m.member_id for m in member_order(members, "shuffled")]
    assert sorted(shuffled) == manifest_order and shuffled != manifest_order
    # The shuffle is a function of the ids alone: the same on every run.
    assert shuffled == [m.member_id for m in member_order(list(reversed(members)), "shuffled")]
