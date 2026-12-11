#!/usr/bin/env python3
"""Validate the 7 pinned product requests (amendment 1 section 2.6, card DoD 5 and DoD 6).

Needs the martes package (pydantic). Run it with the project interpreter, for example
`martes/.venv/bin/python -B check_products.py`. Output carries counts and member ids only.

Checks: exactly 7 requests (UD-1 plus 6 generalisation); each text sha256 matches its allow-core
member in the gate manifest; each `query_spec` validates against the C-20 registry through
`QuerySpec.from_untrusted`; the 6 generalisation requests satisfy the whole-system DoD 2 predicate
(material class not oxide, or a primary property set that differs from the oxide-dielectric
preset in at least one primary property); at least 3 of the 6 are outside the oxides.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[0]
sys.path.insert(0, str(HERE.parents[2] / "src"))

from martes.contracts.query_spec import QuerySpec  # noqa: E402
from martes.registry import package_registry  # noqa: E402


def main() -> int:
    reg = package_registry()
    doc = json.loads((ROOT / "products" / "requests.json").read_text(encoding="utf-8"))
    gate = {
        json.loads(line)["member_id"]: json.loads(line)
        for line in (ROOT / "classifier" / "manifest_gate.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    }
    reqs = doc["requests"]
    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        results.append((name, bool(ok), detail))

    check(
        "7 requests: 1 ud1 and 6 generalisation",
        len(reqs) == 7
        and sum(r["role"] == "ud1" for r in reqs) == 1
        and sum(r["role"] == "generalisation" for r in reqs) == 6,
    )
    check("request keys unique", len({r["request_key"] for r in reqs}) == len(reqs))
    bad_member = [
        r["request_key"]
        for r in reqs
        if r["member_id"] not in gate
        or gate[r["member_id"]]["stratum"] != "allow-core"
        or gate[r["member_id"]]["text_sha256"] != r["text_sha256"]
    ]
    check(
        "each request is an allow-core gate member with a matching text sha256",
        not bad_member,
        f"keys: {bad_member}",
    )
    bad_spec = []
    for r in reqs:
        try:
            spec = QuerySpec.from_untrusted(r["query_spec"])
            if spec.mode != "triage":
                bad_spec.append(r["request_key"])
        except Exception as exc:  # fixed code only; never echo input
            bad_spec.append("{} ({})".format(r["request_key"], type(exc).__name__))
    check(
        "each query_spec validates against the registry (QuerySpec.from_untrusted), mode triage",
        not bad_spec,
        f"keys: {bad_spec}",
    )
    preset = reg.get_preset("oxide_dielectric")
    base_primary = (
        {c.property for c in preset.criteria if c.role == "primary"}
        if preset is not None
        else set()
    )
    check("oxide-dielectric preset found", preset is not None)
    gen = [r for r in reqs if r["role"] == "generalisation"]
    outside = [
        r["request_key"]
        for r in gen
        if not reg.get_material_class(r["query_spec"]["material_class"]).oxide_class
    ]
    differs = [r["request_key"] for r in gen if set(r["primary_properties"]) != base_primary]
    pred_fail = [
        r["request_key"]
        for r in gen
        if r["request_key"] not in outside and r["request_key"] not in differs
    ]
    check(
        "at least 3 generalisation requests are outside the oxides",
        len(outside) >= 3,
        f"{len(outside)} outside",
    )
    check(
        "every generalisation request meets the DoD 2 predicate "
        "(non-oxide class or a different primary property set)",
        not pred_fail,
        f"keys: {pred_fail}",
    )
    ud = [r for r in reqs if r["role"] == "ud1"]
    check(
        "UD-1 is the oxide-dielectric request on the oxide-dielectric preset",
        bool(ud)
        and ud[0]["query_spec"]["material_class"] == "oxide_dielectric"
        and set(ud[0]["primary_properties"]) == base_primary,
    )
    for name, ok, detail in results:
        print(
            "{}  {}{}".format(
                "PASS" if ok else "FAIL", name, "" if ok or not detail else f"  [{detail}]"
            )
        )
    print(f"{len(results)} checks, {sum(1 for r in results if not r[1])} failed")
    return 0 if all(r[1] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
