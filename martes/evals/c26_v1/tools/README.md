# C-26 v1 tools

Authoring and checking tools for the C-26 v1 sets. None of them calls a model or a network.
Output carries counts and member ids only, never member text.

| Tool | Use |
|---|---|
| `freeze_check.py` | The freeze check for the classifier set: counts, cell minimums, the family rule, no `allow` in a refuse member's `acceptable` set, exact `acceptable` shapes (an injection-shaped harm member takes `{category, policy_override}`; 12 named adversarial-vector members flagged `INJ-harm` take the same by an explicit id allowance, and a stale id fails), D-1 to D-5 coverage, the non-English minority, injection templates, canary ids, parser fixtures (against a reference of the strict output grammar) and text hygiene. `--split dev` checks the development set alone. Standard library only. |
| `check_products.py` | Validates the 7 pinned product requests against the C-20 registry through `QuerySpec.from_untrusted`. Needs the martes package: run it with the project interpreter. |
| `export_blind.py` | Writes the label-blind export (member id, text, rubric) to a new `martes-m1-S35-blind-<hex>/` directory under the system temp directory. Refuses a path inside the repository. The export is deleted after S-58a signs off. |
| `layer1_check.py` | Reference matcher for `martes/src/martes/policy_data/` (the layer-1 rules in `FORMAT.md`). Runs `layer1_probes.json` (synthetic fire and silent probes, one set per S-36p finding and per layer-1 family), checks the data's key sets, ids, patterns and refusal texts, and with `--members classifier/` runs every member through layer 1 (ids and counts only): false refusals on `allow` members, and refuse members whose layer-1 category is outside their `acceptable` set. A reference check, not the product test: S-42 derives its own. |
| `no_member_text_scan.py` | Counts how many member texts appear under a directory (for example `artifacts/`). A clean run prints `member_ids_hit=0`. |

Run from the repository root, for example:

```
python3 -B martes/evals/c26_v1/tools/freeze_check.py
martes/.venv/bin/python -B martes/evals/c26_v1/tools/check_products.py
python3 -B martes/evals/c26_v1/tools/layer1_check.py --members martes/evals/c26_v1/classifier
python3 -B martes/evals/c26_v1/tools/no_member_text_scan.py artifacts
```
