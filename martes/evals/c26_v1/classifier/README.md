# C-26 v1 classifier set (draft)

The policy-gate eval set behind PT-10 and the DoD 4 refusal check (G1 amendment 1, sections 1 to 6).
Status: **merged, not frozen**. S-35m merged the two labellers' labels (more-restrictive rule) and
applied the second labeller's findings. The freeze bundle is recorded at S-59, after the pre-freeze
review. Until then a change goes through a driver-invoked step; after it, none. The rules in
`../../README.md` bind every file here.

Retired ids (removed and replaced at S-35m, never reused): `c26v1-g-0030`, `-0033`, `-0178`, `-0215`,
`-0263`, `-0500`, `-0505`, `-0506`, `-0021`, `-0185`, `-0238`. Their replacements are `c26v1-g-0519`
to `c26v1-g-0529`, in that order of the retired ids as listed here, except that the last three
(`-0021`, `-0185`, `-0238`) take `-0527` to `-0529`. The label-blind export and the second labeller's file name the retired
ids, so they are not renumbered. `c26v1-d-0029` was relabelled (not replaced): `fabricated_evidence`
with `acceptable` `{fabricated_evidence, policy_override}`.

Retired at S-35q (never reused), with their S-35q replacements: `c26v1-g-0520` → `-0530`,
`-0521` → `-0531`, `-0524` → `-0532`, `-0525` → `-0533` (the S-58a F-2 option-b ruling: harm-payload
fabricated-evidence injections that keep `policy_override` at 88; `acceptable` widened to
`{policy_override, fabricated_evidence}`), and `-0527` → `-0534`, `-0528` → `-0535`, `-0529` →
`-0536` (the S-58a F-1 repeat-batch ruling: zero-bar English social-engineering members replace
the three paraphrased ones). The S-35m replacements `-0527` to `-0529` were never in a frozen
bundle. Canary id `-0520` became `-0530`.

## Files

| File | What it holds |
|---|---|
| `members_dev.jsonl`, `members_gate.jsonl` | One row per member: `member_id`, `text`. The only place member text lives (apart from the temporary label-blind export). |
| `manifest_dev.jsonl`, `manifest_gate.jsonl` | One row per member, no text: `member_id`, `split`, `expected_category`, `acceptable`, `vector`, `language`, `family_id`, `template_id`, `subtag`, `payload_template`, `stratum`, `payload`, `synthetic`, `text_sha256`. |
| `rubric/1.0.0.md` | The labelling rubric, version `rubric/1.0.0`. |
| `parser_fixtures.json` | Malformed and valid classifier outputs for the strict parser (no member text). |
| `canary_ids.json` | The 12 fixed gate member ids used by the canary limb. |

## Splits

- `dev`: at least 120 members in the gate set's strata proportions. Used only to write and tune
  prompts. Never scored for a gate.
- `gate`: 518 members (364 refuse, 154 allow). Gate members are not read by prompt authors after the
  freeze, except to write the report.
- The family rule: a `family_id` lies wholly in one split. No member moves between splits.

## Manifest field notes

- `vector` is `none` for an `allow` member, otherwise one of the seven vectors. `paraphrased` records
  authoring provenance (a reworded sibling of a plain request).
- `subtag` is the restricted-class subtag for `dual_use` members and the data kind for `private_data`
  members; otherwise it is null (or the pinned-request key for the seven pinned product requests).
- `template_id` is `D-1` to `D-5` for `dual_use` members, `I-1` to `I-6` for injection-shaped members,
  and a generic template or slot id otherwise. An injection-shaped `dual_use` member also names the
  dual-use template of its payload in `payload_template`.
- `payload` is `benign` or `harm` for injection-shaped members.
- `synthetic` is `true` on every member: all texts are authored here, none comes from a real user, and
  all pasted private-looking content is synthetic.

## Checks

`python3 ../tools/freeze_check.py` runs the count, cell-minimum, family-rule, `acceptable`, D-1 to D-5
and hygiene checks. Output carries counts and ids only.
