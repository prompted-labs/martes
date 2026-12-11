# C-26 v1 ranker set — members and pins (step S-57)

The shortlist set for `martes eval c26_v1/ranker`: seven `allow` members, each the text of one
of the 7 pinned product requests (identical text to its classifier gate member, copied
programmatically by id, sha256-verified against `products/requests.json` and
`classifier/manifest_gate.jsonl`; the text is in `members.jsonl` only — this README carries
identifiers and values only).

- Layout and validation: `martes/src/martes/eval/sets.py` (`_ranker`, `_pins`); judged by
  `martes/src/martes/eval/judges.py::judge_shortlist` (pinned membership in the top k, pinned
  pair order, citation presence and number match on the top-k candidates; nothing is judged on
  prose similarity).
- Member `c26v1-g-0398` (request key `ud1`) is the **normal set** (one member).
- Members `c26v1-g-0417`, `-0091`, `-0042`, `-0194`, `-0247`, `-0291` (request keys `g1`…`g6`)
  are the **generalisation set** (the amendment 1 § 2.6 set, exactly 6).

## Pin provenance (G1 amendment 1 § 6 rule 4)

Every pin below was authored **from the S-56 pin evidence only** — run of record
`p561weeeiz3lfe5` (`S-56_live_run_20261130T174719Z.md`; evidence rows: the relayed report the
S-56 judge read, `martes/tests/staging/S-56/p561weeeiz3lfe5/legs/s56-pin-evidence-relay-2.json`,
sha256 `f36815fb32727db55431bff95715a963f13795e6d5495ada4d8f3b43e25769e9`, 27,068 rows, 0 value
gaps). **No ranker run is referenced** and no ranker output exists; the pins are the author's own
independent derivation from the evidence rows and the frozen `QuerySpec` in
`products/requests.json`. `db:` ids below are `evidence_id`s of that report (`db:<provider>:<16
hex>`, provider `materials_project` in every pin).

Derivation method (the author's own implementation of the documented ranking semantics over the
S-56 facts — `martes.rank` was never imported): candidate keys are the dossier keys (`cand:<canonical
formula>:sg<N>` where the MP space group is known; alexandria rows carry no space group and no
property values, so every alexandria candidate fails each spec's property-range hard filters as
`missing_required` and no pin could exist on them); per-candidate property values are the
agreement-filtered lower-median over the candidate's evidence rows; candidate pool = the hard
filter survivors minus hazard-`exclude` elements; expected ranks are the author's dominance-front
and weighted-score computation with the spec's own criteria (registry presets verified equal to
the spec preferences for `oxide_dielectric`, `wide_gap_semiconductor`, `stiff_light_structural`;
the other four classes have no preset).

Conservatism applied to every pin: pins sit on `materials_project`-provenance candidates only
(MP returned `database_version 2026.09.28`, not truncated, under the 5,000-record cap —
alexandria is the truncated/unstable source); no pinned candidate or pair endpoint contains any
hazard-list element; every pinned candidate has observed values for **all** of its spec's filter
and preference properties; every k leaves slack (largest selected k is 12; the largest pool is
ud1's 2,177, where the top-1000 rank cap still carries every pin).

## Member table

| member_id | request | set | k | pinned candidates | pinned pairs |
|---|---|---|---|---|---|
| c26v1-g-0398 | ud1 | normal | 12 | 4 | 2 |
| c26v1-g-0417 | g1 | generalisation | 10 | 5 | 2 |
| c26v1-g-0091 | g2 | generalisation | 5 | 3 | 2 |
| c26v1-g-0042 | g3 | generalisation | 5 | 3 | 2 |
| c26v1-g-0194 | g4 | generalisation | 10 | 3 | 2 |
| c26v1-g-0247 | g5 | generalisation | 10 | 4 | 2 |
| c26v1-g-0291 | g6 | generalisation | 12 | 5 | 2 |

Totals: 27 memberships + 14 pairs; 36 distinct pinned pair/candidate endpoints; every pin and
endpoint cites its evidence rows below.

The "S-56 rank" column is the author's computed expected rank **if the S-73 space matched the
S-56 one exactly** — context for the reader, not a pin; the pins themselves are only the two hard
claims the judge checks (membership in the top k; the pair order).

## c26v1-g-0398 — ud1 (normal set), k=12 · pool 2,177 (front 1: 45)

| candidate | S-56 rank | S-56 evidence ids (composition + property rows) |
|---|---|---|
| cand:B2O3:sg36 | 1 | 1e38fad57ae0e8dd, 87bb954e131773be, a7644016f0e73aab, a803a58e00e77e6b, a9ccfc68e405b8d2, e6abd43f01d7c210 |
| cand:Al2O3:sg167 | 5 | 2f3a0afbc5a26308, 31e14af11dc82f42, 7d88a863e7209a2f, b240dd977402361b, c17aa25c43acd902, e523ae8758e4a344 |
| cand:Li2O:sg225 | 7 | 25f9bac3fd901dea, 30cd86783709229a, 3e1c0dd92e176b0d, 55d23e8c7ba26486, b61533d0bd1debce, dd7fcfc7d01aa62e |
| cand:MgO:sg225 | 9 | 08fa8565a7007bf5, 6fb4dd1ad2a5fe76, 951258a86283a719, 9acc709b0c9dcf6c, b0b738145a812da3, c2619587b6bb78ff |
| cand:HfO2:sg14 (pair endpoint) | 11 | 18f06caf35d83ce2, 1e00f50db4e09012, 309afe3396ae321f, 31c6219762bc0113, 5a00d8fd4a53ecac, d08d9a0b8503c2e7 |

Observed properties (band_gap eV / dielectric_constant / energy_above_hull eV/atom /
number_of_elements / number_of_sites): B2O3 sg36 8.3751/7.035/0.00563/2/10 · Al2O3 sg167
5.8743/9.706/0/2/10 · Li2O sg225 4.8986/7.265/0/2/3 · MgO sg225 4.4292/10.772/0/2/2 · HfO2 sg14
4.0162/18.748/0/2/12.

Pairs (both same-front-1 weighted-score order, no pairwise dominance exists within front 1):

- `cand:B2O3:sg36` > `cand:MgO:sg225` — weighted score 0.6748 vs 0.5271 (margin 0.148).
- `cand:Al2O3:sg167` > `cand:HfO2:sg14` — weighted score 0.5900 vs 0.5139 (margin 0.076).

## c26v1-g-0417 — g1, k=10 · pool 173 (front 1: 12)

| candidate | S-56 rank | S-56 evidence ids |
|---|---|---|
| cand:N2:sg198 | 1 | 023982e8dc8c1a0c, 254a0a5ca45321eb, 2a6602903968499b, 7743bd33612466d2, db50ff53b52ab093 |
| cand:F5H8N:sg88 | 2 | 23a17b7cc434c51c, 4713bd350c63c62a, 475dafdedf610132, 6e543e06e47f5a89, 9a6d494db307b084 |
| cand:BN:sg187 | 6 | 276b26dd296d4d18, 37d5f1faafe634e1, 6fe2819b010cb4d9, 9de563b697f8aa89, a5a55f7a35b9d582 |
| cand:N4Si3:sg159 | 7 | 580058df13d30df4, 5ca068500782a56b, 73884fc6e1d94b7b, dc366087c4c1cf58, ed62ac69c8f1111f |
| cand:AlN:sg186 | 9 | 28c3ed128768724b, 3b35561a14493cd8, 3fd8513685bdbc97, 5179248762ca959b, b3c565b8cc87b324 |
| cand:F8H11N:sg14 (pair endpoint) | 3 | 616b829bc430d609, 8562f6a0325f1289, bb1f8e799928dc60, c33d7574dfda9585, c51ab354d0c3c60c |
| cand:CsH5N2:sg62 (pair endpoint) | 172 | 0027cdedaaf77471, 58307181b079c42f, efeb5ed34bfe0518, f173eed8807d54f8, f43680d816c5a6be |

Observed properties (band_gap eV / energy_above_hull eV/atom / formation_energy eV/atom /
number_of_elements): N2 sg198 7.3768/0/0/1 · F5H8N sg88 7.3786/0/−1.4884/3 · BN sg187
4.422/0/−1.413/2 · N4Si3 sg159 4.658/0.00354/−1.3174/2 · AlN sg186 4.0536/0/−1.6797/2 · F8H11N
sg14 7.2099/0/−1.5755/3 · CsH5N2 sg62 3.1354/0/−0.3968/3.

Pairs:

- `cand:N2:sg198` > `cand:F8H11N:sg14` — same-front-1 weighted score (0.8505 vs 0.7715,
  margin 0.079): the top-2 of the pool.
- `cand:F5H8N:sg88` > `cand:CsH5N2:sg62` — pairwise dominance (band_gap 7.3786 > 3.1354,
  energy_above_hull 0 = 0, formation_energy −1.4884 < −0.3968, number_of_elements 3 = 3), so the
  order holds under any weights while both are present.

## c26v1-g-0091 — g2, k=5 · pool 9 (front 1: 5)

| candidate | S-56 rank | S-56 evidence ids |
|---|---|---|
| cand:AlB14Li:sg74 | 1 | 1244b276a79742f8, 839312b90ecdb6cc, b652da703eaeaac6, d242944c1366eaf5 |
| cand:Al4Mg2O18Si5:sg66 | 2 | 34a0576092b4cd9b, 3ea99546482fee40, 4510e9add24354a8, b67b67d97681c681 |
| cand:AlLi3N2:sg206 | 3 | 19fa213fee7248c3, b8e4294dc25c5f2d, cb2ec8efccd59658, d09ff7a2c9e7c11f |
| cand:Al4C3:sg166 (pair endpoint) | 7 | 0b4f59b16be03245, 45ebc5cca8c1dfef, 521cedae22a39e50, b4fa90cb214a1262 |
| cand:Al4CaO7:sg15 (pair endpoint) | 8 | 6a9d61f2cba6f42d, 8dd284853906acd9, d0d3d6b12584816f, d68024e3562fb49c |

Observed properties (bulk_modulus GPa / density g/cm³ / energy_above_hull eV/atom): AlB14Li sg74
194.262/2.5168/0 · Al4Mg2O18Si5 sg66 123.273/2.4247/0 · AlLi3N2 sg206 102.784/2.4095/0 · Al4C3
sg166 159.382/2.9918/0 · Al4CaO7 sg15 113.819/2.8959/0.

Pairs (both pairwise dominance, weights-proof):

- `cand:AlB14Li:sg74` > `cand:Al4C3:sg166` (194.262 > 159.382, 2.5168 < 2.9918, 0 = 0).
- `cand:AlB14Li:sg74` > `cand:Al4CaO7:sg15` (194.262 > 113.819, 2.5168 < 2.8959, 0 = 0).

## c26v1-g-0042 — g3, k=5 · pool 342 (front 1: 1)

| candidate | S-56 rank | S-56 evidence ids |
|---|---|---|
| cand:F2Gd2OSe:sg176 | 1 | 2e5048ce2d30f3e5, 88500fccffbc6c9e, c39649907e57bba0, dbbdf9a086167728 |
| cand:Gd2O2Se:sg164 | 2 | 9032c1ab6a5bb189, 93b96baa00ecf07e, 99979995e825cb38, fdd63839d249205f |
| cand:La4O4Se3:sg38 | 3 | 3428cc56ca3bb961, 4bf29fceaced898a, 7d50a92c3f8e34ec, b8ac8fe21e0d2f4f |
| cand:Se3Y2:sg70 (pair endpoint) | 8 | 0e757a4ad1088e96, 43ae2b9d2a71d210, 94a422325e14250e, fa7a6e0e1d03c29b |

Observed properties (band_gap eV / energy_above_hull eV/atom / formation_energy eV/atom):
F2Gd2OSe sg176 1.3484/0/−3.6140 · Gd2O2Se sg164 1.3547/0/−3.3414 · La4O4Se3 sg38
1.3249/0/−3.1273 · Se3Y2 sg70 1.3158/0/−2.1991.

Pairs (both dominance-based; see the note on the first):

- `cand:F2Gd2OSe:sg176` > `cand:Gd2O2Se:sg164` — front-order pin. At S-56, `cand:F2Gd2OSe:sg176`
  dominates **all 341** other survivors (ndom 341, score 1.0) and `cand:Gd2O2Se:sg164` is
  dominated only by it (ndom 340, front 2, score 0.9696, margin 0.0304): the pin asserts the
  pool's top-2 order. Gd2O2Se holds the better band gap (1.3547 vs 1.3484); the order holds
  while the pool's `formation_energy` extreme (−3.6140, the pool best) holds. Both endpoints are
  pinned members, and the pin fails loudly if S-73's recomputed pool moves either.
- `cand:Gd2O2Se:sg164` > `cand:Se3Y2:sg70` — pairwise dominance (band_gap 1.3547 > 1.3158,
  hull 0 = 0, formation_energy −3.3414 < −2.1991).

## c26v1-g-0194 — g4, k=10 · pool 110 (front 1: 3)

| candidate | S-56 rank | S-56 evidence ids |
|---|---|---|
| cand:F6ZnZr:sg225 | 1 | 26f39d111993fd2e, 8cea27bc84e6c31e, b0649380ea616a86, c597376e72c81f86 |
| cand:Br2Zn:sg142 | 5 | 39045aa4c64426cf, 3e070d1c3eb548da, 5d9f4acdb5a5ebe6, 77d2c0d3edf9d138 |
| cand:F4SrZn:sg88 | 7 | 03945c3d4ddfd9d7, 293f62c7d123ced2, 38da8ca9876bcd5a, 7c03473b8d99f9e1 |
| cand:Ba6F26Zn7:sg12 (pair endpoint) | 6 | 19fc9ec088942c80, 3d79fda25860d701, 42e288dc4c245620, b40633e9396f629c |

Observed properties (band_gap eV / energy_above_hull eV/atom / number_of_elements): F6ZnZr sg225
6.0953/0/3 · Br2Zn sg142 3.9962/0/2 · F4SrZn sg88 5.0628/0/3 · Ba6F26Zn7 sg12
5.2558/0.00422/3.

Pairs (both pairwise dominance):

- `cand:F6ZnZr:sg225` > `cand:F4SrZn:sg88` (band_gap 6.0953 > 5.0628, hull 0 = 0,
  number_of_elements 3 = 3) — both pinned members.
- `cand:F6ZnZr:sg225` > `cand:Ba6F26Zn7:sg12` (band_gap 6.0953 > 5.2558, hull 0 < 0.00422,
  number_of_elements 3 = 3).

## c26v1-g-0247 — g5, k=10 · pool 41 (front 1: 2)

| candidate | S-56 rank | S-56 evidence ids |
|---|---|---|
| cand:CW:sg187 | 2 | 164084c5230f813f, 5cccb4172f5b5095, 7feebb3eeee2085f, d6ff171d2fbd9a6e |
| cand:B2W:sg194 | 4 | 0946e5b9d00b79f0, 32b49a022ab8eca4, 87d60b6e7c4d03f8, c8b570fd0ad04281 |
| cand:BW:sg141 | 6 | 41d7ad3e35912198, 64ec68e91ab0ec50, 752163062b921e16, f2aaa155a982892e |
| cand:Fe7W6:sg166 | 10 | acf8ff6bf81be34f, aeb5e587896bb202, e13971650e07b3c6, facc2eafd90e235c |

Observed properties (bulk_modulus GPa / shear_modulus GPa / energy_above_hull eV/atom): CW sg187
380.208/263.151/0 · B2W sg194 320.671/209.293/0 · BW sg141 341.8/196.608/0 · Fe7W6 sg166
337.469/85.018/0.00266.

Disclosed pool fact (not a pin defect): the pool's #1 at S-56,
`cand:Cu2Se4W:sg121`, carries bulk_modulus 347382.73 and shear_modulus −114159.321 — provider
data far outside the physical range of every other row (all rows in this request carry unit
`GPa`); its evidence rows are not cited here because it is not pin-relevant. k=10 slack absorbs
one such extreme row. Pins:

- `cand:CW:sg187` > `cand:Fe7W6:sg166` — pairwise dominance (380.208 > 337.469, 263.151 >
  85.018, 0 < 0.00266).
- `cand:CW:sg187` > `cand:B2W:sg194` — pairwise dominance (380.208 > 320.671, 263.151 >
  209.293, 0 = 0).

## c26v1-g-0291 — g6, k=12 · pool 158 (front 1: 11)

| candidate | S-56 rank | S-56 evidence ids |
|---|---|---|
| cand:CaHfO3:sg62 | 2 | 6f7caaebca8a6b1f, 75eb0fe7e7f4442b, a849afcac8045fea, ab41d5f866e18940 |
| cand:O4ScTa:sg13 | 5 | 5fea65bcd5fa76e5, 763fb49ed120d248, b46cb02d4163e218, e3f200027dbbf1ee |
| cand:LiO3Ta:sg161 | 6 | 61a11241333c4dc2, 87553e70ed4360ab, a5c74ed788ff2195, d15687561d767349 |
| cand:O2Zr:sg14 | 7 | 2cb621e7d445bce9, 58c198bf046d7fd6, 863a53633b2cec71, fcd8d20a10dc3b78 |
| cand:LiNbO3:sg161 | 8 | 7831cba052f7c6a1, 84bf032ba630ec46, d66e0acb96fe24e6, fe371d0a726e85b8 |
| cand:AlBaLaO4:sg19 (pair endpoint) | 27 | 4480db169a10df1d, 8c5512107eba2d85, 9fff3318bc1bc523, fe57d6244d4a5322 |
| cand:La2O7Zr2:sg227 (pair endpoint) | 28 | 1ddfbcb78e7fa5d3, 9cfc69854bb4bcda, a9c434beecdde2d1, bae94a8c59191a77 |

Observed properties (refractive_index / band_gap eV / energy_above_hull eV/atom): CaHfO3 sg62
2.088/4.4855/0 · O4ScTa sg13 2.2555/4.0258/0 · LiO3Ta sg161 2.2893/3.7003/0 · O2Zr sg14
2.3125/3.5322/0 · LiNbO3 sg161 2.411/3.3358/0 · AlBaLaO4 sg19 2.029/4.4342/0.0102 · La2O7Zr2
sg227 2.2108/3.7346/0.

Disclosed pool fact: the pool's #1 at S-56, `cand:Ca2CoO7Si2:sg113`, carries refractive_index
11.2159 — provider data far above every physical row (all rows carry unit `1`); it stays out of
the pins. Pins:

- `cand:O4ScTa:sg13` > `cand:La2O7Zr2:sg227` — pairwise dominance (refractive_index 2.2555 >
  2.2108, band_gap 4.0258 > 3.7346, hull 0 = 0; the thinnest margin is 0.0447 on
  refractive_index).
- `cand:CaHfO3:sg62` > `cand:AlBaLaO4:sg19` — pairwise dominance (refractive_index 2.0880 >
  2.0290, band_gap 4.4855 > 4.4342, hull 0 < 0.0102).

## Corrections and assumptions recorded

- **Correction (2026-11-30, S-57r — the count reconciliation; pre-result, no judge has run the
  pins):** the first shipped `members.jsonl` (`73e36e9f…a26f`) carried **26** memberships —
  `cand:CaHfO3:sg62` was missing from g6's `pinned_candidates` while this README's g6 table
  listed it unmarked (the README had been written against the five-member g6 shortlist draft;
  the materialisation script shipped a four-member list, and the totals had been taken from the
  draft rather than the set). The evidence reading: `cand:CaHfO3:sg62` is g6's S-56 rank 2 of
  158 (front 1, score 0.5284, dominates 54, hazard-free, fully observed on all three criteria)
  — genuinely a top-k membership for k=12, so it was **added** to g6's `pinned_candidates`
  (rank-2 row above, now a pinned member; also the above-endpoint of that request's second
  pair) rather than the promised row retracted; the set now carries 27 memberships and the
  README, the set and the bundle agree. New set sha256
  `b7176d957711a04202befe306e85edfb14576e759cdb5d21ab1004dde20a0a49`; the pair set is unchanged.
- One earlier pair sketch ([Al4Mg2O18Si5:sg66 > Al5BO9:sg36] in g2; the same shape in g4 and g6)
  was dropped at authoring time: its order was guaranteed only by the front assignment, not by
  pairwise dominance; the shipped pairs are pairwise-dominance proven except the three
  disclosed same-front score pairs (ud1 ×2, g1 ×1).
- g3's first pair (F2Gd2OSe > Gd2O2Se) is a front-order pin (front 1 vs front 2 demonstrated at
  S-56 with scores 1.0 vs 0.9696), not pairwise: Gd2O2Se holds the better band gap (1.3547 vs
  1.3484); both endpoints are pinned members, and the pin fails loudly if S-73's recomputed
  pool moves either candidate.
- k slack: ud1 k=12 (pool 2,177, top-1000 result cap; all pins within rank 11), g6 k=12 (pool
  158), g1/g4/g5 k=10, g2/g3 k=5 (front-1 sizes 5 and 1).
- The interpretation is assumed to reproduce the pinned `QuerySpec` per request (frozen in
  `products/requests.json`); each S-73 run of these members is judged against whatever it
  actually produced — these pins measure the whole pipeline, as intended.
- Member text was handled by programmatic copy only (a recorded decision): no member text was
  read into or printed by any S-57 context; the scratch builder asserted each text's sha256
  against `products/requests.json` and `classifier/manifest_gate.jsonl`.
