# D4 corpus — `d4_corpus_v1`

This directory holds the **D4 entity-resolution corpus**: the document roster and the
pre-registered material-mention set that D4's arm (the decision record's D4 section, lines
76 and 132-133) measures over. It is eval data only. It is never product input, and the
product's own pass/fail predicate does not depend on it.

**Status today: `partial`.** The set holds **one** qualifying document (the synthetic
seed) and **zero** pre-registered mention labels. D4's arm requires **≥2 documents with
claims, each mention carrying a pre-registered expected cluster**, so the arm is **not
measurable today**. The reason and the measured composition are in the run record's
corpus report. Nothing here fabricates a cluster for a document that does not exist.

## 1. The membership predicate (frozen)

> A mention is in the set iff it is a **material formula or material name in an
> extraction value or an atomic claim** of a **selected paper**.
> — the decision record's D4 section (line 76), the pinned predicate for this enumerable set.

Consequences, stated so a later re-check is a **delta against this record** and cannot
quietly widen or narrow the set:

- **The unit is an extraction value or an atomic claim, not a string in the PDF.** A
  mention that no extractor turned into a value or a claim is not a member.
- **Out of the set:** a formula or material name printed only in a figure, in a table
  cell the extractor did not turn into a value, in a reference title, or in prose the
  extractor did not turn into a value or claim; the paper's own title or abstract unless
  an extraction value or claim cites it.
- **In the set:** every material formula or material name inside an extraction value or
  atomic claim of a selected document. The same material mentioned ten times is **ten
  mentions**, each labelled independently; clustering is over **mentions**, not over
  distinct materials.
- **A document is in the corpus iff it holds ≥1 such mention** — i.e. ≥1 extraction value
  or atomic claim naming a material. A document with `claim_count == 0` and no value
  naming a material is an **excluded** candidate and is recorded as such in
  `documents.json`, not silently dropped.
- **A mention that cannot be attributed to a real-world material** (a phase label, a
  non-stoichiometric solid solution, a composite) is its **own singleton cluster**. It is
  never pooled with another mention merely because both are unresolved.

Every mention in the set must end `resolved`, `unresolved`, or as a flagged
`model_assisted` merge. A silent fourth state fails the arm.

## 2. Documents in the set today — how many, and why

**One document qualifies today.**

| document_id | publication_id | basis | origin | claim_count | value_count | state |
|---|---|---|---|---|---|---|
| `doc_27874433e8272b1a4f9abbb5647f762f` | `pub_7f2fa837687cdd21e86abd5f79b2e560` | `authored_document` | document (synthetic) | 10 | 4 | committed |

**Why only one.** D4's arm needs ≥2 documents that each carry material mentions. The
run's acquisition loop reached its attempt bound with **zero papers acquired** (`8/8`
attempts, `stop_reason: max_attempts`; 3 policy refusals, 4 abstract-only, 1 fetch
fault — `evidence/loop/stop_record.md`, `decisions/S78_loop_reading.md`). No real paper
was acquired through C-09 and no extraction output exists for one. The only document with
claims is the synthetic seed, authored in this run. The full measured roster — including
the three excluded publications the shared store also holds, with their reasons — is
`documents.json`.

**The honest strength.** With **zero** real papers, this is **below even a mechanism
demonstration**. The row's two honest-strength labels are "mechanism demonstration"
(seed + one real paper) and "real-literature" (≥2 real papers); today it is neither.

## 3. `doc_<32>` ids name a PDF outside the repository

A `doc_<32>` id is `"doc_"` + the first 32 lowercase hex characters of the PDF's SHA-256
(`evidence/seed/seed_provenance.json`, `document_id_rule`). The PDF it names is held
**under `artifacts/`, which is git-ignored** — not in the repository. So a tracked file
in this directory can legitimately carry a `doc_<32>` whose PDF does not ship here:
`documents.json` records the `pdf_sha256` and the `pdf_location` under `artifacts/`, and
`pdf_in_repository` is `false`. A reader can verify the id from the SHA-256 alone; the
bytes live with the run's evidence, not with this set. (This is consult item 19 in
the design phase's round-3 consult notes.)

## 4. Why there are no pre-registered clusters today

`mentions.json` carries **zero** label rows. Two reasons, either sufficient:

1. **One document cannot measure cross-paper resolution.** D4 is "the same real-world
   thing **across papers**." Pairwise precision/recall over a single document has no
   cross-document pairs to score; a ratio computed over it would have a misleading
   denominator, not a measurement.
2. **The seed has already been through the resolver.** Its run (`bc7fe64619791d36`,
   `pub_7f2fa837…`) ran the full lane with the `resolve` stage `ok`. Authoring expected
   clusters for the seed **now** would be labelling **after** resolver output was
   produced — the exact anti-pattern D4 forbids (the design phase's round-1 proposal,
   line 426, A-5: "a precision/recall number whose expected clusters were authored after
   the run"). The
   seed's clusters are therefore deliberately **not** pre-registered.

`mentions.json` therefore ships with `status: "partial"` and an empty `mentions` array,
under the same freeze discipline S13's set used (`entity_eval/preregistration.md`: label
with the resolver disabled, freeze by hash, *then* run).

## 5. The per-mention attribution the product schema does not carry

The product's eval schema (`martes/src/martes/eval/sets.py`, `eval/runner.py`) defines
`Member` and `MemberRecord` with **no publication or document field** — a `MemberRecord`
carries `member_id`, category, template, subtag, refusal id, run id and result only
(`eval/runner.py:73-105`). A D4 mention must be attributable to the document it came
from, and the schema cannot hold that. **So the attribution lives here**, in this set's
`document_id` field on each mention row; the product's `Member`/`MemberRecord` are not
changed to carry it. A consumer that needs per-mention attribution reads it from
`mentions.json`, not from a `MemberRecord`.

## 6. Rules this set inherits

- **No member text.** Every record here names a mention by identifiers, counts and
  hashes only; the mention row has **no text field** (`mentions.schema.json` sets
  `additionalProperties: false`). This is `martes/evals/README.md`'s rule and a recorded
  decision.
- **No provider result.** No value in this set is built from, or judged against, a search
  or resolver response (M2 provider exclusion, `martes/evals/README.md`).
- **Data, not a prompt asset.** This set moves no prompt, registry or model. It is eval
  data, and nothing under `martes/src/martes/prompts/` references it.

## 7. Files

| file | purpose |
|---|---|
| `README.md` | this file: predicate, document count, `doc_<32>` rule, partial state |
| `documents.json` | the measured corpus roster: qualifying documents and excluded candidates, with reasons |
| `mentions.json` | the pre-registered label set: `status: partial`, currently zero rows |
| `documents.schema.json` | JSON Schema (`martes.eval.d4_corpus.documents/1`) |
| `mentions.schema.json` | JSON Schema (`martes.eval.d4_corpus.mentions/1`); no text field |

## 8. What makes this measurable

One of these, in this order of value:

1. **Acquire one real paper through C-09** (DOI verified, OA record present, CC BY) and
   run the extraction pre-pass with the resolver disabled → the set holds seed + one real
   paper → **mechanism demonstration**, not real-literature.
2. **Acquire a second real paper** the same way → ≥2 real papers → **real-literature**.
3. Only if no real paper can be acquired in this run: a **second synthetic document** with
   its own declared materials, labelled under the same pre-registration → mechanism
   demonstration over synthetic text, disclosed as such.

In every case the labels are authored **before** the resolver is run over those
documents, frozen by hash, and only then measured. A label set edited after the resolver
output was seen measures nothing.

## 9. Freeze and versioning

`d4_corpus_v1` is frozen when a later run adds a second qualifying document and its
pre-registered labels. Changes that leave the predicate intact extend `d4_corpus_v1`;
a change to the predicate or the metric definitions starts `d4_corpus_v2`. The predicate
above is the record a delta is taken against; it is pinned by the decision record's D4
section and is not reinterpreted here.
