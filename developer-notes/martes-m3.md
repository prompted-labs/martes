# martes M3: the seed document and the acquisition loop (maintainer note)

Date: 2026-12-09 (UTC). Status: **the seed and the loop, as measured by this run.** This note
claims nothing the run did not do: the seed ran end to end, **no real paper was acquired**, and
**the D4 corpus was not measured**. Where a number is inferred rather than read back from an
artifact, it says so.

Run record: the M3 run record (not in version control; evidence only). Every claim below cites the
file it came from. The run tree is not in version control, so a clone of the repository will not
contain it.

The companion note for the operator surface is the root `README.md` and `martes/README.md`; the
architecture note is `developer-notes/design_note.md`, whose M3 claims this note corrects.

## Context

The documentation step of the M3 run wrote this note, an index entry, the design note's
corrections, and its own record under the run tree. It changed no product file and wrote nothing
under `martes/evals/`.

The run had three limbs. One is a **synthetic seed document** admitted through the product's
document lane and pushed through the paper-to-graph pipeline. One is an **acquisition loop** that
pointed the product's acquisition lane at real DOIs. One is the **D4 comparison corpus**, the
entity-resolution arm of the eval suite. They did not all land the same way, and the difference is
the substance of this note.

---

## 1. What the run did, and did not do

| limb | verdict | the fact |
|---|---|---|
| **Seed end to end** | **MET** | Attempt 4 of the seed run: run `bc7fe64619791d36`, exit **0**, publication `pub_7f2fa837687cdd21e86abd5f79b2e560` **committed**, `claim_count 10`, `point_count 11`, spend **$0.185255**. The acceptance record and the seed reading (**PASS-WITH-FINDINGS**) are in the run tree. |
| **One real paper end to end** | **UNMET** | The loop ran **8 of 8** attempts (`stop_reason max_attempts`): **3 policy refusals, 4 `abstract_only`, 1 fetch fault (HTTP 405)**. **No paper was acquired**; no `%PDF-`-verified CAS object exists for any discovered DOI; **no paid call was made on a real paper**. The stop record and the loop reading are in the run tree. |
| **D4 corpus ≥ 2 documents** | **UNMET** | **One** document carries claims (the seed). `martes/evals/d4_corpus_v1/` ships **`partial`**: its membership predicate is written, its pre-registered mention count is **0**, and its precision/recall/unresolved-count are **`null`** (denominator 0), not `0.0` and not `1.0`. The corpus report is in the run tree. |
| **Every attempt on the record** | **MET, with record defects** | 8 `attempt_start` + 8 `attempt_end` rows (17 with the correction row), no candidate substituted, no refusal recorded as a success. The record carries six measured fidelity defects (§11). |
| **Nothing fabricated** | **MET as to DOI / OA / verifier / resolver / citation; not clean as to one identifier** | The `att-3` row carried a `run_id` of `"PLACEHOLDER"`, a run id the product never issued, and a correction row at 18:30Z carries the real `16d1c85494b14c9f`. See §11. |

**What may not be said** (from the disclosure pack §10): that the
product acquires literature; that a real paper was processed; that D4 was measured; that the loop
satisfied its limb; that spend figures are provider invoices; that the corpus enforces itself.

---

## 2. The D2 outcome, with counts

D2 is the DoD bullet that a paper becomes canonical markdown with crops and transcription. The
design asked this note for a "D2 zero-crop disclosure" on the premise that the seed's
caption would enumerate no panels. **That premise no longer holds.** The seed was re-authored and
its figure now yields one parent crop, so this section carries the **actual measured outcome**
instead, which the step's criterion allows in preference to the pre-freeze finding.

### 2.1 The parse and the markdown

| fact | value | source |
|---|---|---|
| pages | **12** | corrected parse sidecar `2a6edff4…` (`page_count`) |
| page classes | pages 1 to 11 `digital`; **page 12 `scanned`** (`reason_code: scanned_page`) | same sidecar, `pages[]` |
| markdown sentences | **597** | sidecar `sentence_count`; parser log `sentences=597` |
| parse spans | **597** (span count equals sentence count) | sidecar `span_count`; `seed_provenance.json` |
| paragraphs / tables / references | **61 / 3 / 10** | `seed_provenance.json` `measured_counts` |
| source sentences / words | **380 / 4,575** | same |
| markdown body sha256 | `cc26269b…` | sidecar `markdown_sha256`; CAS object |

### 2.2 The crop

**One crop, and it is a `figure_parent`.** The `crops` table holds **1 `figure_parent`, 0
`panel_child`**; `publications.crop_count = 1`. The crop is page **4**, its image CAS blob
`3bcd6f02…` (3,826 B, verified), crop id `crp_ddc8a7020b976371dac64409dc74bba4`. The caption is
**non-enumerating**: it binds to the figure region rather than naming panels, so the panel-child limb
is **unexercised by construction**, not by accident. The seed reading §2, §3.4 says the same.

Note the two different crop counts a reader will meet: the parser log line says `crops=2` and the
store holds one crop row. The `publications.crop_count` is the store's number and is the one to
quote.

### 2.3 The transcription

Page 12 is the image-only page. It was transcribed by **one** vision chat:
`prompt_id = martes.prompt.transcription`, `role = ingestion`, status `ok`, **3,631 input / 197
output tokens**, **$0.003828**, stage `transcribe = ok`, and **no retry** hit that stage. The
corrected sidecar records `transcription_applied = [12]`.

### 2.4 The numeric-token match rate, inferred and not quotable

The plan's criterion is a numeric-token match rate **≥ 0.98**. The product computes it in memory
(`markdown/stage.py:156`, `reconcile(...)`) and persists **only the `disputed` boolean**; the
`matched` / `total` / `rate` triple is never written (`FU-M3-74`).

The rate is therefore **determined but not quotable**, and the note says so rather than quoting a
number it cannot read back:

- page 12's text layer carries **four** truth numbers, so `total = 4 > 0` and the
  `rate=None` / `numeric_text_layer_absent` branch is excluded;
- `transcribe = ok` and there are **zero `disputed` review rows**, so `matched = 4`. A 3-of-4 match
  would have scored `0.75 < 0.98` and disputed;
- hence **rate = 4/4 = 1.0 ≥ 0.98**, by sound inference, **not** by reading it from an artifact.

The same defect means a numberless scanned page would pass with no numeric check and no recorded
signal (`rate=None` fails open). It does not fire on this seed.

### 2.5 The review rows: 11, and 3 of them are a known false contradiction

`review_rows_written_count` sums to **11**, and the `review` table holds 11 rows for this
publication:

| reason_code | count | note |
|---|---:|---|
| `contradicted_claim` | 3 | **subject to `FU-M3-72`**, see below |
| `unverifiable_claim` | 4 | |
| `value_not_in_sentence` | 2 | |
| `surface_form_unmatched` | 1 | |
| `entity_unreviewed` | 1 | |

**`FU-M3-72` (open).** `verify_claim` fires the value limb `contradicted` when the cited sentence
carries *any* numeric token but not the claim's value (`claims/verification.py:108-111`), so a bare
material cell in a table yields a false contradiction. **Three of this run's rows are that defect,
not source contradictions.** They were written by the product pipeline. A reader of the review
table who does not know this will read the seed as contradicting its own numbers; it does not.

### 2.6 The extraction counters

| counter | value |
|---|---|
| `provenance_drop_count` | **3**: `surface_form_unmatched` 1, `value_not_in_sentence` 2 |
| `review_rows_written_count` | **11** (above) |
| `claimify_atomic_count` | **18** |
| `cas_put_count` | `crop` 2, `markdown` 2 |
| `publish_committed_count` | 1 |
| `publish_abandoned_count` | 1 (the attempt-3 publication swept on the full re-run) |
| `span_attributes_dropped_at_source_count` | **25** (see §4) |

**The claimed count is not quotable from this run.** The counter registry declares a
`claimed_items` counter (`obs/counters.py:648`) and **no product code increments it**; only a test
fixture does. The run's `counters_delta` carries no `claimed_items` key at all. A note that quoted a
"claimed" number for this run would be quoting a counter the run never moved.

### 2.7 The spend is a nominal rate

The run's **$0.185255** (cumulative **$2.369850** of a 100.0 cap) is computed at
`DEFAULT_PRICE = Price(1.0, 1.0)`, **$1.00 per million input tokens and $1.00 per million output
tokens**, because **no site price-table entry exists** for `glm-5.3-flash:cloud`. It is **list
price, not billed price and not an invoice** (`FU-M3-75`, open). The vision call's $0.003828 is the
same convention (3,631 + 197 tokens = $0.003828 exactly).

---

## 3. `digest_source`, and what actually discriminates a document

`digest_source` is `Literal["oa_location", "operator_local"]`
(`contracts/inbox_job.py:47`; the SQL column's CHECK is the same pair,
`state/inbox_schema.py:156`). **It does not discriminate a document from a DOI paper.** A
DOI-lane row whose copy was supplied locally by the operator is also `operator_local`; the seed's
own row is `operator_local` with `doi` NULL.

**The discriminator is the origin, not the source.** The document marker is `document_origin`
(`'document'`) together with `document_id`, and the store makes the pair inseparable:

- `CHECK ((doi IS NOT NULL) <> (document_id IS NOT NULL))`: a row has a DOI or a document id, never
  both (`state/inbox_schema.py:172`);
- `CHECK ((document_origin IS 'document') IS (document_id IS NOT NULL))`: the NULL-safe origin
  consistency check (`:177`); a `=`-encoded check cannot pass it instead;
- a document row nulls every DOI-only field (`:184`);
- `CHECK (document_origin IS NULL OR digest_source = 'operator_local')`: **the one place
  `digest_source` appears in an origin rule**, because a document row's bytes are operator-supplied
  (`:194`).

So the correct gloss is: **`digest_source` says where the bytes came from; `document_origin` says
what the document is.** A document-origin row is always `operator_local`, but an `operator_local`
row is not necessarily a document.

---

## 4. The surface × layer spelling map

The same fact is spelled seven ways across the product. A maintainer looking for one of them in
the wrong place will conclude the feature is missing. The map, with the measured anchor for each:

| # | surface | the spelling | anchor |
|---|---|---|---|
| 1 | the **contract** field (the nested object) | `document_origin`, a `DocumentOrigin \| None` on the inbox job | `contracts/inbox_job.py:140`; the class at `:106` |
| 2 | the **inbox column** | `document_origin`, a TEXT column holding `'document'` | `state/inbox_schema.py:140` |
| 3 | the **publication column** | `publication_origin`, a TEXT column holding `'document'` | `state/publication_schema.py:117` |
| 4 | the **graph** | `martes:publicationOrigin` (camelCase in the IRI), with `documentId` and `documentStatement` | `graph/expand.py:110,117-118`; `graph/ontology.py:74`; `graph/shapes.ttl:30` (SHACL: `minCount 1`, `sh:in ("doi" "document")`) |
| 5 | the **vector payload** | `publication_origin`, `Literal["doi", "document"]`, with `document_id` and a null `doi` | `contracts/vector_point.py:72-74` |
| 6 | the **CLI flag** | `--document-manifest` (with `--pdf` and `--document-authored-by`) | `cli/ingest.py:89-90` |
| 7 | the **CLI record** | `origin: "document"`, a plain word and not a column name | `cli/ingest.py:96` (`_DOCUMENT_ORIGIN`), written by `_document_summary` at `:365-382` |

Two more places carry the marker and are worth naming because they are *not* in the table above:
the claim contract carries `doi: Doi | None` **and** `document_id: DocumentId | None`
(`contracts/claim_set.py:69-70`), and the run result carries
`DocumentDisposition(document_id, state="document_admitted")` under `coverage.documents[]`
(`contracts/result_v2.py:65,98`).

**Note the asymmetry between rows 2 and 3.** The inbox column is `document_origin`; the publication
column is `publication_origin`. The design record's basis map names `document_origin` in its
"publication row" cell. That is the map's shorthand, and the tree spells it `publication_origin`
(against `state/publication_schema.py:117`).

### 4.1 Where the seed is distinguishable, and where it is not

| layer | distinguishable? | the marker |
|---|---|---|
| inbox (`inbox_job`) | **yes** | `document_origin='document'` + `document_id` / `document_statement` / `document_authored_by`; DOI-only columns NULL; the exactly-one-origin CHECK |
| publication (`publications`) | **yes** | `publication_origin='document'` + `document_id` / `document_statement` / `document_authored_by`; `doi` NULL |
| graph (JSON-LD / SHACL) | **yes** | `publicationOrigin` / `documentId` / `documentStatement`; **0 `doi` tokens**; the expander refuses both-and-neither |
| claim (`claim_set`) | **yes** | `doi` NULL, `document_id` set; `provenance_resolves` fails closed to `provenance_unresolved` |
| vector payload (`vector_point`) | **yes** | `publication_origin="document"`, `document_id`, `doi=None`; `_consistent` refuses a doi-origin point with a null doi |
| result (`result_v2` / `result.json`) | **yes** | `coverage.documents[].state="document_admitted"`, `sources[].provider="synthetic_document"`, `pending_dois=[]` |
| CLI record | **yes** | `origin:"document"`, `document_id`, `pdf_sha256` |
| **log / span** | **NO, by design and disclosed** | the export allowlist admits no `publication_origin`, `document_id`, `publication_id` or `doi` attribute; **25** attributes were dropped at the source (`span_attributes_dropped_at_source_count`) |

**`FU-M3-76` (open).** The observability layer **cannot distinguish the seed** from a DOI-origin
publication. No exported span and no redacted log line can tell the two apart. This is a designed
limitation, disclosed because the plan requires it to be *stated*; it is not a distinguishability
requirement among the seven product layers.

**One nuance on the result row.** `sources[].provider = "synthetic_document"` is admitted because
`SourceRef.provider` is an `Identifier`, a registry-style pattern that admits the token
(`contracts/_types.py:21`). The `SourceRef` docstring settles the `/1`-versus-`/2` question itself:
the shared class carries the wording, and **each result contract decides which providers its own
`sources` admits**: `martes.result/1` names public databases only, and `martes.result/2`
additionally admits the `synthetic_document` origin a document run names
(`contracts/result.py:31-36`). So the token is admitted by the **type** and restricted by the
**contract**; per-contract validation is an earlier step's subject.

---

## 5. The CAS row: kind and taint only

The content store holds bytes and two facts about them. `ContentStore.put` takes
`content: object`, `kind: str`, `tainted: bool` (`martes/src/martes/evidence/cas.py:93`) and
returns a digest. **It holds no origin, no provenance and no document identity.** The store is
keyed by the SHA-256 of the bytes under `<data dir>/cas/<first two hex>/<hex>`.

**Provenance is read from the rows, never from the store.** The `crops` table, the `publications`
table and the sidecar carry the origin; the CAS object carries bytes.

`CAS_KINDS` (`evidence/cas.py:39`) holds **nine** kinds:

```
pdf, render, crop, markdown, llm_text, parse, visuals, jsonld, shacl
```

**`FU-M3-58` (open; the remove-or-justify decision is the run lead's at closure).** The kind
**`"render"` is dead**: with the page renderer and the `renders/` directory dropped in a later
design round, **no production path writes it**. Its only exerciser is
`tests/unit/evidence/test_evidence_cas.py:47`, and `markdown/stage.py:254` mentions it only in a
docstring. A CAS kind is a write surface, so an unexercised member is a latent invitation.
Removing it is not free: it changes `CAS_KINDS`, `CasKind` and two test lines for no DoD gain, so
this note records the current state and the run lead decides.

---

## 6. The seed path

### 6.1 The seed's files, and where each one sits

The seed lives under the run's evidence directory, in a `seed/` folder there. **The paths inside
the sidecar are relative to that directory and do not resolve from the repository root**. That is
the correction this note was required to make.

| file | file name | sha256 | bytes |
|---|---|---|---|
| generator | `make_seed_paper.py` | `0f5d08c3…` | n/a |
| provenance sidecar | `seed_provenance.json` | `0d88c0b2…` | 1,535 |
| the PDF | `martes_seed_paper.pdf` | `27874433…` | 160,375 |
| **origin manifest** | `document_origin.json` | `7d048c09…` | 382 |
| provenance generator | `make_provenance.py` | `421732f8…` | n/a |

**The relative-path correction, stated exactly.** The sidecar's `pdf.path` is
`"evidence/seed/martes_seed_paper.pdf"` and its `generator.path` is
`"evidence/seed/make_seed_paper.py"`, **relative to the run's evidence directory**, not to the
repository root, where no such directory exists. The design record words the requirement as the
sidecar's path being "corrected to the full run-relative path", and the sidecar as shipped still
carries the short form. **The manifest is a different file and carries no path at all**. Its key
set is exactly six and has no `pdf.path`, so no reader of the manifest can be led to open a file by
it. Nothing in the product dereferences `pdf.path`.

### 6.2 The manifest, and its six keys

```json
{
  "schema": "martes.document-origin/1",
  "kind": "synthetic",
  "document_id": "doc_27874433e8272b1a4f9abbb5647f762f",
  "pdf_sha256": "27874433e8272b1a4f9abbb5647f762f17bb53b785970797e80420e86a836dfd",
  "title_sha256": "51a50b5e…a1a7",
  "abstract_sha256": "002a0baf…a407"
}
```

The set is **closed**: `_validate_origin_manifest` refuses any key set that is not exactly these
six (`orchestrate/ingest.py:1021-1022`, `:1713-1724`), and refuses any other `schema` string or any
`kind` other than `"synthetic"` with `document_origin_manifest_invalid`. The file is capped at
**64 KiB** before it is read.

`document_id` is **derived, not chosen**: `"doc_"` plus the first 32 lowercase hex characters of
the PDF's SHA-256 (`document_id_for_sha256`, `contracts/inbox_job.py:65`). It is not a paper's DOI
and it is not a handle in any registry. The seed's own `document_id` **became** the design's
`doc_<32>` in an earlier step.

### 6.3 The three digest families, one field name and three conventions

This is the single most confusing thing in the seed's file set, so it is worth a table:

| field | convention | seed value | equal to the parse sidecar's? |
|---|---|---|---|
| `pdf_sha256` | sha256 of the PDF's **bytes** | `27874433…` | n/a |
| manifest `title_sha256` / `abstract_sha256` | `canonical_digest`, sha256 of the **canonical token multiset** (`contracts/_canonical.py`: NFC, casefold, markup and punctuation stripped, tokens sorted, duplicates kept) | `51a50b5e…` / `002a0baf…` | **No, and deliberately so** (`F56`) |
| parse sidecar `title_sha256` / `abstract_sha256` | `sha256(normalise(text))`, the persisted `martes.parse/1` meaning | `c2b6072c…` / `59d5f71e…` | n/a |

**The manifest's two text digests are deliberately *not* the sidecar's pair** (`F56`,
the manifest record §3). The manifest's pair is the *canonical* pair, computed from
the authored text and cross-checked against the PDF's page-1 title and abstract at admission; the
sidecar's pair is a different, non-canonical digest with its own meaning. A maintainer comparing
the two files and finding different values for the same field name is looking at two conventions,
not at a drift.

### 6.4 What "pre-registered" can mean here

The evidence tree is not in version control (`.gitignore:5`), so **the manifest is not in version
control and cannot be committed before the run**. The pre-registration property that does hold is
**temporal ordering plus the run-record sha256**: the manifest's sha256 `7d048c09…` is recorded in
the run record, and the manifest was re-derived over the *new* PDF with its four values re-proved
from the generator's source and from the PDF's own parse side, and with negative controls that
redden on a single changed nibble. It is **not** a commit, and no record in this run calls it one.

### 6.5 The route the seed took, end to end

1. The PDF was regenerated (the seed was re-authored so that each claim-bearing sentence names
   its material by a bare composition formula in subject position) and `pdf_sha256`,
   `document_id` and the sidecar were re-pinned.
2. The origin manifest was re-derived over the new PDF.
3. The document lane admitted the file: `martes ingest --pdf <pdf> --document-manifest <manifest>
   --document-authored-by <name>` wrote **one** inbox row with `digest_source='operator_local'`,
   `doi` NULL and `document_origin` set. **The lane needs no provider credential and makes no
   network call.**
4. The paid leg was run by a **harness under the run's evidence directory**, not by a shipped
   command: run `bc7fe64619791d36`, 11 of 11 stages `ok`, publication committed.

---

## 7. The loop: where it is, what bounds it, where its ledger lives

The acquisition loop is **run-side, not a product command**. It is a set of run-side scripts
under the run's evidence directory:

| script | what it is |
|---|---|
| `discover.py` | the Crossref-only discovery step |
| `acquire_doi.py` | one acquisition attempt against one DOI |
| `run_paid_leg.py` | the paid-leg instrument (the one that ran the seed) |
| `LEDGER_STANDARD.md` | the ledger's own standard: the fields, the reasons, the bounds |

The product side of an attempt *is* shipped (`martes ingest --doi <doi>`); the loop that drives it
across many DOIs is not.

### 7.1 The bound is prose-only and must not be called a control

`LEDGER_STANDARD.md` §10 states the enforcement split, and this note reproduces it because the
distinction is easy to get wrong:

| bound | enforcement |
|---|---|
| `cap_per_run = 100.0` per paid run | **CODE-ENFORCED**: the metered dispatch sites call `SpendMeter.check()` under `_metered_call`, which raises `SpendCapReached` and **exits 7** before the dispatch; the run row closes `failed`/7. The check-site set is exactly the billing-site set: `chat` and `embed`, never `classify`. It bounds **one** paid run. |
| `max_attempts = 8` | **prose-only**: run-side discipline and the plan's `CP-RUN`. No module reads it. |
| `max_paid_runs = 4` | **prose-only** |
| `wall_clock_envelope_seconds = 14400` | **prose-only** |
| `expected_cadence_seconds = 3600` and the stall rule | **prose-only** |
| the loop's **cumulative** spend bound | **prose-only**: the product cannot surface cumulative loop spend, because the counter registry is closed |
| the per-attempt engine-lock wait | **unbounded** |

The standard says it in one line: **"It must not be described as a control."** Any record that
calls the loop bound enforced, or the cumulative spend bounded, is wrong. This run reached
`max_attempts` (8 of 8) at **zero** paid runs and **$0.00** of loop spend; the run-cumulative
`$2.369850` is the seed's own spend and was unaffected by the loop.

The `stop_reason` set is **closed at eight values, and there is no ninth**:
`satisfied | max_attempts | max_paid_runs | wall_clock | user_stop | config_defect |
pipeline_dependency_fault | product_defect`. A cadence stall is recorded as `wall_clock`, with the
stall named in the row's `outcome` text.

### 7.2 The ledger is not in the repository

The evidence tree is not in version control, so **the loop's ledger is not in the repository** and
never was. Its tamper-evidence is the **sha256 chain the rows carry**: the discovery artifact's
sha256 on every row, and the product document's sha256 on every paid row, not git. The ledger is
neither exported (the export allowlist is closed with `default_action: drop`) nor a span nor a log
record.

### 7.3 The loop ledger's run-row vocabulary

The ledger carries a `run_row_state` field whose vocabulary is **not** the product's
`runs.status`. The product's `RunStatus` is
`Literal["running", "complete", "partial", "refused", "failed"]`; the ledger's `run_row_state` is
pinned to **`{complete, failed, running, absent}`**, where `absent` means the run row was not found
at all. Two vocabularies, two meanings, one field name in two places.

---

## 8. The prompt gloss, where the truth actually lives

The pinned claim-set prompt asset is **`martes.prompt.claim_set`, version `0.3.0`, sha256
`5498cf3c…`** (`martes/src/martes/prompts/index.json:96-99`; the pin moved from `0.2.0` /
`c7aa910f…`).

**That asset is known-imprecise, and it cannot carry its own correction.** Its prose still says
"the paper's DOI" (`martes/src/martes/prompts/claim_set.md:13`) and "copy them exactly from the
input" (`:31`), while `document_id` is now in the field list (`:25`) with a do-not-invent bullet
(`:32`). For a document-origin publication the DOI is **null**, and the prompt's prose does not say
so.

**The true gloss is here.** `martes/src/martes/claims/documents.py:92-102`, the
`decomposition_document` docstring:

> `doi` is null for a document-origin publication; the `doi` key stays present so the input shape
> a prompt documents does not change with the paper's origin.

A maintainer who needs to know what the prompt's fields mean for a document-origin run should
read that docstring and this note, **not** the prompt asset. The prompt asset was not edited by
this step; editing it belongs to the prompt work, and the asset is deliberately version-pinned.

---

## 9. The manifest versioning story: which is normative for what

There are **two** versioning stories for one artifact, and the design closed them by splitting
them:

- **The manifest's `schema` string versions the FILE.** `"martes.document-origin/1"` versions the
  manifest's own shape: the closed six-key set, `kind: "synthetic"`, the three digest shapes, the
  `doc_<32>` id shape. It is **enforced by the product**: `_validate_origin_manifest` refuses any
  other schema string with `document_origin_manifest_invalid`. A `/2` manifest is not a variant of
  `/1`; it is a refusal.
- **The `DocumentOrigin` contract versions the RUNTIME OBJECT.** `contracts/inbox_job.py:106` is
  the four-field contract (`kind`, `document_id`, `statement`, `authored_by`) the inbox row
  carries. **It is unregistered**: it appears in neither `CONTRACTS` nor `RECORD_CONTRACTS`
  (`contracts/__init__.py:67,88`) and is not re-exported from the package. It is a nested
  object, not a persisted record with a `contract_id`.

**Neither versions the other, and the note is where the split is stated.** A reader who assumes
the contract's registration state governs the file's schema, or the reverse, will mis-read both.

---

## 10. The authorship disclosure

**The seed is self-authored, and the document lane adds no content control.**

- The document's own provenance artifact records: *"Synthetic document authored for pipeline
  validation - not a published work, not peer reviewed, no DOI."* It is **not** a published work,
  it has **never been peer reviewed**, and it describes **no real sample**. Every number in it is
  authored for it.
- **Authorship is an operator attestation, never verified.** The `--document-authored-by` flag is
  a self-declared identifier; the contract requires it to be non-empty after stripping and no
  longer than 128 characters (`DocumentOrigin._authored_by_is_named`), and nothing checks that the
  named person wrote it. The gate's allow basis for a document row is
  `DOCUMENT_ALLOW_BASIS = "authored_document"` and its pinned wording is *"operator attested
  authorship of the supplied document — not verified"* (`martes/src/martes/llm/oa_gate.py:72-78`).
  **No record produced here says authorship was verified.**
- **The flag's pairing rules** (settled in an earlier step): `--document-authored-by` is **required**
  together with `--document-manifest`; **alone** it refuses `document_authored_by_not_applicable`;
  **absent or empty** alongside the manifest it refuses `argument_missing`; an **empty attestation
  that reaches admission** refuses `document_authorship_invalid`.
- **The document lane adds no content control.** It changes *where a document's identity comes
  from*, not *what may be sent to a model*. The gate still governs egress; the document lane's
  own refusals are about the **admission** (manifest shape, id mismatch, DOI-shaped text, title
  or abstract mismatch), not about the document's content being true.
- The seed's **own** disclosure is at the top of its text layer: the document states that it
  carries no DOI and no DOI-shaped identifier, and that all its numbers are authored for it.

**What this means for the run's claims.** The seed proves the *pipeline*; it proves nothing about
real literature. The disclosure pack carries this forward as item 6 of §3.

---

## 11. What `ingest` does not promise: no rendered report, no CSV

**`martes ingest` writes no rendered report.** The triage path writes
`<data_dir>/reports/<run_id>/report.<html|md|txt>`; the ingest path writes **no report at all**.
The document lane writes **no `result.json`** either. `write_result` is defined at
`cli/ingest.py:310` and called from exactly one place, `:334`, inside `_ingest`; the document lane's
`_document()` (`:385`) emits only the summary record with `origin: "document"`. The `result.json`
that exists for the seed run was written by the **run harness**, not by the product's document
lane.

**There is no CSV.** The only `csv` hit in the whole product tree is a file-extension list in
`martes/tests/scans/code/product_scans.py:41`. No command in this product writes a CSV.

**No shipped command runs the paper-to-graph pipeline.** The pipeline was exercised by a harness
under the run's evidence directory (`run_paid_leg.py`). `martes ingest --doi` still stops at the
inbox job, and `martes ingest --pdf --document-manifest --document-authored-by` stops at the
admission row.

**The loop's record carries six measured fidelity defects** (`FU-M3-78`, open; the loop reading
§1, §6). They are corrected on the record but they belong to the instrument, not to the product,
and two of them contradict the stop record's own summary:

1. `att-3` carried `"run_id": "PLACEHOLDER"`, **a run id the product never issued**, while the
   product did issue `16d1c85494b14c9f`. A correction row at 18:30Z carries the real value.
   This is why "nothing fabricated" is met **as to DOI / OA / verifier / resolver / citation** but
   **not clean** as to an identifier.
2. **All eight** `attempt_start` rows are **backfilled**, not heartbeats written before dispatch;
   only `att-1` discloses the backfill on its row. (The stop record says "one backfilled start".)
3. **22 of the 30 unique discovered DOIs were never attempted and carry no record**, a
   candidate-selection record gap. The standard's own reconciliation `attempts_used = |candidates| −
   |excluded_attempted|` does **not** hold: `8 ≠ 30 − 0`.
4. **Four discovery artifacts** (`discovery_2/3/5/6`) appear in **no** row, so their sha256 appears
   nowhere in the ledger. (The stop record says "every discovery artifact hashed".)
5. The `## Rows` block is **reverse-chronological**, against the standard's "in write order"; the
   terminal row is first, not last.
6. `att-6`'s per-attempt support artifact shows `run_row: null` while the database holds the row;
   the ledger is right and the capture is incomplete; and the discovery `--attempted-file` was the
   **pre-loop shortlist**, not the loop's live attempt set.

The run lead corrected the summary in the loop reading §6. **This note carries the corrected
form.**

---

## 12. The D4 basis map

### 12.1 Which table is normative, and the citation slip

**The normative surface × layer × basis map is the design record's disposition table.** A later
design section is a different thing, **seed provenance**, and a later cross-reference carries the
disposition forward ("D1 to D8 stand as dispositioned in round 5 §8"). **The plan's
documentation-step row cites the seed-provenance section for the basis map; that pointer is
slipped**, and this note cites the table's real home and says so rather than silently using the
slipped pointer.

### 12.2 The map, as reconciled against the tree

| layer | carrier | basis when a document | basis when a DOI paper |
|---|---|---|---|
| inbox row | `document_origin` (nested) | `authored_document` (attestation, live) | `oa_record` (Crossref/OpenAlex) or `operator_attestation` |
| gate allow | `DOCUMENT_ALLOW_BASIS` / `ALLOW_BASIS` | `authored_document` | `oa_record` or `operator_attestation` |
| publication row | the origin column (§4, row 3) | `authored_document` | `doi` |
| graph | `martes:publicationOrigin` | `"document"` | `"doi"` |
| claim | `document_id` | `authored_document` | `doi` |
| vector point | `publication_origin` + `document_id` | `"document"` | `"doi"` |
| run result | `coverage.documents[]` | `document_admitted` | n/a |
| developer note | the seed's story | `authored_document` | n/a |

### 12.3 Where the basis lives in the tree, and where it does not

**The basis is a design-level attribution.** In the shipped product it appears in exactly two
named constants, `ALLOW_BASIS = "operator_attestation"` and
`DOCUMENT_ALLOW_BASIS = "authored_document"` (`martes/src/martes/llm/oa_gate.py:64,72`), plus
the origin markers of §4. **There is no product column named `basis`.** The D4 corpus's own
`documents.json` carries a `basis` column because it is an authored roster, not a read-back from a
product column.

### 12.4 The reconciliation with the corpus roster

The corpus report §10 records the hand-off: **`documents.json` is the D4 basis roster this note
reconciles against.** Its measured roster is one qualifying document and three excluded ones:

| publication | origin | state | claims | in the corpus? |
|---|---|---|---:|---|
| `pub_7f2fa837…` (`doc_27874433…`) | document (the seed) | committed | **10** | **yes** |
| `pub_1882808b…` (`doc_b0b113…`) | document (superseded draft) | abandoned | 0 | no, an abandoned same-content draft |
| `pub_86ae7170…` | doi | committed | 0 | no, 0 mentions; an earlier M3 run |
| `pub_5522422a…` | doi | abandoned | 0 | no, 0 mentions; an earlier M3 run |

The seed's row carries basis **`authored_document`**. **There is no `oa_record` row**, because no
real paper was acquired, so the map's DOI-paper column is **unpopulated in this run**, and
this note does not fill it in.

**Why D4 is not measurable, in the note's own terms.** The arm needs **≥ 2 documents that each
carry a pre-registered expected cluster**. The run holds **one** document with claims. Two further
measured facts bound it: `entity_merges` holds **0** rows, so there is no stored resolved-cluster
output to score; and the seed's `resolve` stage already ran `ok`, so authoring the seed's expected
clusters now would be **labelling after the resolver ran**, the anti-pattern the design forbids.
`mentions.json` therefore ships `status: "partial"`, `pre_registered_mention_count: 0`, and
`precision` / `recall` / `unresolved_count` as **`null`** with `denominator: 0`. **Null, not 0.0 and
not 1.0**. A ratio over zero pre-registered mentions is not a measurement.

---

## 13. The D2/D3 closure trail: four referents, one repair

**"D2" and "D3" name four different things in this run's records.** A reader who does not
disambiguate will read one of them as another:

| referent | what it is | where it is closed |
|---|---|---|
| **DoD bullet D2** | the parse / crop / transcription limb | §2 of this note: **MET** on the seed, with the counts and the inferred rate |
| **DoD bullet D3** | the extraction limb with enforced provenance | §2.6 of this note: the provenance drops and review rows are measured, and the *claimed* count is **not quotable** (§2.6) |
| **Design item D2** | the documentation item "`make_provenance.py:80` writes `placeholder_doi`; the field must be dropped, not regenerated" | an earlier step |
| **Design item D3** | the documentation item "no `stop_reason` member names the §3.4 stall" | closed by `wall_clock` carrying it; no ninth member |

(For completeness: the design items' **D1** is "the manifest file is named nowhere"; **D4** is the
surface × layer divergence, which is §4 of this note; and **D8** is "`martes/evals/` is outside every
step's write scope", which is why this step reads the eval README and writes nothing under
`martes/evals/`.)

**The broken trail, and its repair.** The design's later cross-reference says "D1 to D8 stand as
dispositioned in round 5 §8" and then enumerates **six** things: the manifest path, the basis map,
the claim carrier, the `result/2` widening, the normative refusal table and the `config_defect`
disambiguation. **The disposition table has seven rows, and neither design item 2 (the
`placeholder_doi` field) nor design item 3 (the `stop_reason` member that would name the §3.4 stall)
has a row in it.** The design's cross-reference therefore does not close them. Item 3's substance
*is* settled later: the closed eight-value `stop_reason` set records a cadence stall as
**`wall_clock`**, and the design's `config_defect` bullet sits beside it without naming the stall. The
**disposition itself lives in the frozen plan, not in the design**: the change record dispositions
the D2 and D3 items. This note names that trail explicitly wherever it cites the design items, so
the repair is carried at the point of citation rather than left to a reader to reconstruct.

**One more obsolete premise, named so it is not re-introduced.** The design's "D2 zero-crop
disclosure" was premised on the seed producing **zero** crops. The re-authored seed produces **one
`figure_parent` crop and zero `panel_child` crops**. The disclosure this note carries is therefore
the **actual crop outcome** (§2.2), not the zero-crop premise.

---

## 14. The consult's twelve items, dispositioned

The twelve items are the documentation consult's items **9 to 20**, and their dispositions are in
the change record §6.1 (`:221-238`). **The consult file is itself marked a RECONSTRUCTION**: it did
not exist when the disposition said it did, and it was restated on 2026-12-09 from the original
seat's session. Its **anchors are the round-3 anchors and are not re-verified against today's
tree**, so the dispositions below are cited to the frozen plan's table and the note's own anchors
were re-measured.

| # | item | disposition (change record §6.1) | where it is answered here |
|---|---|---|---|
| 9 | is `martes:documentStatement` still in the design? | **INCLUDE**: the statement lives on the contract (`DocumentOrigin.statement`) and the gate limb; the round-8 design adds **no graph predicate**, and an earlier step is unchanged. This note states the surface × layer map. | §4: the graph row names `documentId` and `documentStatement` (`graph/expand.py:117-118`) |
| 10 | does the CLI admission path write no `result.json`, and is the seed's harness-written with a recorded sha256? | **INCLUDE**: the developer note and the operator docs | §11 |
| 11 | does `/1`'s `SourceRef` admit `synthetic_document`, and is the `/1`-vs-`/2` line a producer convention? | **INCLUDE**: per-contract validation and this note | §4.1: the token is admitted by the **type** (`Identifier`) and restricted by the **contract** (`result/1` names public databases only; `result/2` admits `synthetic_document`) |
| 12 | is `run_row_state` a separate vocabulary from `runs.status`, and which set is right? | **INCLUDE**: an earlier step already pins `{complete, failed, running, absent}`, unchanged | §7.3 |
| 13 | does the seed's `document_id` become the design's `doc_<32>`? | **INCLUDE** | §6.2 |
| 14 | is `--document-authored-by` required with the manifest, and what refusal covers it alone? | **INCLUDE**: required with the manifest; alone, `document_authored_by_not_applicable`; absent or empty with the manifest, `argument_missing`; empty at admission, `document_authorship_invalid` | §10 |
| 15 | does the `martes/docs/admin.md` exit-6 procedure get a case split for the migration refusal? | **INCLUDE** | the admin guide's exit-6 table (`martes/docs/admin.md:93,141,210`) |
| 16 | should the `admin.md:140` to `:141` anchor correction be applied? | **INCLUDE** | `martes/docs/admin.md:141,198` now carry the exit-6 row |
| 17 | does `admin.md:1-3`'s "the M0 part only" scope line belong in §5.8's carry list? | **INCLUDE** | `martes/docs/admin.md` |
| 18 | should "read from `result.json`" distinguish the ingest lane's result from the seed's harness-written one? | **INCLUDE** | §11 |
| 19 | does the plan note that a tracked `martes/evals/` file will carry a `doc_<32>` derived from a PDF that is not in the repository? | **INCLUDE**: the corpus `README.md` states it and this note repeats it | §12.4 |
| 20 | does `martes/deploy/site.example.toml`'s credential comment need the admission lane's "no credential" qualifier? | **INCLUDE** | `martes/deploy/site.example.toml:19` |

---

## 15. What this step did not write, and why

- **No `martes/evals/` file was written.** `martes/evals/README.md` is binding on every file added
  under `martes/evals/`, so this step **read** it. The D4 set under `martes/evals/d4_corpus_v1/`
  belongs to `S81`; the existing `martes/evals/README.md`, `c26_v1/` and `exclusion_v1/` are
  untouched. *(An earlier plan row listed `martes/evals/README.md` among the step's outputs; a
  later one withdrew it: "**writes no `martes/evals/` file** (the existing `README.md` is read, not
  overwritten)". That later row is the one carried forward.)*
- **No `martes/src/` file was edited.** The product's own prose already states the facts this note
  carries (the `DocumentOrigin` docstring, the `_canonical.py` docstring, the `cas.py` docstring,
  the `oa_gate.py` module docstring). The stale prose that *does* exist is in three test files:
  see §16.
- **No `.env`, no secret, no key value, no contact address and no paper text** appears in this
  note. Where the seed's own self-description is quoted (§10), it is quoted from the provenance
  artifact's `statement` field, not from the document's text layer.

---

## 16. Known defects and open follow-ups carried by this note

| id | what it is | owner |
|---|---|---|
| `FU-M3-58` | `CAS_KINDS` retains the dead `"render"` kind: one unit test, no production writer | this note (§5), then the run lead (closure decision) |
| `FU-M3-61` | three stale prose sites in test files: two still describe the gate's "own four" refusal reasons (**the gate now emits nine**) and one still says "CAS has no `parse` kind" (**the store now holds nine kinds**, `parse` among them, and the wire pass stores the corrected sidecar under it). All tests still pass; this is prose only, with no behaviour or test effect. **The correction was attempted at this step and blocked by the write scope**, because the three test files lie outside the step's declared outputs, so it is **disclosed here and left open**. The request for wider write access was **declined** on 2026-12-09: the three paths lie outside the step's declared outputs, and widening the write scope for cosmetic prose was refused, so the correction stays with `FU-M3-61` for a later documentation pass or the next run. | the documentation: a later pass or the next run |
| `FU-M3-72` | `verify_claim` writes a false `contradicted_claim` on a bare table cell: 3 of the seed's 11 review rows (§2.5) | the implementation |
| `FU-M3-74` | the transcription rate is computed in memory and never persisted; `rate=None` fails open (§2.4) | the implementation |
| `FU-M3-75` | spend is a nominal `$1/M` package rate, not a provider invoice (§2.7) | the implementation |
| `FU-M3-76` | the log/span layer drops 25 attributes and cannot distinguish the seed (§4.1) | the observability work |
| `FU-M3-78` | the loop's six record-fidelity defects (§11) | the implementation (the instrument) |
| `FU-M3-79` | D4 needs a second document, labelled **before** the resolver runs (§12.4) | the run that next holds acquisition authority |
| `FU-M3-80` | the D4 corpus set is **inert**: no code references it, and the two JSON Schemas validate nothing on their own | the prompt work |

**The three refusal-code sets are distinct, and this note keeps them apart.** The **egress gate**
(`llm/oa_gate.py`) emits **nine** reasons: `document_origin_unknown`,
`document_row_carries_doi`, `document_row_carries_oa_status`, `document_statement_mismatch`,
`document_authorship_invalid`, `oa_status_not_open`, `licence_unknown`,
`operator_licence_unestablished`, `operator_attestation_invalid`. The **document lane's own
admission refusals** (`cli/ingest.py:102-113`) are a **ten**-code closed set: `argument_missing`,
`document_manifest_with_doi`, `document_authored_by_not_applicable`,
`operator_attestation_not_applicable`, `document_origin_manifest_unreadable`,
`document_origin_manifest_invalid`, `document_origin_mismatch`, `document_title_mismatch`,
`document_abstract_mismatch`, `document_text_has_doi_shaped_value`. The **CAS** holds **nine**
kinds (§5). A reader who has seen "nine" and "ten" in the same codebase should know they are
different sets.

---

## 17. Where to read next

- the seed's acceptance run record: stage by stage, with the spend and the pin delta.
- the seed reading: the three-lens review of the seed, with the distinguishability table and the
  fifteen findings.
- the loop reading: the loop's record reading, with the six fidelity defects and the four
  corrections to the run lead's summary.
- the corpus report: the D4 corpus, its predicate, and why the arm is not measurable today.
- the disclosure pack: what closure may and may not say.
- `LEDGER_STANDARD.md`: the loop ledger's own standard, including §10's code-enforced/prose-only
  split.
- the manifest record: the origin manifest's re-derivation, the digest-family table, and the
  negative controls.
- `developer-notes/design_note.md`: the architecture; its M3 claims are corrected by this note.
