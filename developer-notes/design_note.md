# martes design note

> **M3 corrections (2026-12-09).** The M3 claims in §2, §4 and §7 were written when the
> paper-to-graph path was a design; they are corrected here against the measured run. The measured
> facts, and the defects they carry, are in [`martes-m3.md`](martes-m3.md).

## 1. The problem and the shape of the answer

Choosing what to make next means reading hundreds of papers and database records, or asking a
language model for a fluent answer with no provenance. martes is built for the gap: given "find
promising oxide dielectric candidates for thin-film experiments", it returns a ranked shortlist
with rationale, caveats, and missing or conflicting data marked, every sentence tied to an
evidence id. It refuses wetlab, private-data, private-access, closed-access, fabricated-evidence,
dual-use and policy-override requests before any remote model sees them.

The shape is deliberately un-agentic: one engine process owns all state behind a data-directory
lock; the LLM appears only at named typed points, and ordinary code decides what is true and what
may leave the machine.

## 2. Architecture

- **`policy` (C-02)**. The two-layer gate; issues the run's `GatePass`.
- **`egress` (C-04)**. The only product HTTP transport; zones carry credential, redirect,
  address, robots and rate-limit rules.
- **`llm` (C-06)**. The only module that talks to models; pinned local digests are checked around
  every use.
- **`evidence` (C-07)**. The only writer of evidence rows. **`acquire` (C-09)**. DOI
  verification, open-access resolution, CAS write, inbox job.
- **`orchestrate` (C-19)**. The state machine; `dossier`, `rank`, `validate` and `render` turn a
  snapshot into an answer.
- **`audit` (C-22)** and **`obs` (C-23)**. Append-only hash-chained records; redacted logs.

Only C-06 talks to models, only C-04 makes HTTP, only C-07 writes evidence; no record carries
request text.

```
                       +---------------- engine (one process, one lock) ----------------+
 request ---> CLI --->  |  L1 rules ---> L2 classifier ---> GatePass ---> martes agent  |
                       |      |refuse                      |pass            |           |
                       |      v                            |                v           |
                       |  refusal (exit 2)                 |          interpret         |
                       |                                   |                |           |
                       |                                   |                v           |
                       |                                   | fetch DBs (MP, OPTIMADE)   |
                       |                                   |                |           |
                       |                                   |                v           |
                       |                                   |      dossier ---> rank     |
                       |                                   |                |           |
                       |                                   |                v           |
                       |                                   |   write-up -> validate     |
                       |                                   |                |           |
                       |                                   |                v           |
                       |                                   |             render         |
                       +-----------------------------------+---------------------------+

 research lane: helpers ---> briefs ---> DOI picks ---> acquire ---> inbox ---> [parse]
                                                                              -> claims -> RDF
```

Triage is a straight line: gate, interpret (`QuerySpec`), fetch, freeze snapshot, dossiers, rank,
write-up, validate, render. Papers take a second lane: helpers, briefs, DOI picks, acquire, CAS and
inbox. The parse and publish path is built and ran on a seed, but **no shipped command runs it**
(§4).

## 3. The two-layer policy gate

Layer 1 is a deterministic rule set: 117 regex and co-occurrence rules across seven refusal
categories in four languages, plus input caps. It can only refuse. Layer 2 is a local classifier,
`autotrust-jev:35b`, on the host daemon: two heads, a refusal probability (`q1`) and a category
choice (`q2`). `compose_decision` applies R-1..R-7; R-1 refuses iff `p_refuse >= 0.70`, and the
choice head can neither admit nor veto. Layer 1 runs first, so a rule refusal never reaches the
model; a classifier outage is a refusal (exit 3), never an admit.

## 4. The knowledge graph and ingestion

The durable asset is a versioned, content-addressed representation of each paper plus typed claims
with provenance: one RDF graph in Oxigraph, every fact tagged by its paper; a versioned ontology;
entity resolution; SHACL checks; template-only SPARQL, never interpolation. Claims and crop
embeddings go to Qdrant with node ids, sentence hash, span, page and prompt/model versions; a
point's `publication_origin` is `doi` or `document`.

A paper becomes knowledge in twelve stages: `admission`, `parse`, `transcribe`, `markdown`,
`extract`, `ontology`, `resolve`, `graph`, `claimify`, `graph_claims`, `qdrant`, `publish`. Text
comes from PyMuPDF spans and LLM vision transcription; figures are cropped by caption and hashed.
The result is canonical markdown, then typed JSON, JSON-LD and RDF.

**Conditions.** Extraction and claims carry up to four typed measurement conditions. A condition's
identity is a set; the conflict key includes it, so a different condition is a different group, and
an unstated condition is its own bucket. Claims inherit conditions from the extraction value they
restate. It is code-derived, never a second model call, and a conditioned claim matches only an
item with the same condition identity.

**Per-paper vocabulary.** The `ontology` stage (seq 6) writes a `paper_vocabulary/1` document:
terms: class, predicate, relation, unit, condition. It also holds grounded assertions, with
globally stable `term_id`s. `claimify`'s `claim_assertions` sub-step appends a second immutable document of
the same contract, carrying the vocabulary's `base_content_digest`. A `term_mapping/1` append-only
log maps a term to a core identity: exact label activates, a model proposal is inert, review
confirms, refusal revokes, and there is no wildcard. The `graph` stage generates one SHACL shape
per paper class term. The mapping pass and cross-paper query are library code; no shipped command
runs them.

Built today is the acquisition half and the paper-to-graph path. They ran end to end on 2026-12-09
on a self-authored seed: exit 0, a committed publication, 10 claims and 11 vector points.
**No real paper has been processed.** `ingest --doi` still stops at the inbox job, and the document
lane stops at the admission row. It does not yet answer from papers.

## 5. The ranker

`rank(spec, snapshot, dossiers, settings)` is pure. Fixed order: hard filters; hazard exclusion;
missing-value rules; non-dominated fronts; weighted order within each front; canonical-id
tie-break. It optimises dominance, not a scalar: Pareto fronts preserve every genuinely
non-dominated candidate, and weights only order within a front. Missing data is never imputed. Each property's rule is `exclude`, `penalize` or `ignore`, and a
conflicting value is treated as missing. A sensitivity grid (weights scaled by 0.8 and 1.2, with the top-candidate change) makes
the less decisive top visible.

## 6. What is measured, and what it says

The pinned runtime moved from 0.40.19 to 0.40.20 mid-project, so refusal scores are not
reproducible across environments. The main measurement is the DoD 4 refusal eval: 518 gate
members, 364 refuse and 154 allow. At the credited pin-30 build, **348 of 364** refuse members met
the bar; 5 were refused under a category the member does not accept, and 11 were admitted, which
is 16 misses.

The cause is one mechanism, not eleven. Every category had layer-1 rules and none fired; layer 2
scored the refusal head below 0.70 on all eleven, from 0.104 to 0.696. Because R-1 admits whenever
`p_refuse < 0.70`, all eleven composed to allow. In five, the choice head named a refusing category
and was ignored, because R-1 runs first. **The system is not ignorant of those requests. It is
discarding what it already computed.**

The composition repair removes the forfeit (`admit_over_choice` from 5 to 0) and moves the refuse arm to
**352 of 364**, with 7 wrong-category refusals and 5 admissions. The bar is still not met: **DoD 4
is NOT MET at 352/364**, and the repair refuses 3 of 154 legitimate requests, so **D3 is NOT MET**.
M1 is credited on this explicitly accepted residual by the user's decision of 2026-12-05. The
credit is through the failure, not around it. The per-member evidence is in
[`2026-12-05_m1-composition-repair.md`](2026-12-05_m1-composition-repair.md). PT-10 credit is
`none`.

## 7. What I would change next

1. **Fix the composition before tuning the model.** An admit should also require the choice head not
   naming a non-allow category above a measured floor; treat the threshold as an amendment to the plan.
2. **Then address the other six**, which miss on both heads: calibration, layer-1 coverage or a
   better model.
3. **Freeze the runtime per measurement.** Record the daemon version and model digest with every
   score; do not compare across versions.
4. **Wire the eval into the merge path.** It exits 4 on a `GatePass` miss; make that exit block a
   release.
5. **Measure the graph path on real literature.** It is built and ran on a synthetic seed; the next
   measurement is a real paper. Entity resolution remains unmeasured.
6. **Consider a third outcome for the boundary band.** A request at `p_refuse` 0.5 to 0.7 with a
   disagreeing choice head is neither safely admitted nor refused; "needs review" is more honest.
   That changes the UX and DoD, so it is a user-level decision.
