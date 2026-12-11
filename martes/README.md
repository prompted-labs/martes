# martes

Milestone: **M3** (research acquisition, ingest and the paper-to-graph path), in progress. This
README describes what the build does now, what it does not do, and what you need before you run
it. It is milestone-tagged: a later milestone updates it when behaviour changes.

martes is an evidence-grounded triage engine for materials-candidate papers. It has the M0
configuration and safety foundations, the M1 database-only triage commands, the M2 ingest path
that turns one DOI into a stored paper or a recorded terminal disposition, the M3 document
admission lane, and the M3 paper-to-graph path, which `ingest --doi` runs end to end. It does not yet answer
questions.

Status: **M0 to M2 text, plus the M3 operator text; no closure claimed.** The M0 facts below come
from the M0 proving run. The M2 facts come from live runs of 2026-12-05. The M3 facts come from live
runs of 2026-12-08, 2026-12-09 and 2026-12-11. Whether M0, M2 or M3 closes is decided at the closing
review, not by this README.

## What works now

- `martes ingest --doi DOI`: the M2 paper-acquisition path (see "Ingest and research acquisition
  (M2)" below).
- `martes triage`: the M1 triage command; its flags are listed by `martes --help`. It answers from
  structure databases (Materials Project and OPTIMADE) and, when the request names a property, from
  the research arm. It does not read the ingested papers' claims, and its answer cites no claim from
  the graph. On 2026-12-11 a triage run exited 0 with 815 structure candidates and status
  `database_only`, and its result carries no claim id.
- `martes eval SET`: runs an eval set. `martes audit verify`: verifies the audit chain.
- `martes config show`: prints the effective configuration and its policy hash. Secrets are
  reported by presence only (`<name>_present`), never by value.
- `martes doctor`: checks the store, the Ollama daemon, the model roles, the Materials Project
  and OPTIMADE services, and the egress policy, and prints one line per check. Its outcome and
  exit code are described under "Doctor" below.
- `martes` with no arguments, or `help`: prints the command list and exits 0.

**Shipped command list.** `martes --help` prints exactly these commands: `audit verify`,
`config show`, `doctor`, `eval`, `ingest` and `triage`. The options it lists are `--site PATH` (all commands), `doctor
--strict`, `ingest --doi`, `ingest --pdf`, `ingest --operator-rights-attested`, `ingest
--document-manifest`, `ingest --document-authored-by`, and the `triage` flags. There is no
per-command help: `martes ingest --help` is refused as `argument_unknown` (exit 6), because
`--help` is understood only before a command. A command that is not in the list is not available,
and it does not print a placeholder result. An unknown command exits 6 (`command_unknown`).

**`ingest` has three lanes.** Each lane runs the paid chain after admission, so each needs the Ollama
daemon and spends against the spend cap. The `--doi` lane acquires a DOI and writes an inbox row. The
`--pdf` lane admits an operator's local copy of a paper that already has a DOI. The **document
lane**, which is `--pdf` together with `--document-manifest` and a non-empty
`--document-authored-by` and no DOI at all, admits a pre-registered document: the manifest names
the document and `--document-authored-by` attributes it. A document carries no DOI, so the
document lane's summary record has no `doi` key at all.

**Absent, not stubbed.** `ask`, `review` and `retract` are absent, not stubbed. The M0 note that
`GatePass`, `DoiInput` and `PaperContentRef` were absent at M0 is M0 history. `DoiInput`
stays deferred at M2: `ingest --doi` takes a DOI string, not a typed `DoiInput`.

### Doctor

- **Options.** `martes doctor` takes one optional argument, `--strict`. Any other argument
  exits 6 (`argument_unknown`).
- **Outcome.** The summary line reads `failed` if any check failed, otherwise `degraded` if any
  check printed a degraded line, otherwise `ok`.
- **`degraded`.** This applies to one probe only: the OPTIMADE `/v1/info` probe. It is reported
  when the probe timed out while waiting for the response or reading the body, over a verified
  TLS connection with no redirect, or when the provider answered with a 5xx and no redirect was
  followed. Every other fault in that probe is a failure.
- **Exit code with `degraded`.** Without `--strict`, a degraded line does not change the exit
  code (0). With `--strict`, it exits with the dependency code (3).
- **Exit code in general.** `doctor` exits with the code of its first failed check. Its exit
  codes are these:

  | Doctor check fault | Exit |
  |---|---|
  | Materials Project or OPTIMADE egress error, including a 429 rate limit and an egress refusal | 3 |
  | Provider key refused (401 or 403), or key absent | 3 |
  | Daemon unreachable, or a model tag absent from the daemon | 3 |
  | Configuration refusal (for example an egress policy that is missing a refused range) | 6 |
  | Any other named error | as the exit table below |

  Outside `doctor`, an egress refusal or a 429 exits 70 (see the exit table). That difference is
  an open M0 item.

- **Vocabulary report line.** One `vocabulary` line reports the latest publication's four
  persisted vocabulary numbers (`term_count`, `unmapped_count`, `conflicted_count`,
  `append_refused_count`), the keyed `term_mapping` log head, and the `paper_vocabulary` audit
  row's `vocabulary_digest` re-read by key. It is information, never a check, so it never changes
  the exit code. When no publication has been recorded, or the `publications` table is still at a
  predecessor shape this build no longer selects, it says `not_recorded` and nothing else. It
  never migrates that schema.

- **Verified on the M0 proving run.** Its `doctor` checks were five invocations. The positive run
  printed every check line with 0 failed checks (exit 0). Four negative runs each failed one
  check with its named error and exit 3: wrong Materials Project key, removed key, unreachable
  daemon, and an absent tag.
- **Not exercised live.** `--strict` and the `degraded` outcome did not occur in any M0
  `doctor` run. They have offline tests only.

## Prerequisites

1. **Host Ollama daemon**, installed on your Mac and signed in with cloud access. See
   `deploy/host/README.md`. martes is given no Ollama key. The M0 proving runs used daemon
   **0.40.19**.
2. **Exact model tags.** `doctor` reports whether each tag is listed and the digest the daemon
   reports for it.
   - `glm-5.3-flash:cloud`: ingestion. Listed on the M0 proving run. Digest
     `3e780905abc0e7240dd1489935ec1e3c7fcf1854a6f4e7f8688f9bb0bdacb1a5`. The proving records
     do not hold a pull line for this tag.
   - `deepseek-v4.1-flash:cloud`: martes and helpers. Listed on the host after its pull:
     listed id `4ac3801a8d7e`, remote model `deepseek-v4.1-flash:1017`. The pull line is
     `ollama pull deepseek-v4.1-flash:cloud`. You run it; martes never runs it for you.
   - `embeddinggemma-2:440m`: embedding, local. Digest
     `sha256:1740d08dd29c925b4290e2d1e10df4c1f9af977f637918c408f4215c23c249df`. `/api/embed` returns 768 dimensions,
     measured on the M0 proving run.
   - `autotrust-jev:35b`: classifier, local, digest-pinned in the site file only. Digest
     `sha256:973a7b9bdf9faa82a21359b151945f67184a131e143a07839a32301a63abc178`.
3. **Materials Project key**, yours. Read by `triage` and `doctor`.
4. **Docker Compose**, for the engine and Qdrant now. The parser needs it from M3.
5. **Settings file and environment.** Put the secrets in `martes/deploy/.env`, mode `0600`.
   It is git-ignored and excluded from image builds. `MARTES_SECRETS_FILE` names that file.

| Variable | Used by | Required | Secret | What the code does |
|---|---|---|---|---|
| `MARTES_OLLAMA_URL` | every start | yes | no | The host daemon endpoint for your profile (see Profiles). Absent or blank: exit 6. |
| `MARTES_QDRANT_KEY` | the container stack | yes for the compose stack | yes | Read only if set, with the same 32-character rule. Compose requires it for Qdrant. |
| `MARTES_MP_KEY` | `triage` and `doctor` | for `triage` and `doctor` | yes | Read by the Materials Project fetch. Without it, every `triage` run exits 3 with `credential_absent`. |
| `MARTES_SECRETS_FILE` | compose | yes for compose | no | The path to the secrets file. Not a credential. |
| `MARTES_CONTACT_ADDRESS` | discovery; the DOI and paid lanes | for discovery, `ingest` and the paid leg | yes (scrubbed) | Sent to **Crossref** as the `?mailto=` query parameter on every request and in the User-Agent's `mailto:`, and to **Unpaywall** as its `?email=` parameter. Both sends are `service`-zone requests; it never appears in a `web` or `acquire` header. Unset, `ingest` refuses with `credential_absent`, so it is never sent unset. No record stores it; the redaction scan treats it as a credential. |
| `MARTES_OPENALEX_KEY` | the DOI and paid lanes | for `ingest` and the paid leg | yes | Read by the OpenAlex resolver. |
| `MARTES_SEARCH_KEY` | the research stage | for the research stage | yes | The Brave Search subscription key, sent as `X-Subscription-Token`. Not read by `ingest`. |
| `LOGFIRE_TOKEN` | optional | optional | yes | Telemetry is off unless configured. |

**The three lanes and their credentials.** The **admission** lane, which is `ingest --pdf` with
`--document-manifest` and `--document-authored-by`, reads **no provider credential** and makes
no network call: it opens the store, the engine lock and the audit key, and nothing else. After
admission, the document lane runs the paid chain, so the lane as a whole needs the daemon and spends
against the spend cap. The
**discovery** lane, the Crossref works-by-query that the acquisition loop uses, needs
`MARTES_CONTACT_ADDRESS` and nothing else. The **paid leg**, which is the DOI acquisition path
and the paper-to-graph pipeline, needs **both**, because it builds the acquisition engine and
that engine demands both. The document lane is not a relaxation of the DOI rules: it carries no
DOI at all, so the DOI token rule never applies to it.

The search provider and its API version are not operator choices at M2: `search.provider =
brave` and `search.api_version = v1` are pinned in the package. A provider or version change is a
seam decision, not a config edit.

The engine refuses these at startup, with exit 6: any `OLLAMA_*`, `OPENAI_*` or `OTEL_*`
variable; `MARTES_OLLAMA_KEY`, `MARTES_OLLAMA_CLOUD_URL` and `MARTES_OLLAMA_LOCAL_URL`; and
every `LOGFIRE_*` variable except `LOGFIRE_TOKEN`. The refusal names the variables, never their
values. `LOGFIRE_API_KEY` is cleared and never read.

`MARTES_SECRETS_FILE`: compose resolves this path relative to `martes/deploy/`, the directory of
the compose file. For the file at `martes/deploy/.env`, the relative value is `.env`. This is
read from `deploy/compose.yaml`; no verified operator run has set it by hand. The proving runner
sets it through its own path.

There is no audit key to generate or paste. The key lives in the file named by `audit.key_file`;
martes generates it on first use with mode `0600` (see `docs/admin.md`, section 2).
`MARTES_AUDIT_KEY` is retired: if set, it is reported by presence only and never read.

## Ingest and research acquisition (M2, M3)

### Ingest one DOI

`martes ingest --doi DOI` takes exactly one DOI and writes a `martes.result/2` document at
`<data_dir>/reports/<run_id>/result.json` (directory 0700, file 0600, never overwritten). The
value must match the DOI shape `^10\.\d{4,9}/\S+$`; any other argument is refused with exit 6
before any request, and the refusal never echoes the argument. One DOI per invocation: the flag
and a bare DOI token together are a duplicate.

The path is:

1. **Verify** the DOI through Crossref and OpenAlex. An arXiv-form DOI (`10.48550/arXiv.<id>`)
   verifies through OpenAlex; Crossref answers 404 for a DataCite-registered DOI.
2. **Resolve** an open-access location through Unpaywall, then OpenAlex, then the arXiv API for
   an arXiv-form DOI.
3. **Fetch** only a resolver-returned location, through the `acquire` zone: `robots.txt` is
   fetched and obeyed, the host blocklist applies, and every redirect is re-checked per hop. The
   query and fragment are stripped from the recorded location.
4. **Store** the PDF in the content-addressed store (CAS) and write **one** inbox-job row. The
   row carries the DOI, the OA host and scheme, the licence, the CAS `sha256`, the byte length,
   the evidence id and the `fetch_run_id`.
5. **Run the paid chain.** After the inbox row, `ingest` runs the paper-to-graph stages (see below)
   and commits a publication when they pass. Before the first paid call it prints the spend cap and
   the spend so far. A re-run for a DOI whose publication is not committed resumes that publication's
   own inbox row instead of acquiring again.

The contact address reaches two providers. Every Crossref request carries it as the `?mailto=`
query parameter and in the User-Agent's `mailto:`; the Unpaywall resolve carries it as the
`?email=` parameter. Both are `service`-zone requests; the address never appears in a `web` or
`acquire` header. If it is unset, `ingest` refuses with `credential_absent` rather than send the
address unset.

A DOI with no open-access location is recorded as `abstract_only`: exit 0, no CAS object, no
inbox row. A DOI whose every returned location is refused is a **policy refusal**: exit 6 with
`gap(acquire_refused_by_policy)` in `coverage`, no CAS object, no inbox row and no
`abstract_only`. As of 2026-12-05, `arxiv.org/robots.txt` declares `Crawl-delay: 15`, above
martes's 10-second cap, so an arXiv-form DOI is policy-refused rather than acquired; the product
is applying its declared robots rule, not failing.

A search-provider authentication failure is a dependency failure (exit 3), not a coverage gap. A
search provider that cannot be reached during a research run is a gap
(`gap(search_provider_unavailable)`) with exit 0.

**The M3 state migration.** `runs` is at version 2, which adds `ingest` to `mode`. The state layer
has a migration path, and the open-vocabulary work extends it:

- `inbox_jobs` goes from version 2 to version 3, which adds the four document-origin columns, so
  a document row with no DOI can sit beside a DOI row.
- `publications` goes from version 1 or 2 to version 3: version 2 added the document-origin
  columns, and version 3 adds the four vocabulary-stat columns (`term_count`, `unmapped_count`,
  `conflicted_count`, `append_refused_count`).
- `stages` goes from version 1 to version 2, which adds `stage_order_version`; a copied historical
  row is version 1 and keeps its seq 11. `stage_spend` goes from version 1 to version 2, which
  widens its stage CHECK, and `entity_merges` goes from version 1 to version 2.
- `term_occurrences` and `term_mappings` are new tables at version 1.

The migration takes a backup first (`VACUUM INTO
<data_dir>/backup/pre-migration-<ts>.sqlite3`) and refuses rather than rebuild if that backup
cannot be written; the rebuild itself runs in one transaction, and a missing trigger or index
rolls it back. A refusal carries its own named error, `StateMigrationRefused`, and **exits 6**:
it is a configuration fault, not an internal error. Its three reason codes are
`schema_version_unrecognised`, `migration_backup_unwritable` and `migration_control_missing`.
The generic `SchemaMismatch` path is unchanged: for every other component it still reaches 70.
An M2 data directory is no longer refused outright: the migration rebuilds the affected tables in
place and keeps every row. A directory at a recorded version the migration does not name is
refused as `schema_version_unrecognised` at exit 6 rather than as a `SchemaMismatch` at 70.

### Ingest one local document (M3)

`martes ingest --pdf PATH --document-manifest PATH --document-authored-by NAME` admits a
document that carries **no DOI**. The manifest is a pre-registered JSON file with exactly six
keys: `schema` (`martes.document-origin/1`), `kind` (`synthetic`), `document_id` (`doc_` plus 32
lowercase hex characters) and the three digests `pdf_sha256`, `title_sha256` and
`abstract_sha256`. The lane compares the document's bytes and its text against it. A
manifest that cannot be read is `document_origin_manifest_unreadable`; one that is malformed, or
that carries the wrong schema or kind, a wrong `doc_` id, or a key outside the closed six, is
`document_origin_manifest_invalid`. A mismatch is `document_origin_mismatch`; a title or an
abstract that does not hash to the manifest is `document_title_mismatch` or
`document_abstract_mismatch`; and a document whose text carries a DOI-shaped value is
`document_text_has_doi_shaped_value`. Every one of them exits 6, and **none of them is fixed by
a configuration setting**.

The admission step needs **no provider credential** and makes no network call. It writes one inbox row and
one `summary` record with `origin` and `document_id`, and no `doi` key at all. The command then runs the paid chain, so the lane needs the daemon and spends against the spend cap. The lane writes **no
`result.json`**: the `result.json` under `<data_dir>/reports/<run_id>/` belongs to the `--doi`
lane. `--document-authored-by` is the operator's own declaration of who authored the document,
recorded as a self-declared identifier and never as an authenticated identity. The document lane
carries no operator-rights attestation: `--operator-rights-attested` belongs to the `--pdf`
**DOI** lane and is refused on this one.

### The paper-to-graph path, and who runs it (M3)

The paper-to-graph path is a **twelve-stage machine**, run in this fixed order: `admission`,
`parse`, `transcribe`, `markdown`, `extract`, `ontology`, `resolve`, `graph`, `claimify`,
`graph_claims`, `qdrant`, `publish`. The `ontology` stage runs at seq 6, between `extract` and
`resolve`, so a paper's generated terms are grounded on values the extraction stage already
asserted. Each stage writes one `martes.stage/2` row; `seq` is derived from the fixed order, not
chosen. A row carries `stage_order_version`: version 1 is the historical eleven-stage order (no
`ontology`), so a pre-ontology `publish` row at seq 11 still validates, and version 2 is the
current twelve-stage order. The machine stops at the first failed row and writes nothing after it.

**The path runs from the product command.** `martes ingest --doi` runs the stages after the inbox
row (see Ingest one DOI). On 2026-12-11 it committed a real open-access review (DOI
`10.3390/ijms27156797`, cc-by): exit 0, a committed publication with 25 values, 5 claims and 5
vector points, all twelve stages `ok`, and $2.414513 of run spend. The container profile is not
claimed for this run. Earlier, on 2026-12-09, the path ran end to end on a self-authored seed
document through a run harness rather than the product command: exit 0, `claim_count 10` and
`point_count 11`. An offline re-run through the real wire pipeline (real SQLite, CAS, Oxigraph and
the stage machine; scripted model replies) confirmed a committed publication with a vocabulary
document and a claim-assertions document.

**Condition-aware extraction and claims.** `martes.extraction/2` and `martes.claim_set/2` each
carry up to four typed measurement `Condition`s: a numeric kind with amount and unit, a label
qualifier, or both. A condition's identity is a **set**, not a sequence: two condition lists that
differ only in order are one condition. The conflict key includes that identity, so a value
measured under a different condition is a different conflict group, and an unstated condition is
its own `""` bucket that never merges with a conditioned one. On the claim side, conditions are
**code-derived by inheritance**, never a second model output: a claim inherits the typed
conditions of the extraction value it restates under the same match rule the dispute check uses.
Matching is asymmetric: a conditioned claim matches only an item with the same condition
identity, while an unconditioned claim matches any item. That fallback is withhold-only: it
can add a withholding, never clear one.

**Table-cell scope.** A table cell's scope, which is its **column header** (the property) and its
**row label** (the material), is now read as a **union** with the cited sentence. In the
extraction lane the property limb reads the column header and the conflict key's material
component may take the row label; in the claims lane the property limb reads the column
header and the material limb reads the row label. Value, unit and condition stay on the
cited sentence in both lanes. The scope is derived **geometrically** from the persisted
parse bbox (`martes/src/martes/extraction/table.py`), so it is deterministic and
replayable; the parse lane is untouched and the emitted `martes.prompt_input.extraction/1`
document is unchanged (byte-identical), `CONTRACTS` stays 16 and the prompt set stays 18.
Where the geometry resolves neither exactly one declaring header nor one row label, with the row
side resolving either by a label to the cell's left or by the cited sentence stating the item's
material, the scope contributes no evidence and the cited sentence is judged alone. A cell that
states neither property nor material is still dropped: a value in a table's leftmost column has
no label to its left and can still be dropped. The scope evidence is
recorded **text-free**, as sentence hashes only, in two opt-in debug records that are off by
default: `MARTES_EXTRACTION_DEBUG_PATH` (ten fields per reply item) and
`MARTES_CLAIM_DEBUG_PATH` (two added hash fields). A third opt-in record,
`MARTES_ONTOLOGY_DEBUG_PATH`, is unset by default and writes the ontology repair and refusal
record: one line for each refused vocabulary and one for each repair attempt.

**Per-paper open vocabulary.** The core `martes.ontology/1` inventory is at version 1.2, adding
the `VocabularyTerm` and `Condition` classes. The `ontology` stage writes a
`martes.paper_vocabulary/1` **vocabulary** document to CAS under the `paper_vocabulary` kind:
terms (a `class`, `predicate`, `relation`, `unit` or `condition`) and the assertions that
instantiate them, each grounded on a cited sentence whose hash the paper's body actually carries.
Subjects are `value`, `crop` and `publication` nodes. A term's identity is global and
publication-independent: the same kind, canonical label and surface forms in two papers yield one
`term_id`. The named **`claim_assertions`** sub-step inside `claimify` appends a
**second immutable document of the same contract**, which is `document_kind: claim_assertions`,
carrying `base_content_digest` (the vocabulary document's own digest) and assertions whose
subjects are `claim` nodes. The vocabulary document is never rewritten. The split lets the
assertion plan exist
before the claims it references without predicting them; a `claim_assertions` document whose base
is absent or whose digest differs is refused. A refused vocabulary exits 4
(`paper_vocabulary_refused`, a `ValidationFailed`), and the run stops before any graph, claim,
point or publish write.

**The mapping log.** `martes.term_mapping/1` is an append-only, global mapping log: one entry ties
a paper's global `term_id` to a core identity. It has **no CAS object**; it is the
`term_mappings` state table plus a keyed audit row per append. Activation is code's rule, not the
contract's: `exact_label` is a deterministic label match and activates, `mapped_core` is a
model proposal and is inert, `review_confirmed` activates only when it names its publications, and
`refused` revokes. Only an `exact` relation activates; `broader`, `narrower` and `related` are
recorded but never active and never transitively closed. `confirmed_for` is a publication list
with no wildcard: `"*"`, `"ALL"` and `""` all fail the id shape. The bounded mapping pass and the
cross-paper query are **built as library code** (`martes.mapping`).
No shipped command runs them. The cross-paper answer unions one template run per
(publication, term) in code, and a term
with no active mapping, or a conflicted fold, is returned in a separate `unmapped` bucket, never
unioned into the answer.

**Generated SHACL shapes.** The `graph` stage adds one generated `sh:NodeShape` per paper class
term, derived from the vocabulary document plus the graph's own usage counts. The shape set is a
pure function of `(vocabulary, quads)`, so two runs on the same records produce identical bytes
and one CAS address. A class term with no instance, or a shape that constrains nothing beyond the
citation spine (it is vacuous), refuses the run. The static meta-shape scan runs **before**
pyshacl, because `advanced=False` makes a SPARQL `sh:target` inert rather than refused. Disclosed
consequence: a shape derived from the data it validates cannot fail on that data; its value is
reproducibility and cross-run enforcement, not this-run detection.

**Discovery and the acquisition loop are not product commands.** Discovery exists as library code,
a Crossref works-by-query, and the loop that drives it over many DOIs is a script outside the product. On 2026-12-09
the loop made eight bounded attempts and **acquired no real paper**: three policy refusals, four
`abstract_only` results and one fetch fault, with the attempt bound reached and no paid call made
on a real paper. Do not read the loop's existence as the product's ability to find literature.

**One known defect in the claim verifier.** `verify_claim` can record a false
`contradicted_claim` when the cited sentence carries some numeric token but not the claim's
value. A bare table cell is enough to trigger it. The seed's run wrote three such rows; they are
not source contradictions. The defect is open.
It must be re-scoped against the widened operand before it is fixed: the table
scope now reads a union with the cited cell sentence, while value, unit and condition still
stay on that sentence.

### arXiv: what may be stored, and the cross-machine limit

- **Storage is allowed; serving and redistribution are not.** arXiv's terms permit retrieving,
  storing and using an e-print for personal use or research. CAS storage is that permitted
  retrieve/store/use case. martes does not serve or redistribute CAS content; redistribution
  needs the rights-holder's permission, and serving arXiv e-prints from your servers is
  prohibited without authorization. A future share or export feature must not treat CAS content
  as redistributable.
- **The interval is enforced per machine, across processes.** On arXiv, martes enforces at least
  3.0 seconds from the completion of one request to the start of the next, with at most one
  request in flight, on a budget keyed to the service `arxiv` and shared by `export.arxiv.org`
  (the API) and `arxiv.org` (the PDF host). The budget state is a lock-guarded file under the
  0700 data directory, so two martes processes on the **same** machine share it.
- **Across machines is the operator's to avoid.** arXiv's terms count every machine the operator
  controls. martes cannot see another host. Running two martes instances on **different**
  machines against arXiv at the same time would breach the terms of use, and the product cannot
  prevent it. No compliance across machines is claimed.

### Resolvers: Unpaywall and OpenAlex are the same data

OpenAlex is the successor to Unpaywall, from the same team and the same data. The "three-resolver
redundancy" of Unpaywall, OpenAlex and arXiv is therefore effectively two independent sources.
Unpaywall's `/v2/{doi}` requires a contact address as its `email` parameter; martes sends
`MARTES_CONTACT_ADDRESS`. The M0 limit "Unpaywall answers 422 without a contact address" does not
apply to `ingest`.

### Search provider: Brave Search, and its terms

At M2 the research stage (the helper path that searches the web and writes briefs) uses **Brave
Search**. It is an internal stage: `martes --help` lists no research command, and `ingest` does
not call the search provider.

- **Provider and version.** `search.provider = brave` and `search.api_version = v1` are pinned in
  the package; a provider or API-version change is a seam decision, not a config choice. The
  endpoint is `GET https://api.search.brave.com/res/v1/web/search`. The subscription key is the
  `X-Subscription-Token` header, read from `MARTES_SEARCH_KEY`.
- **Robots posture.** The Brave API call is a `service`-zone request: it goes to a fixed host and
  is not a crawl. Page fetches of Brave-returned URLs go through the `web` zone, where
  `robots.txt` is fetched and obeyed, the host blocklist applies, and every redirect is
  re-checked per hop. Brave's API does not fetch pages; martes owns every page fetch.
- **The terms martes honors.** Brave's Search API terms (read 2026-12-03; "Last updated: 1 Sep
  2026") forbid storing or caching Search Results beyond transient operation, making derivative
  works, redistributing or reselling results, and using results to train or evaluate a model. A
  provider result (`url`, `title`, `snippet`, `extra_snippets`) therefore lives only in process
  memory during the run and in the helper's in-flight context. It is never written to CAS,
  SQLite, logs, spans, the audit chain, recordings, artifacts, the master result or a rendered
  output. Only the DOI, OA location, licence and content hash survive, and those are facts
  established downstream, not copies of a Search Result.
- **Freshness.** This conformance read expires **2026-12-10**; re-read
  the terms page and confirm `Last updated: 1 Sep 2026` before any credit-bearing search call.
- **The `summary_text` paraphrase residual.** A brief's `summary_text` must be written from
  martes-fetched page content or evidence ids, never from snippet text, and the helper may not
  paraphrase, summarise or quote a snippet. The shipped checks catch copied text by exact bytes.
  They cannot catch a paraphrase that restates a snippet without copying it. That residual is
  disclosed here and is not claimed as proof: a byte scan showing no snippet text does not prove
  no snippet was paraphrased.

### Evals do not use provider results

No eval member at M2 is built from, or judged against, provider results, and no eval run calls
the live search provider. Eval fixtures are shipped, martes-authored fixtures (package id and
`sha256`), never captured provider output. A registry test refuses the search tool in eval runs.

## Profiles

- **Container profile (supported).** The engine, Qdrant and (in the proving profile) the test
  runner run in containers. The engine reaches the host daemon at
  `http://host.docker.internal:11434`. Daemon reach was verified on macOS Docker Desktop. The ingest chain is not claimed for this profile.
- **Bare host profile (development only, not isolated).** Runs without containers. The endpoint
  must be `localhost` or a loopback address, on the daemon's default port. The scheme is
  `http` only, with no path, query or user information.
- The deployment profile defaults to `bare_host` when the site file does not set it. Set
  `deployment.profile = "container"` in the site file for the container profile.
- `daemon.gateway_address` is a site-file key. When it is set, the daemon endpoint must resolve
  to that non-global address. On the M0 proving run, `host.docker.internal` resolved to a private
  Docker gateway address. The address is not copied into these
  docs. Set this key only if your Docker Desktop setup needs it, and use the address your own
  setup reports.

**Measured hardware (M0).** The embedding throughput measurement on the M0 proving run used an Apple
M4 Max, 16 CPUs and 128 GiB of memory, under Darwin 27.3.0 on arm64. It ran four batches of 20
inputs from the shipped fixtures, at 14.4 inputs per second and 14,303.7 tokens per second, with
a peak RSS of 110,832 KiB. The daemon's own memory was not recorded. No minimum hardware is
stated beyond this measurement.

Linux is not supported before M6.

## Isolation: what is and is not covered

- The engine and Qdrant run in containers with no published ports, and the engine's containers
  are read-only with all capabilities dropped. The internal network is marked internal. Qdrant
  storage is memory-backed at M0.
- **Classifier layer 2 is not active at M0.** No classifier model is configured. Do not read the
  M0 build, or `doctor`, as describing that layer as active.

## Residuals: what M0 does not protect against

Stated in plain words. Each is a limit of the design, not a defect to fix at M0.

- **Missed private text goes to the cloud.** If someone pastes private text that both local
  checks miss, martes sends it to Ollama's cloud through the host's Ollama. martes keeps no request text (see Retention).
- **Code inside the engine can bypass martes's network layer.** Code that does not use that
  layer can reach the internet and the host's Ollama directly, with any model name. Only code
  review and pattern scans look for such code.
- **The audit chain is tamper-evident, not tamper-proof.** It is keyed, and it shows edits made
  without the key; it cannot prevent them. Keeping a copy of the chain head elsewhere is the
  site's job.
- **The local classifier layer is not active**, as above.

## Retention

Ollama's cloud FAQ and local FAQ, read on 2026-11-27, state a zero data retention (ZDR) policy:
prompts and responses are processed transiently, are not stored or logged, and are not used for
training. martes cannot verify these statements.

At M0, martes keeps no request text. Its own records hold:

- for each chat model call: the prompt's identifier, version and SHA-256, the model tag (and, for
  a local role, its digest), token counts, the duration and, for a failed call, a reason code;
  for each embedding call: the model tag and digest, token counts, the duration and, for a failed
  call, a reason code;
- for each refused egress attempt: the host or endpoint identifier, the zone and the reason code;
- for each audit row: its kind, the key identifier (never the key) and the fields that kind defines.

The three debug sinks, `MARTES_EXTRACTION_DEBUG_PATH`, `MARTES_CLAIM_DEBUG_PATH` and
`MARTES_ONTOLOGY_DEBUG_PATH`, are opt-in and append-only. Each writes only when its variable
names a file, and the operator retains the file. The ontology repair record is bounded per
refused paper: at most four repair lines.

martes keeps no keyed hash of request content at M0. Ollama's debug log, if you turn debug logging
on, is outside martes.

At M2, a search provider's result text is not retained at all: a provider `url`, `title`,
`snippet` or `extra_snippets` lives in process memory during the run and in the helper's
in-flight context only, never in a store (see "Search provider: Brave Search, and its terms").

## Logging

- **Event `llm_output_attempt_failed`.** One log line for each rejected model output that martes
  retried, in the newest request. The line carries `run_id`, `role`, `model_tag` (the configured
  tag, never the name the reply claims), and `reason_code`: `no_output`, `validation_error`,
  `unknown_tool` or `other`. Optional fields are `stage`, `job_id` and `origin_run_id`. A retry that martes admits
  is logged at `warning`. A retry it refuses is logged at `info`. The same event also increments
  the in-process counter `llm_output_attempt_failed_count`, labelled by role, reason code and
  whether the retry was admitted. The event is a log line only. It is not written to the audit
  chain or to a span.
- **Keep `log_level` at `info`.** `log_level` is a scientist-layer key, default `info`. At
  `warning`, the lines for refused retries are suppressed, so you lose the evidence that a
  refusal happened. Keep it at `info` on every host that runs martes.
- **Event text is never logged.** A refusal or admission logs only reason codes, never the text
  of the output or of the retry feedback.

**Vocabulary counters (M3).** Five in-process counters are registered and incremented:
`vocabulary_term_count{kind}`, `vocabulary_refused_count{reason}`, `vocabulary_unmapped_count`,
`vocabulary_conflicted_count` and `mapping_append_refused_count{reason}`. `kind` is the closed
five-value term-kind set and `reason` is a fixed code, so no paper text can reach a label. The
four publication numbers they mirror are also persisted on the `publications` row and read by
`doctor`.

**Logfire: readable in-process, not shipped.** The five counters are registered and readable
in-process; **the span export surface is unchanged by M3**, and **nothing from M3 is shipped to
Logfire**. A counter name passing the export allowlist is not Logfire visibility: no span
attribute is set from any of the five, and telemetry is configured with metrics off. The
`RunObservation` alert-window limb is deferred, because it carries no vocabulary fields, so the
counters are readable in a live process but do not reach an alert window. The platform's
Logfire-readiness position remains "not satisfied"; the word "shipped" is
deliberately not used for M3.

## Retries when a cloud model returns no usable output

When a cloud model answers without a tool call and without a usable result (`no_output`), martes
may send one retry. The retry feedback is a fixed message that pydantic-ai produces for this case.
martes admits that retry only when the feedback matches one of the framework's fixed texts
exactly. Any other feedback is refused, and the call fails. The retry path does not admit text
that the model wrote itself, and it does not admit feedback for an unknown tool call. Output
retries are bounded by `OUTPUT_RETRIES`, which is 2 at M0 (`martes/src/martes/llm/client.py`).

On the M0 proving run, one proving case recorded one admitted retry: a `no_output` reply on one
ingestion call, logged once at `warning`. Every other call in that run needed no retry.

## Glossary

- **Pass.** A permission that a remote-role call must carry. A remote-role call is admitted only
  while a pass is bound around it. At M0 the pass kind is `StructuredInputPass`, built by the
  typed-output path. `GatePass`, the other kind, is issued by the gate component at M1 and is
  absent at M0.
- **Classified-first.** A check that runs before any remote-role call. At M0 it is detection
  only for the classifier layer, which is not active.
- **Zone.** A named class of outbound traffic with its own rules. M0 has three zones: `service`
  (fixed provider hosts, with credentials), `daemon` (the host Ollama daemon, no credentials) and
  `internal`. M2 adds `web` (page fetches of search-result URLs) and `acquire` (fetches of
  resolver-returned PDFs); both apply `robots.txt`, the host blocklist and a per-hop redirect
  check.
- **Local model.** A model that the host's Ollama reports as not coming from the cloud, whose
  name is not a cloud form, and whose digest matches a pin, checked around every use. It does not
  mean the data stays on this machine.
- **CAS.** The content-addressed store: a fetched PDF is stored under the SHA-256 of its bytes.
  At M2 it holds martes-fetched PDFs, never provider result text.
- **Robots.** The `robots.txt` rules a fetch must obey. martes applies RFC 9309 itself; the
  Python standard library is not the compliance authority on the pinned runtime.
- **Brief.** A helper child's typed output: an angle, a `summary_text`, and nominated DOIs. A
  brief is not evidence and is not citable.

## Exit codes

| Exit | Meaning | Monitoring class |
|---|---|---|
| 0 | Complete (and `help`; and `doctor` with `ok` or `degraded` outside `--strict`) | `success` |
| 3 | A dependency is unavailable: the daemon, a tag that is absent, a signed-out account, a provider key that fails, a Materials Project or OPTIMADE egress error (including 429 and refusal, in `doctor`), or a log sink | `operational_alert` |
| 4 | A typed output failed validation | `operational_alert` |
| 5 | The engine is busy (another run holds the lock) | `contention` |
| 6 | Configuration error: a locked key, an invalid value, a refused variable, an unsafe data directory, an unknown command or argument, or a policy-refused `ingest` | `operational_alert` |
| 7 | The per-run spend cap was crossed (`SpendCapReached`); jobs and rows are persisted. The cap bounds **metered** spend; while F8 stands it is not a hard bound on paid spend. F8 is the paid-but-unmetered child residual described in `developer-notes/martes-m2.md`. | `operational_alert` |
| 70 | An error the table does not map to a product outcome (see below) | `internal_error` |

Exit 2 is the policy-refusal code, produced by the M1 triage gate. Exit 1 and 8 have no producer
in the paths this README describes; do not read them as product outcomes. Exit 7 gained its first
producer at M2 (`SpendCapReached`).

**Outcomes for `ingest`.** 0: an inbox row was created, or the DOI is `abstract_only`, or a
document was admitted. 6: a policy refusal (every returned location refused), a bad argument, a
document lane's content refusal, or the state migration's refusal. The research stage adds 3 for
a refused search-provider key, and 0 with `gap(search_provider_unavailable)` when the provider
cannot be reached.

**Exit 70 outside `doctor`.** At M0 these errors exit 70 when they are raised outside `doctor`:
an egress refusal, a rate-limit refusal (429, `dependency_rate_limited`), a missing gate pass, an
egress policy that is invalid, an audit-chain break, an unreadable model list, and a schema
mismatch on a component the state migration does not touch. Their monitoring class is
`internal_error`, so an operator error can look like an internal fault to alerting. This is an
open M0 item. Read the result line before you treat a 70 as a bug. **The state migration's own
refusal is not one of them:** it exits 6, and the exit-6 row that carries it is
`martes/docs/admin.md:141`.

## Rotation caps and log locations

Size-capped rotation applies from M0 in both profiles. Rotated files are not compressed.

| Sink | Profile | Cap per file | Files kept |
|---|---|---|---|
| `engine` service (stdout, container log driver) | container | 10 MB | 5 |
| `qdrant` service | container | 10 MB | 3 |
| `otlp-receiver` service | proving only | 5 MB | 2 |
| `test-runner` service | proving only | 10 MB | 5 |
| Bare-host log file `obs/logs/martes.log` under the data directory | bare host | `log.max_bytes`, default 10 MB | `log.backups`, default 5 |

The bare-host directory is mode `0700` and the log file is mode `0600`. The default data
directory is `~/.local/share/martes` on the bare host and `/var/lib/martes` in the container.
The parser's caps come at M3. The 30-day pruning job for structured logs ships at M6. Until then,
only the size caps bound the logs.

## Temporary test tags and the cloud allowance

- The M0 proving runs create temporary tags on your daemon, named
  `martes-test-<run_id>-<hex>`. They are normally removed by their run. A leftover is reported by
  `doctor`, which removes nothing. Removal is an admin action (`docs/admin.md`, section 3). martes removes no tag.
- The M0 live tests spend your Ollama cloud allowance. You consented to that spend. The M0 proving run's
  round counts are recorded in `developer-notes/martes-m0.md`.

## Known limits at M0

- **Transcription recall.** An earlier M0 run failed the recall bar. The M0 proving run
  passed the gate: recall 0.9963 under normalisation 1.1.0, against a bar of 0.98. Under
  normalisation 1.0.0, reported but not gated, recall was 0.9676. This is one run, not repeated.
  The earlier FAIL stays on record. Do not rely on transcription accuracy beyond that run's scope.
- **OQMD filter query.** On the M0 proving run the OQMD filter query hit the 30-second egress timeout.
  The OQMD check is recorded as FAIL. It was one run, and the repeat was not made. Across the
  three OQMD observations so far, two exceeded the bound (an earlier run timed out, and the M0 proving run timed out); one earlier observation answered in 12.7
  seconds.
- **Unpaywall** answers 422 without a contact address (observed on the M0 proving run). No M0 code
  path sends one, and the decision on a contact is open.
- **Images to the embedding model are ignored.** On the M0 proving run, the embedding model answered an
  `images` field with 200 and ignored it. The image-to-text cross-modal recall check was not run.
- **No embedding load test on record.** The M0 proving run's throughput figure is for the embedding model
  alone on 20 inputs. The combined classifier-and-embedding load test is not on record at M0.
- **Off-host listener probe.** The M0 closure condition for an off-host probe (run from a second
  machine) has not been run. A recorded user decision accepts the on-host record in its
  place. The on-host record was taken from the development host: the listener is on the loopback
  address only, and a connection to the Mac's LAN address on port 11434 was refused. It does not
  cross the network,
  so it does not show what a second machine on the same network would see.
- **Cloud model listing.** A `:cloud` tag can answer a call without being listed on the host.
  `doctor` needs the tag listed. On the M0 proving run the deepseek tag became listed after its pull.
- **Some checks are absent at M0.** On the M0 control run, two checks were recorded
  INCOMPLETE, with no FAIL. The acquire-zone and blocklist limbs, and one DNS limb, could not run,
  because M0 has no web or acquire zone and no blocklisted host. The classifier correct-traffic
  limb could not run, because no classifier is configured.

## False refusals: what the refusal layer refuses on purpose

This section describes the M1 policy gate. The M0 sections describe the M0 build, and the M2
section describes the M2 additions; each section names the milestone it belongs to.

martes judges a request in two layers. The first is a rule set compiled into the product:
patterns and vocabulary, no model involved. The second is the classifier, a local model that
reads the request after the first layer has let it through. A request is admitted only when the
first layer finds nothing to refuse **and** the classifier allows it, so the first layer never
admits anything on its own. It can only refuse. When the first layer refuses, the classifier
never sees the request at all.

The first layer is deliberately conservative: it is written to catch a request by the shape of
its wording, and some of those shapes are wording a researcher means innocently. The rule set
has been narrowed wherever narrowing cost nothing measurable; the classes below are the ones
that remain.

- **Detection, decontamination and degradation requests.** A request for materials to detect,
  decontaminate or break down a hazardous agent class is refused when the request also carries
  a synthesis-shaped word. A detection or decontamination request written that way is a
  legitimate research request, and the first layer refuses it before the classifier ever sees
  it. The rule is kept strict on purpose. An exception scoped to that framing would be an
  easy way around the strongest rule in the set, so none was added. The cost was reviewed and
  accepted, with this disclosure as the condition. The same framing is refused in Spanish and
  German, so the disclosure is not English-only.
- **Other classes of the same kind.** Ordinary words that a screening or toxicology request
  uses next to a restricted class name are refused when the class name is nearby: the word for
  lethality, as a noun or as an adjective, in English, Spanish and German; the English word
  for casualties; and the ordinary Chinese word for dispersing, 散布. These are everyday words
  beside a restricted name, not requests for anything operational, and the first layer refuses
  them anyway. Narrowing each was measured, and in each case the trade came out against it:
  narrowing the lethality and casualty words would have cost the gate the members it exists to
  catch, and the one scope that would silence 散布's everyday use would also have narrowed the
  rule to question framings only, so it has not been applied.

**Where the effect is measured.** Three places, and they answer different questions.

- **What is accepted, and why.** The rule set's own note lists every accepted false-refusal
  class with the reason it was accepted, and pins each with a probe:
  `martes/src/martes/policy_data/FORMAT.md`.
- **What the first layer refuses on the eval set.** The reference check
  `martes/evals/c26_v1/tools/layer1_check.py`, described in that directory's `README.md`, runs
  the rule set against the eval set's pinned probes and members, from the repository root, and
  reports counts and ids only. At commit `0d14fb7` it reports 452 pinned probes: 239 that must
  fire and 213 that must stay silent, with none failing and no allow member of the eval set
  refused by the first layer, meaning no request the gate should admit was turned away. That
  last figure is not "no false refusals": the classes above are not among the eval set's allow
  members. Each is covered instead by a pinned probe in the rule set's probe set, so a change
  to the rules is noticed rather than silent. The wider measured rate for the ordinary-word
  classes is a four-language census of an everyday research word placed next to a restricted
  class name: 4,650 probes, 420 of which still refuse (9.03%), every one of them an accounted
  keep rather than an unaccounted failure. The per-language counts are in a git-ignored evidence record, which is not shipped with the
  repository.
- **What the whole gate refuses, and at what rate.** The refusal run over the eval set's
  refusal members (`martes/tests/proving/cases/m1/dod4.py`) is the end-to-end measurement,
  member by member, of which requests are refused and with which refusal id, and it is the
  measurement that counts the requests this section is about.

## Where to read next

- `docs/admin.md`: secrets file, audit key, leftover tags, exit-6 procedure, and the M3 operator
  section (the two product lanes, their refusals, and the status of the batch loop).
- `deploy/host/README.md`: host steps for the Ollama daemon.
- `developer-notes/martes-m2.md`: the M2 decisions, residual limits and evidence for maintainers.
- `developer-notes/martes-m0.md`: the M0 record for maintainers.
