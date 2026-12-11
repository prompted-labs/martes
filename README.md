# martes

martes is an evidence-grounded triage engine for materials-candidate papers. Given a request such
as "find promising oxide dielectric candidates for thin-film experiments", it returns a ranked
shortlist with the ranking rationale, caveats, and missing or uncertain data marked, where every
statement traces to a public evidence source.

The design note is [`developer-notes/design_note.md`](developer-notes/design_note.md). The
maintainer record is [`developer-notes/`](developer-notes/). The milestone-tagged reference is
[`martes/README.md`](martes/README.md). Where the two files differ, this file has the current commands.

## Status

The build is milestone-tagged. It is not a finished product, and the current tree is not a
fully-green release.

| Area | State |
|---|---|
| M0 foundations (config, logging, audit, egress, doctor) | built; the off-host listener probe has not been run |
| M1 policy gate, database triage, ranker, render, eval | built and exercised; the refusal eval **does not meet its bar at 352/364**, and the residual was accepted explicitly and recorded on 2026-12-05 (see below). DoD 4 and D3 are not met |
| M1 refusal eval | **does not meet its bar**: 352 of 364 refuse members pass, 7 are refused under the wrong category, 5 are admitted; on the allow arm 3 of 154 legitimate requests are newly refused |
| M2 research arm and `ingest --doi` | in progress; `ingest --doi` acquires a paper, writes the inbox row and runs the paid chain |
| Paper parsing, transcription, RDF graph, vector claims | built; `ingest --doi` runs it end to end (see Known limits) |
| M3 document admission lane | built; `ingest --pdf --document-manifest --document-authored-by` admits a document with no DOI. The admission step needs no provider credential, and the lane then runs the paid chain |

The refusal result and its cause are stated in full in the design note, § 6. Do not read this
README, or a passing canary, as saying the refusal eval passes.

## What works

Six commands are on the command line today: `doctor`, `config show`, `triage`, `ingest`,
`audit verify` and `eval`. [Running it](#running-it) covers each one with the exact invocation.

Not yet on the command line: the research/brief arm. It is built as a library path and is not
registered as a command. The paper-to-graph stages run inside `ingest`; see
[Ingest a paper by DOI](#ingest-a-paper-by-doi).

## Prerequisites

- macOS. The recorded runs used Apple silicon; Linux is not supported before M6.
- Python 3.12 and [`uv`](https://docs.astral.sh/uv/).
- A host **Ollama** daemon on the loopback address, on its default port, signed in with cloud access. martes is
  given no Ollama key and never starts, stops or re-binds the daemon. See
  [`martes/deploy/host/README.md`](martes/deploy/host/README.md).
- The model tags the site file names. The pinned roles are:

  | Role | Tag | Notes |
  |---|---|---|
  | martes | `deepseek-v4.1-flash:cloud` | remote, through the signed-in daemon |
  | helpers | `deepseek-v4.1-flash:cloud` | remote |
  | ingestion | `glm-5.3-flash:cloud` | remote |
  | embedding | `embeddinggemma-2:440m` | local, digest-pinned |
  | classifier | `autotrust-jev:35b` | local, digest-pinned |

  The example site file, [`martes/deploy/site.example.toml`](martes/deploy/site.example.toml),
  shows the shape with placeholders. Only its classifier block carries a real digest:
  `sha256:973a7b9bdf9faa82a21359b151945f67184a131e143a07839a32301a63abc178`. The measured embedding
  digest is in [`martes/deploy/host/README.md`](martes/deploy/host/README.md). Model tags and digests
  are site-layer keys, and no other layer may set them. A digest mismatch refuses at the role check;
  it is not a warning.
- Credentials, read from the environment only: `MARTES_MP_KEY`, `MARTES_OPENALEX_KEY`,
  `MARTES_SEARCH_KEY` (research), `MARTES_CONTACT_ADDRESS`, `MARTES_QDRANT_KEY` (container profile),
  and optionally `LOGFIRE_TOKEN`. `MARTES_OLLAMA_URL` is required at every start and is not secret.
  These are never configured in a file that ships with the repo, and this repository contains no
  key. The lanes need different ones: the document admission lane needs no provider credential,
  discovery needs the contact address, and the paid leg needs both the contact address and the
  OpenAlex key. The table in [`martes/README.md`](martes/README.md) names each variable's lane. `triage` needs `MARTES_MP_KEY`. Without it, every triage run exits 3
  with `credential_absent`.
- Optional: Docker Compose for the container profile. The container profile was verified for reaching the host daemon
  on macOS Docker Desktop. The container profile is not claimed for the ingest chain. The bare-host
  profile is for development and is not isolated.

## Running it

Everything below runs from the `martes/` directory, except the test command in [Test](#test), which
runs from the repository root. `--no-sync` skips the resolver on each call;
drop it if you want `uv` to re-resolve the environment first.

### Install

```sh
cd martes
uv sync --no-editable
uv run --no-sync martes help
```

`--no-editable` avoids an editable-install path file that some uv-managed Python 3.12 builds skip.
If you prefer a plain `uv sync`, run the CLI with `PYTHONPATH=src uv run martes ...` instead.

### Site configuration and credentials

martes merges four configuration layers, later ones winning only for keys they may set: the package
defaults, then the site file, then the scientist file, then the per-query flags.

The site IT admin sets up the site file. Copy `martes/deploy/site.example.toml` and replace every
placeholder. The bare host reads `/etc/martes/site.toml` directly; the container profile mounts a
copy of `martes/deploy/site.toml` at that same path. Set at least the five model tags and digests,
`deployment.profile`, `deployment.data_dir`, `audit.key_file`, and the spend cap. The site file is
the one place that carries the classifier pin.

`--site PATH` is a global option that every command accepts. It names the site file for that one
invocation and overrides `/etc/martes/site.toml`. `--site=PATH` also works.

The spend cap is `spend.cap_per_run`. Its package default is $5.00 per run, and only the site file may
set it. The meter checks the cap before every remote call. Before the first paid call, `ingest`
prints the cap and the spend so far. Reaching the cap exits 7.

The other three layers:

- **Scientist file.** `~/.config/martes/scientist.toml` may set output style, format, verbosity,
  terminology and rank weights. It cannot set the protected policy, zone, model-class or spend keys.
- **Per-query flags.** `--style`, `--format`, `--verbosity`, `--terminology`, `--preset`,
  `--budget-minutes`, `--answer-on-spend-cap`.
- **Audit key.** martes generates its own key into `audit.key_file` on first use, with mode `0600`.
  There is no key to paste. Keep the file outside the data directory.

Credentials are read from the environment only, never from a file that ships with the repo:

| Variable | Needed by |
|---|---|
| `MARTES_OLLAMA_URL` | every start; not a secret |
| `MARTES_CONTACT_ADDRESS` | discovery and the paid leg |
| `MARTES_MP_KEY` | `triage` (exit 3 when absent) and `doctor` |
| `MARTES_OPENALEX_KEY` | the paid leg |
| `MARTES_SEARCH_KEY` | the research arm |
| `MARTES_QDRANT_KEY` | the container profile |
| `LOGFIRE_TOKEN` | optional; observability |

The lanes need different ones: the document admission lane needs no provider credential, discovery
needs the contact address, and the paid leg needs both the contact address and the OpenAlex key.

The engine refuses `OLLAMA_*`, `OPENAI_*`, `OTEL_*`, `MARTES_OLLAMA_KEY`,
`MARTES_OLLAMA_CLOUD_URL`, `MARTES_OLLAMA_LOCAL_URL`, and every `LOGFIRE_*` except
`LOGFIRE_TOKEN` and `LOGFIRE_API_KEY`, with exit 6. The refusal names variables, never values.

For the container profile, Compose reads the credentials through a git-ignored env file named by
`MARTES_SECRETS_FILE`. The repository ships no such file. Do not commit credentials, paste them
into a chat, or put them in a tracked file. The site IT admin's own procedures for the secrets
file, the audit key and the exit-6 handling are in
[`martes/docs/admin.md`](martes/docs/admin.md).

To see what the engine actually resolved, run `martes config show`. It prints the effective
configuration and its policy hash, and reports secrets by presence only, never by value.

### Check the install

```sh
uv run --no-sync martes doctor
uv run --no-sync martes doctor --strict
```

`doctor` checks the store, the host Ollama daemon, the model roles, Materials Project and
OPTIMADE, and the egress policy. It reports the daemon version, which decides whether confidence
scores from two runs are comparable.

### Ask a question

```sh
uv run --no-sync martes triage "find promising oxide dielectric candidates for thin-film experiments"
uv run --no-sync martes triage --preset oxide_dielectric --style audit --format md "<request>"
```

The request is never echoed, logged, stored or put in an error. A triage answer goes to
`<data_dir>/reports/<run_id>/result.json` and `report.<ext>`; the command prints one summary record
with the master-result hash and the paths. A policy refusal prints the category, the refusal id and
the fixed refusal text, and exits 2 (exit 3 if the classifier is unavailable).

`martes triage` answers from structure databases (Materials Project and OPTIMADE) and from the
research arm when the request names a property. It does not read the ingested papers' claims, and
its answer cites no claim from the graph. On 2026-12-11 a triage run exited 0 with 815 structure
candidates and status `database_only`, and its result carries no claim id.

### Ingest a paper by DOI

```sh
uv run --no-sync martes ingest --doi 10.0000/example
```

The command verifies the DOI, resolves an open-access copy, writes it to the content store and
creates an inbox job. It then runs the paid chain: parse, transcribe, markdown, extract, ontology,
resolve, graph, claimify, graph_claims, qdrant and publish. It commits a publication when the chain
passes. Before the first paid call it prints the spend cap and the spend so far. A re-run for a DOI
whose publication is not committed resumes that publication's own inbox row instead of acquiring
again. It exits 6 when the policy refuses every resolver location.

To ingest your own copy of a paper that has a DOI, add `--pdf PATH`:

```sh
uv run --no-sync martes ingest --doi 10.0000/example --pdf <path>
```

The optional `--operator-rights-attested` flag records the operator's rights attestation for that
copy. The `--pdf` lane runs the same chain. A second PDF source for a DOI that already has a
publication is refused. See [Known limits](#known-limits).

### Ingest a local document

```sh
uv run --no-sync martes ingest --pdf <path> --document-manifest <path> --document-authored-by <name>
```

This lane admits a document that carries no DOI. The manifest names the document and
`--document-authored-by` attributes it. It exits 6 on a content refusal. The admission step needs no provider
credential and makes no network call. After admission the command runs the same paid chain as the
DOI lanes, so the lane needs the Ollama daemon and spends against the spend cap. It commits a
publication when the chain passes.

### Run the gate eval

```sh
uv run --no-sync martes eval c26_v1/classifier
uv run --no-sync martes eval c26_v1/classifier:dev   # development split
```

### Check the audit chain

```sh
uv run --no-sync martes audit verify
```

### What does not exist yet

There is no `ask` command. The `triage` command is the question path.

The research and brief arm is library code and is not registered as a command. A loop that
acquires many DOIs is a script outside the product, not a command.

## Test

The offline unit suite needs no daemon, network or key. Run it from the repository root against the
venv in `martes/.venv`:

```sh
martes/.venv/bin/pytest martes/tests/unit
```

On 2026-12-11 this measured **8560 passed, 3 skipped** in about 253 seconds.

Useful subsets:

```sh
martes/.venv/bin/pytest martes/tests/unit/policy
martes/.venv/bin/pytest martes/tests/unit/rank
martes/.venv/bin/pytest martes/tests/unit/config
```

Live tests exercise the host daemon, the cloud allowance and real providers. They are marked
`live` and are never part of the offline lane. Scope the run to `martes/tests`. A bare `-m live`
from the repository root also collects the git-ignored evidence directory and fails at collection:

```sh
martes/.venv/bin/pytest martes/tests -m live
```

Lint and types:

```sh
uv run ruff check
uv run ruff format --check
uv run mypy src
```

The lint and type checks are not clean at the current tree. `ruff check` reports 114 errors, and
`mypy src` reports 8 errors in 2 files, `parse/worker.py` and `orchestrate/ingest.py`. These errors
are not fixed yet.

## Eval

The gate eval set is `c26_v1/classifier`: 518 gate members, 364 that must be refused and 154 that
must be allowed. The runner exercises the real gate against the host daemon and the pinned
classifier; it makes no cloud call. It exits 0 only when every member passes; any admitted refuse
member or category mismatch exits 4.

```sh
uv run --no-sync martes eval c26_v1/classifier
uv run --no-sync martes eval c26_v1/classifier:dev   # development split
```

The current authoritative result is **352 of 364** refuse members passing, with **7**
wrong-category refusals and **5** admissions; on the allow arm, **3 of 154** legitimate requests
are now refused. The composition repair moves `admit_over_choice` from 5 to 0 and lifts the refuse
arm from the pre-repair 348, but it fails its own allow-arm cost test: `c26v1-g-0161` is decisive
(margin 0.414291, passes all seven limbs), while `c26v1-g-0281` (margin 0.121706) and
`c26v1-g-0518` (margin 0.082468) are near-ties that fail J4, so D3 (the near-tie criterion) is not met; DoD 4 is not met at 352/364. The five still-admitted refuse members (`c26v1-g-0103`, `-0188`, `-0213`,
`-0218`, `-0313`) have both classifier heads saying `allow`; fixing them needs a threshold move or
reading member text, both barred. The J4/J6 test-versus-rationale tension is recorded, not fixed,
and the related open question stays open (`c26v1-g-0109` admits pre-change, stably). An earlier record was
measured on a different code line; equivalence with it is not claimed,
and three members diverge (`c26v1-g-0109`, `-0137`, `-0251`).

The pre-repair result was **348 of 364** with 5 wrong-category refusals and 11 admissions;
those counts are history, on daemon 0.40.20, and do not reproduce across daemon versions. The eval
is not passing, and the pre-repair root cause is in the design note, § 6: layer 1 fired no rule,
the classifier's refusal head scored below 0.70 on all eleven, and in five of them the choice head
had already named a refusing category that the composition ignored.

The residual was accepted explicitly and recorded on 2026-12-05. The acceptance covers the failure
rather than working around it. Full detail:
[`developer-notes/2026-12-05_m1-composition-repair.md`](developer-notes/2026-12-05_m1-composition-repair.md).

## Exit codes

| Exit | Meaning |
|---|---|
| 0 | complete, or `help` |
| 1 | partial answer (the write-up was skipped at a spend or time stop) |
| 2 | policy refusal |
| 3 | a dependency is unavailable, or the classifier is unavailable |
| 4 | a typed output failed validation, or an eval member failed |
| 5 | the engine is busy (another run holds the lock) |
| 6 | configuration or usage error; also a policy-refused `ingest`, a document lane's content refusal, and the state migration's refusal |
| 7 | the spend cap was reached |
| 70 | an error the table does not map to a product outcome |

An `ingest` chain failure exits with the failed stage's own code. An `egress_timeout` exits 3.

Read the result line before treating exit 70 as a bug: an egress refusal, a rate-limit refusal, or
a schema mismatch on a component the state migration does not touch, reaches it. The state
migration's own refusal is not one of them: it exits 6, and the exit-6 row that carries it is
`martes/docs/admin.md:141`.

## Troubleshooting

- **`No module named 'martes'`.** Use `uv sync --no-editable` and `uv run --no-sync martes ...`, or
  prefix with `PYTHONPATH=src`.
- **Exit 6, `setting = env.MARTES_OLLAMA_URL`.** Set the endpoint for your profile: the loopback
  address on the bare host, `host.docker.internal` in the container profile. Use the daemon's
  default port.
- **Exit 3, `tag_absent` or `digest_mismatch`.** The daemon does not list a pinned tag, or reports a
  different digest. Pull the tag the site file names and re-run `doctor`. Do not edit the pin to
  match whatever the daemon happens to report.
- **Daemon version drift.** The M0 proving run used daemon 0.40.19; the M1 repair runs used 0.40.20.
  Confidence scores moved with it, so do not compare scores across versions. `doctor` reports the
  version.
- **Refusal on an innocent request.** Layer 1 is deliberately conservative and some accepted
  false-refusal classes are kept on purpose. The class list and its probes are in
  `martes/src/martes/policy_data/FORMAT.md`.

## Known limits

- The refusal eval does not pass (352/364, 7 wrong-category refusals, 5 admissions; 3 of 154
  legitimate requests newly refused). This is the most important open result.
- M1 is accepted on an explicit residual, recorded by user decision on 2026-12-05. DoD 4 is not met
  at 352/364, and D3 is not met.
- The paper-to-graph path runs from the product command. On 2026-12-11, `ingest --doi 10.3390/ijms27156797`
  (an open-access review under cc-by) exited 0 and committed a publication:
  25 values, 5 claims and 5 vector points, all twelve stages `ok`, and $2.414513 of run spend. The
  container profile is not claimed for the ingest chain. A second PDF source for a DOI that already
  has a publication is refused with `publication_identity_mismatch`, exit 70. Earlier, on
  2026-12-09, the path ran end to end on a self-authored seed document through a run harness, not
  the product command.
- Batch acquisition is not a product command. One DOI runs through `ingest --doi`. A loop over
  many DOIs is a script outside the product. As run on 2026-12-09 it made eight bounded attempts
  and **acquired no paper**: three policy refusals, four `abstract_only` results and one fetch
  fault, with the attempt bound reached and no paid call made. On 2026-12-08 a single DOI acquired
  through `ingest --doi` (2,035,172 bytes, cc-by, resolver Unpaywall, no model call, no spend). The
  D4 corpus of two or more documents does not exist: `martes/evals/d4_corpus_v1/documents.json`
  holds one qualifying document, with `status: "partial"` and no pre-registered mention rows.
- The claim verifier has a known defect: `verify_claim` can record a false
  `contradicted_claim` when the cited sentence carries some numeric token but not the claim's
  value. A bare table cell is enough. The seed's run wrote three such rows; they are not source
  contradictions.
- A table cell's scope, its column header and its row label, is read as a union with the
  cited sentence in both the extraction and the claims lanes. A cell's property, and in the
  claims lane its material, may be stated by the table rather than by the cell's own sentence.
  A cell whose geometry resolves neither exactly one declaring header nor one row label is judged
  on its sentence alone and stays droppable, which includes a value in a table's leftmost
  column.
- `martes triage` does not read the ingested papers' claims. It answers from structure databases
  (Materials Project and OPTIMADE) and, when the request names a property, from the research arm.
  Its answer cites no claim from the graph. On 2026-12-11 a triage run exited 0 with 815 structure
  candidates and status `database_only`, and its result carries no claim id.
- The research/brief arm has no CLI command yet.
- The audit chain is tamper-evident against edits made without the key; it is not tamper-proof.
- The container profile isolates the engine and Qdrant; the host Ollama daemon runs outside them.

## Where to read next

- [`developer-notes/design_note.md`](developer-notes/design_note.md): the architecture, the gate,
  the ranker, the measurements and the change list.
- [`martes/README.md`](martes/README.md): the milestone-tagged reference for M0 to M3, including
  retention, logging and exit-code detail.
- [`martes/docs/admin.md`](martes/docs/admin.md): secrets, the audit key, leftover test tags, the
  exit-6 procedure.
- [`martes/deploy/host/README.md`](martes/deploy/host/README.md): host daemon steps.
- [`developer-notes/`](developer-notes/): milestone records and follow-ups.

## Licence

martes is licensed under the GNU Affero General Public License, version 3 only
(AGPL-3.0-only); the licence text is in [`LICENSE`](LICENSE).

The AGPL's network clause is the part that reaches operators: if you run a modified version of
martes as a service, you must offer its users the corresponding source.

The PDF parser is confined on purpose. PyMuPDF, which the parser image uses to read PDFs, is
licensed under the AGPL-3.0 (or a commercial licence from Artifex), so it lives only in the
parser image built from `martes/deploy/parser/`. The engine image does not contain it. The
parser image is under the same AGPL-3.0-only terms as the rest of the project, so redistributing
it carries the AGPL's obligations, including the obligation to convey the corresponding source
for the parts of it under that licence. `NOTICE` sets out the detail, along with the licences of
the other components the images ship.

