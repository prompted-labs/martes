# Admin guide: martes

Scope: the M0 admin part (sections 1 to 8) and the M3 operator part below. Later milestones add their own sections. For the reader overview, see `martes/README.md`; for the host daemon, `deploy/host/README.md`.

Status: **M0 final text, plus the M3 operator section.** The M0 proving run is the reference record for the M0 figures in section 6.

## Who runs which commands

- The admin runs every command in this guide. martes never runs `ollama pull`, `ollama run`, `ollama rm`, `ollama stop`, a daemon restart, or any service-manager command. Those steps stay with the admin.
- The admin never pastes a key into a chat.

## 1. The secrets file

- Path: `martes/deploy/.env`. Git-ignored and excluded from image builds.
- Mode: `0600`.
- `MARTES_SECRETS_FILE` names the file for compose and the engine. Its value is in
  `martes/README.md`, Prerequisites.
- The engine refuses `OLLAMA_*`, `OPENAI_*`, `OTEL_*`, `MARTES_OLLAMA_KEY`,
  `MARTES_OLLAMA_CLOUD_URL`, `MARTES_OLLAMA_LOCAL_URL` and every `LOGFIRE_*` variable except
  `LOGFIRE_TOKEN` and `LOGFIRE_API_KEY` (which is cleared and never read), in the engine's
  environment. Keep them out of the file. The host daemon's own settings (for example
  `OLLAMA_HOST`) are set in the daemon's environment, not in this file.

## 2. The audit key

The key lives only in the file named by `audit.key_file`. It is not read from the environment and
has no command-line form: `MARTES_AUDIT_KEY` is retired. If it is set, it is reported by presence
only and never read.

- **Bare host.** The default file is `~/.config/martes/audit.key`. martes generates it on first
  use with mode `0600`, creating the directory `0700` when it is missing. There is no key to
  generate or paste.
- **Container.** The compose file bind-mounts a host file at `/run/secrets/martes_audit_key`.
  The default host path is `martes/deploy/secrets/audit.key`; `MARTES_AUDIT_KEY_FILE` overrides
  it. Create that file yourself, empty and mode `0600`, before the first start; martes fills it
  in place. The mount uses `create_host_path: false`, so the file must already exist.
- The key file must lie outside the data directory. An existing key file is never replaced. One
  that is unreadable, malformed, not a regular file, or readable by anyone but its owner is
  refused.
- The chain is keyed by this key. It is tamper-evident against edits made without the key; it is
  not tamper-proof. Keeping a copy of the chain head elsewhere is the site's job.

## 3. Leftover test tags

The M0 proving runs create temporary tags named `martes-test-<run_id>-<hex>` on your daemon. A run
normally removes its own tags. If one survives, `doctor` reports it under `leftover_tags` with
`action: report_only` and `removed: 0`. `doctor` never removes anything.

**Check before removing.** A tag may be removed only when all of these hold:

1. Its name matches `^martes-test-<run_id>-[0-9a-f]+$`, with the run id taken from the tag's own
   creation record.
2. The creation record is a `test_tag_created` row in the audit chain, and the chain verifies.
   A name with no such row is not yours to remove. Report it and stop.
3. The tag's current digest, as the daemon reports it, equals the digest in that creation row.
   If the tag was re-pointed, the digest must equal the latest recorded digest (a
   `test_tag_repointed` row).

**Reading the creation row.** There is no product command for this. The removal logic lives in
`martes/tests/admin/`, which enforces these checks in code. By hand, you can read the row
yourself. Use a read-only query on the bare-host data directory (`~/.local/share/martes` by
default):

```sh
python3 -c "import sqlite3,sys; c=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro', uri=True); [print(r) for r in c.execute(\"SELECT seq, ts, run_id, fields_json FROM audit_chain WHERE kind = 'test_tag_created' ORDER BY seq\")]" ~/.local/share/martes/martes.sqlite3
```

Each row's `fields_json` holds `tag_name` and `digest`. The `audit_chain` table is append-only
and holds the chain that `doctor` verifies: its store check reports `audit_chain_verified: true`
when the chain is intact. The query above does not work on the container profile's data volume,
and this guide does not cover reading that volume.

Compare the row's `digest` with the tag's current digest as the daemon's model list reports it.
The daemon may prefix the value with `sha256:`; compare the 64-character hexadecimal part only.

**Remove.** Once all three checks pass:

```sh
ollama rm martes-test-<run_id>-<hex>
```

One name per invocation. The vendor documents `ollama rm` as the removal command. Whether it
removes only the local stub of a `:cloud` entry is unverified.

Never remove a tag that fails any check, and never remove a model that is not a test tag.

## 4. The exit-6 procedure

Exit 6 is a configuration or usage refusal: a locked key, an invalid value, a refused variable,
an unsafe data directory, an unknown command or argument, a policy-refused `ingest`, a document
content refusal, or the state migration's refusal. The CLI writes one result line with these
fields: `status`, `error_type`, `setting`, `layer`, `reason_code`, `exit_code`, `monitoring_class`.

1. Read the result line. Note `setting`, `layer` and `reason_code`. It never carries a value.
2. If the result is a locked-key refusal, it also reports `audit_row`: `written` or
   `not_written`, with an `audit_reason_code` when not written. Keep the result line.
3. Fix the named setting in the file or the environment it came from. Do this **only when the
   result names a configuration fault.** A content or state fault has none; see the operator part.
4. Re-run. If the same code returns, stop and report the result line, not the environment.

Do not widen `OLLAMA_HOST` or change the daemon's bind to get past an exit 6.

## 5. The container-reach failure procedure

The container-reach check confirms that the engine reaches the host daemon through
`host.docker.internal`.

If it fails:

1. Stop. Do not start another live run.
2. Report the failing check and its result line.
3. Never widen `OLLAMA_HOST`, and never change the daemon's bind.

## 6. Doctor: options, outcomes and exit codes

- `martes doctor` takes one optional argument, `--strict`. Any other argument exits 6
  (`argument_unknown`).
- The summary outcome is `failed` if any check failed, else `degraded` if any check printed a
  degraded line, else `ok`.
- `degraded` applies only to the OPTIMADE `/v1/info` probe, when it timed out while waiting for
  the response or reading the body over a verified TLS connection with no redirect, or when the
  provider answered 5xx with no redirect followed. Every other fault in that probe fails.
- Without `--strict`, a degraded line exits 0. With `--strict`, it exits 3.
- `doctor` exits with the code of its first failed check. Materials Project and OPTIMADE egress
  errors exit 3, including 429 rate limits and egress refusals. A wrong or removed key exits 3. An
  unreachable daemon exits 3. An absent tag exits 3 inside `doctor`, with reason `tag_absent`.
- On the M0 proving run, `doctor` was run five times: once positive (exit 0), and once each with a
  wrong key, a removed key, an unreachable daemon and an absent tag (each exit 3). `--strict` and
  the `degraded` outcome did not occur live.

## 7. Exit codes the admin will see

| Exit | Meaning |
|---|---|
| 0 | Complete (and `help`; and `doctor` with `ok`, or `degraded` without `--strict`) |
| 3 | A dependency is unavailable (daemon, absent tag, signed-out account, a failing provider key, a provider egress error inside `doctor`, or the log sink) |
| 4 | A typed output failed validation |
| 5 | The engine is busy (lock held) |
| 6 | Configuration or usage error (see section 4); also a policy-refused `ingest`, a document lane's content refusal, and the state migration's refusal (see the operator part) |
| 7 | The per-run spend cap was reached. `ingest` prints the cap before its first paid call; see the operator part |
| 70 | An error the table does not map to a product outcome. Outside `doctor` this covers an egress refusal, a 429 rate limit, a missing gate pass, an invalid egress policy, an audit-chain break, an unreadable model list, and a schema mismatch on a component the state migration does not touch. Its monitoring class is `internal_error`. Read the result line before treating it as a bug. This is an open M0 item. |

Exit 1, 2 and 8 have no M0 producer; exit 2 came with the M1 policy gate and exit 7 with the M2
spend cap.

## 8. Logs and rotation

Size caps apply from M0 (the table is in `martes/README.md`).

- Container profile: `engine` at 10 MB by 5 files, `qdrant` at 10 MB by 3. In the proving
  profile, `otlp-receiver` at 5 MB by 2 and `test-runner` at 10 MB by 5.
- Bare host: `obs/logs/martes.log` under the data directory (directory mode `0700`, file `0600`),
  capped by `log.max_bytes` (default 10 MB) and kept to `log.backups` files (default 5).
- The 30-day pruning job ships at M6. Until then, rotation is size-only.

**Event `llm_output_attempt_failed`.** When a cloud model's output is rejected and martes retries
it, the engine writes one line with `run_id`, `role`, `model_tag`, `reason_code` (`no_output`,
`validation_error`, `unknown_tool` or `other`), and optional `stage`, `job_id` and `origin_run_id`.
A retry that martes admits is logged at `warning`; a refused retry is logged at `info`. The event
is a log line and a counter (`llm_output_attempt_failed_count`), not an audit row.

**Keep `log_level` at `info`.** `log_level` is a scientist-layer key, default `info`. At
`warning`, refused-retry lines are suppressed, and you lose the record that a refusal happened.
Do not raise it on any host that runs martes.

Retention statements, and what martes does and does not keep, are in `martes/README.md`.

## The M3 operator part

This part covers the credentials each command reads, the three ingest lanes, the spend cap, the
refusals, and what `triage` and batch acquisition do and do not do. Sections 1 to 8 cover M0.

### Credentials by command

| Command or step | Variables | Notes |
|---|---|---|
| Every start | `MARTES_OLLAMA_URL` | Required. Not a secret. |
| `triage` and `doctor` | `MARTES_MP_KEY` | Without it, every `triage` run exits 3 with `credential_absent`. |
| `ingest --doi`, DOI acquisition and the paid chain | `MARTES_CONTACT_ADDRESS`, `MARTES_OPENALEX_KEY` | Without the contact address, `ingest` refuses with `credential_absent`. The address goes to Crossref and Unpaywall, and never into a web or acquire request. |
| Document lane, admission step | none | Makes no network call. The lane then runs the paid chain, so the Ollama daemon must be up. |
| Crossref discovery (library code, not a command) | `MARTES_CONTACT_ADDRESS` | Needs nothing else. |

### The three ingest lanes

`martes ingest` has three lanes. Each lane runs the paid chain after admission, so each needs the
Ollama daemon and spends against the spend cap. The container profile is not claimed for the
ingest chain.

- **The DOI lane.** `martes ingest --doi DOI` verifies the DOI through Crossref and OpenAlex,
  resolves an open-access location, fetches it under the `acquire` zone, stores the PDF in the
  content-addressed store, and writes one inbox-job row. It then runs the paid chain and commits a
  publication when the chain passes. It writes a `martes.result/2` document at
  `<data_dir>/reports/<run_id>/result.json` (directory 0700, file 0600, never overwritten). A DOI
  with no open-access location is recorded `abstract_only` and exits 0. A DOI whose every returned
  location is refused exits 6.
- **A re-run for a DOI.** If the DOI's publication is not committed, a re-run resumes that
  publication's own inbox row instead of acquiring again.
- **The DOI lane with the operator's own PDF.** `martes ingest --doi DOI --pdf PATH` runs the same
  chain on the operator's own copy of a paper that has a DOI. `--operator-rights-attested` records
  the operator's self-declared attestation of rights to those bytes. It is attested, not verified,
  and the document lane refuses it. A second PDF source for a DOI that already has a publication is
  refused with `publication_identity_mismatch`, exit 70.
- **The document lane.** `martes ingest --pdf PATH --document-manifest PATH --document-authored-by NAME`,
  with **no DOI at all**. The manifest is a pre-registered JSON file with exactly six keys:
  `schema` (`martes.document-origin/1`), `kind` (`synthetic`), `document_id` (`doc_` plus 32
  lowercase hex characters), and the three digests `pdf_sha256`, `title_sha256` and
  `abstract_sha256`. The lane compares the document's bytes and text against it. It then writes one
  inbox row and one `summary` record carrying `origin` and `document_id`, with **no `doi` key at
  all**, because a document carries no DOI. The admission step needs no provider credential and
  makes no network call. The lane then runs the paid chain and commits a publication when the chain
  passes. It writes **no `result.json`**: that file belongs to the DOI lane.
  `--document-authored-by` is the operator's own declaration of who authored the document. It is
  recorded as a self-declared identifier, never as an authenticated identity. The document lane
  carries no rights attestation, so `--operator-rights-attested` is refused on it.

### The spend cap and `--site`

- `--site PATH` is a global option that every command accepts. It names the site file for that one
  invocation and overrides `/etc/martes/site.toml`. `--site=PATH` also works.
- The spend cap is `spend.cap_per_run`. Its default is $5.00 per run. Only the site file may set it.
- The meter checks the cap before every remote call. Before the first paid call, `ingest` prints the
  cap and the spend so far.
- Reaching the cap exits 7. Jobs and rows written before the stop stay in the store.
- The cap bounds metered spend. It is not a hard bound on all paid spend: a paid call that the meter
  does not count sits outside it. The residual is recorded in `developer-notes/martes-m2.md`.

### The refusals, and what to do with them

Every refusal below is **exit 6**. Section 4 gives the procedure for exit 6. A content or state
refusal has **no setting to fix**: do not go looking in a config file for it.

| Refusal | What it means | What to do |
|---|---|---|
| `document_origin_manifest_unreadable` | the manifest is a symlink, is not a regular file, is over 64 KiB, or cannot be read | fix the file, and re-run |
| `document_origin_manifest_invalid` | malformed JSON, the wrong schema or kind, a wrong `doc_` id, or a key outside the closed six | fix the manifest, and re-run |
| `document_origin_mismatch` | the document's bytes are not the ones the manifest registers | check that the PDF and the manifest belong together |
| `document_title_mismatch` | the document's title does not hash to `title_sha256` | as above |
| `document_abstract_mismatch` | the document's abstract does not hash to `abstract_sha256` | as above |
| `document_text_has_doi_shaped_value` | the document's text carries a DOI-shaped value | the lane refuses a document that claims a DOI; use the DOI lane |
| `argument_missing`, `document_manifest_with_doi`, `document_authored_by_not_applicable`, `operator_attestation_not_applicable` | the command line itself is wrong | the three document flags travel together and the lane carries no DOI |
| `schema_version_unrecognised`, `migration_backup_unwritable`, `migration_control_missing` | the state migration refused | the recorded schema version must be known, the backup directory writable, and the table's own controls intact; see the migration note in `martes/README.md` |

### What `triage` answers

`martes triage` answers from structure databases: Materials Project and OPTIMADE. When the request
names a property, it also uses the research arm. It does not read the ingested papers' claims, and
its answer cites no claim from the graph. On 2026-12-11 a triage run exited 0 with 815 structure
candidates and status `database_only`. Its result carries no claim id.

### Batch acquisition is not a product command

No shipped command discovers candidate papers or loops over many DOIs. Discovery exists as library
code: a Crossref works-by-query. A loop over many DOIs is a script outside the product.

On 2026-12-09 that script made eight bounded attempts and acquired no paper: three policy refusals,
four `abstract_only` results and one fetch fault. The attempt bound was reached, and no paid call
was made on a real paper. The existence of the script does not show that the product can find
literature.

Single-DOI acquisition through `ingest --doi` works. Section "The paper-to-graph path" below
records the most recent end-to-end run.

### The paper-to-graph path

After the inbox row, `ingest --doi` runs twelve stages in a fixed order, from admission through
publish. Each stage writes one row. The chain stops at the first failed stage and writes nothing
after it. A chain failure exits with the failed stage's own exit code. An `egress_timeout` exits 3.

On 2026-12-11, `ingest --doi 10.3390/ijms27156797` (an open-access review under cc-by) exited 0 and
committed a publication: 25 values, 5 claims and 5 vector points, all twelve stages `ok`, and
$2.414513 of run spend. The container profile is not claimed for the ingest chain.

On 2026-12-09 the path also ran end to end on a self-authored seed document, through a run harness
rather than the product command.

**Known defect in the claim verifier.** `verify_claim` can record a false `contradicted_claim` when
the cited sentence carries some numeric token but not the claim's value. A bare table cell is
enough to trigger it. The seed run wrote three such rows, and they are not source contradictions.
The defect is open. It must be re-scoped before it is fixed, because table-cell scope now reads the
column header and row label together with the cited sentence.
