# martes M0: maintainer note

Date: 2026-11-29. Status: **final text for the docs; M0 closure is for the closure review.** The docs state the
pin-9 credited record (HEAD `fd999ea`). Two items are not met as written: the off-host listener
probe (substituted under a recorded decision, see below) and the open endpoint-variable wording, which is
routed to the run lead. The retention wording now follows an earlier ruling on retention (open point 1).

Run record: the M0 run record (not in version control; evidence only). Evidence for each claim
below is in the proving verdicts held there.

## Context

One step owned the M0 documentation (DoD 7): `martes/README.md`, the host steps in
`martes/deploy/host/README.md`, the M0 part of `martes/docs/admin.md`, and this note. The draft
(2026-11-28) carried draft placeholder markers. The final replaces them with pin-9 facts. It also
closes FU-M0-40, which asked for the `--strict`, `degraded` and exit-3 documentation and
the removal of the draft markers.

## Pin-9 status the docs state

Credited on pin 9 (amendment 5 item 1, amendment 6 item 5). Pin-7 and pin-8 results stay on record
as history.

| Proof | Result on pin 9 | Run ID(s) |
|---|---|---|
| PT-0, container and engine | holds | `p15ciz1uhi0k1wz` |
| PT-1, tags, copy refusal, F-31 (iii) | PASS; `copy_failed` refusal recorded; the deepseek tag made present by the run lead's pull (a recorded decision) | `p18gbiv89x4bq9n`, `p18k77wfa04t8k0`, `p18pgxeutbjn73q`, `p18fncw0il1bucl`, `p1815oyodopamx1` |
| F-34 and F-45 | PASS; F-34 with a disclosed gap | `p18tmbhmjahx34s`, `p182s1q95tw5wbx` |
| PT-2, option B reply names | PASS, 120 of 120 valid; **one admitted retry** (see F1 below) | the pin-9 verdict |
| PT-4, transcription recall | PASS on the gate: recall 0.9963 under normalisation 1.1.0 (bar 0.98); 1.0.0 reported, 0.9676, not gated; one run | the pin-9 verdict |
| PT-3, OPTIMADE and Materials Project | **FAIL**: the OQMD filter query hit the 30-second egress timeout; one run, not repeated | `p20pel38uw3deqa` |
| PT-5, embedding | 6 passed; PT-5 (b) weakened, (d) negative (images ignored), (e) not run | `p21mgc4jcn78y9f`, `p21x7c1065t5b9r`, `p21byjpkpu4tgvf` |
| PT-6 | holds | `p220ky65asfmdh6` |
| PT-7, graph store and vector filter | PASS, 3 of 3 | `p230g62rtamznhm`, `p23qpmnh1r81weu`, `p23xjv7mwb7vhrp` |
| PT-8, figures from records | PASS; TD-9-2 recorded and routed; 0 cloud requests | `p25r7dk7xityd3j` |
| PT-9, telemetry to the receiver | PASS, 13 of 13; F-44 8 of 8 | `p24kb85ft5dr42t`, `p24roya9x3cbit7` |
| Controls | 13 passed; F-07 and F-33 INCOMPLETE; 0 FAIL | the pin-9 verdict |
| `doctor` | positive run exit 0; four negatives each exit 3 | `p26l2n9p8om1q8z` (five invocations) |
| Endpoint, container reach (PT-11 (a)) | PASS: `/api/version` 200 through `host.docker.internal` | `p16vpnvyp40d1vi` |
| Endpoint, on-host listener (PT-11 (b) on-host half) | PASS: loopback only | `p16u4nl1faqq42y` |
| PT-11 (b) off-host half | **not run in the lane**; substituted, see below | none |

**Test defects recorded and routed (non-blocking).** TD-9-1 (the PT-1 case file):
`_clean_method` joins with a space, so the recorded deepseek method is letter-spaced; the fix is to
join with an empty string, and it is routed because any test change alters the test-runner image.
TD-9-2 (the PT-8 case file): a measure string contradicts the figure beside it; routed.

## Decisions taken while writing the final

- **Off-host listener check substituted under a recorded decision.** The user accepted the on-Mac
  proof (the PT-11b on-host record): the listener is on the loopback address only, and a
  connection to the Mac's LAN address on port 11434 was refused. This replaces the off-host probe
  from a second machine, which is an M0 closure condition. The record shows the probe did
  not cross the network. The docs state the substitution and its limit in `deploy/host/README.md`
  (step 9) and `martes/README.md` (Known limits). The closure review must disclose it, and a later
  ruling covers the substituted evidence.
- **Doctor options and outcomes documented from `cli/doctor.py` at `fd999ea`.** `--strict` is the
  only option; any other argument exits 6. `degraded` is the OPTIMADE `/v1/info` probe only. Without
  `--strict` a degraded line exits 0; with `--strict` it exits 3. Materials Project and OPTIMADE
  egress errors exit 3, including 429 and refusals (FU-M0-37, closed at `fd999ea`).
- **Exit mapping stated as the code gives it.** `doctor` exits with its first failed check's code.
  Outside `doctor`, egress refusals, 429 rate limits, missing gate pass, invalid egress policy,
  audit-chain break, unreadable model list and schema mismatch exit 70. This is FU-M0-34, still open.
- **F1 retry documented in user terms.** A `no_output` reply may be retried once; the retry feedback
  is admitted only when it matches one of pydantic-ai's fixed texts exactly. PT-2 on pin 9 recorded
  one admitted retry, logged at `warning`. An earlier ruling is the source (the retry-gate ruling, § F1).
- **`llm_output_attempt_failed` and `log_level`.** Documented from an earlier addendum (F4). Operators
  keep `log_level` at `info`: at `warning` the refused-retry lines are suppressed.
- **Leftover-tag reader (admin guide § 3).** The docs give a read-only Python `sqlite3` query on the
  bare-host `martes.sqlite3` for the `test_tag_created` row. It is a manual reader, not a product
  command; the test admin library enforces the three checks in code. The container-profile volume is
  not covered.
- **Cloud tags.** `glm-5.3-flash:cloud` is listed on pin 9, digest recorded. The proving records do
  not hold a pull line for it, so the docs give none. `deepseek-v4.1-flash:cloud` is listed after
  `ollama pull deepseek-v4.1-flash:cloud`, run once by the run lead under a recorded decision; the docs say the
  user runs it.
- **Embedding.** Pin 9 measured 768 dimensions and a 14.4 inputs/s throughput on 20 inputs (PT-5 (c)).
  The docs use that measurement and the full digest from `embedding_pin.json`, not the truncated value
  in the verdict.
- **`MARTES_SECRETS_FILE` value.** Derived from `deploy/compose.yaml`: compose resolves relative to
  `deploy/`, so the value for `deploy/.env` is `.env`. No verified operator run has set it by hand;
  the proving runner sets it through its own path. Stated as derived.
- **Gateway address.** The pin-9 run resolved `host.docker.internal` to a private gateway address
  recorded in its run record. The docs do not copy that value; they say to use the address the
  user's setup reports.

## Open points (routed; not resolved by these docs)

1. **Retention wording (an earlier finding, S01-R1, Low; applied in the docs).** The draft claimed M0 keeps a
   keyed hash of requests and their size, and named a query spec. No M0 code keeps any of
   these: the ledger holds token counts and no text, and no QuerySpec is stored. The README Retention
   and Residuals text now follows that ruling's section 5, with two corrections the code requires.
   The ledger stores a model digest only for a local role, because cloud roles carry no digest pin.
   It stores a reason code only for a failed call. The design review adopts or rejects the wording at closure.
   Owners: the design review, the security review.
2. **Endpoint variables (DoD 7 wording against the round-4 design).** DoD 7 names
   `MARTES_OLLAMA_CLOUD_URL` and `MARTES_OLLAMA_LOCAL_URL` as required; the code refuses them and reads
   only `MARTES_OLLAMA_URL`. The docs follow the design. Owner: the design review.
3. **R-1 (amendment 4 item 5(a)).** On an absent tag, `doctor` reports `tag_absent` with exit 3, but
   the failed check is named `daemon`, not `role` (`cli/doctor.py`, `_daemon_checks`, which converts the
   role refusal). The amendment asks for the role check. Whether to relabel is a run-lead ruling. Not
   decided here.
4. **F1 record conflict.** The run record's 2026-11-29 entry for lane A says the F1 path was
   unexercised live (`llm_output_attempt_failed` count 0). PT-2's pin-9 section records one admitted
   retry. These docs follow the PT-2 record, which is a separate step. The run lead should reconcile
   the entry.
5. **Off-host probe.** Not run from a second machine. Substituted under a recorded decision. The
   closure review discloses it; a later ruling covers it.
6. **Exit 70 outside `doctor` (FU-M0-34).** Still open. The monitoring class `internal_error` mislabels
   operator-visible refusals. Owner: the observability work, the implementation.
7. **Exit codes with no M0 producer** (1, 2, 7, 8). The docs say so.
8. **`MARTES_CONTACT_ADDRESS` has no M0 reader** (FU-M0-32). Unpaywall answered 422 without a contact.
9. **Glm pull line.** Not recorded in the proving records. Owner: the run lead, if the line is wanted.
10. **Deepseek reply-name measurement after the pull** (FU-M0-29). Still open.
11. **PT-5 (d) image input** is negative and routed to Q-1, still open for the run lead. PT-5 (e) was not run.
12. **TD-9-1 and TD-9-2.** Test defects, routed; not applied in this round.
13. **`doctor --strict` and the `degraded` outcome were not exercised live.** They have offline tests only.

## Facts the docs state, and where each comes from

- Exit codes and monitoring classes: `martes/src/martes/cli/exit_codes.py`.
- Doctor options, outcomes and exit mapping: `martes/src/martes/cli/doctor.py` (module docstring and
  `_parse_arguments`, `_dependency_code`, `_materials_project`, `_optimade_failure`, `_daemon_checks`).
- Degraded classifier: `martes/src/martes/egress/services.py` (`info_probe_degraded`,
  `DEGRADED_TIMEOUT_PHASES`).
- The F1 retry and output-retry bound: `martes/src/martes/llm/binding.py`, `llm/client.py`
  (`OUTPUT_RETRIES`).
- The `llm_output_attempt_failed` event: `martes/src/martes/obs/schema/event_addenda.json` and
  `obs/schema/decisions.py` (`OUTPUT_ATTEMPT_EVENT`); the default `log_level` is
  `martes/src/martes/config/keys.py`.
- Reason codes: the error classes under `martes/src/martes/` (config, egress, llm, state, audit, cli),
  and the `doctor` reason codes seen on the pin-9 run.
- Config keys and defaults: `martes/src/martes/config/keys.py`. Refused variables:
  `martes/src/martes/config/environment.py`.
- Rotation caps: `martes/src/martes/obs/schema/log_rotation.json`; retention:
  `martes/src/martes/obs/schema/retention.json`; compose caps in `martes/deploy/compose.yaml`.
- Zones: `martes/src/martes/egress/policy/zones.json`.
- Compose facts: `martes/deploy/compose.yaml`.
- Data file name: `martes/src/martes/state/datadir.py` (`DB_FILE_NAME`); audit table:
  `martes/src/martes/audit/chain.py`.
- Test-tag row fields: `martes/tests/admin/record.py`.

## Verification

Commands, run from `martes/` (the plan's offline checks). These ran on an earlier draft; the final
changes docs only and does not touch `martes/src` or `martes/tests`.

- `uv run --frozen ruff check src tests`: passed.
- `uv run --frozen ruff format --check src tests`: passed (351 files).
- `uv run --frozen mypy src`: passed (76 source files).
- `uv run --frozen pytest -m "not live"`: 4066 passed, 53 deselected, 2 warnings, exit 0.
- `PYTHONPATH=src uv run --frozen python tests/scans/deploy/deploy_scans.py static`: 0 findings.
- `PYTHONPATH=src uv run --frozen python tests/scans/code/product_scans.py`: every scan 0 findings.

Docs checks for the final: a placeholder-marker grep and a forbidden-string grep (see the changelog).

## Recorded events relevant to maintainers

- **Public-network request during a rehearsal (2026-11-28).** A rehearsal script created a public
  Docker bridge instead of an internal one. Two leg runs sent GET requests to public hosts with
  generated canary values only. The evidence was voided and the event disclosed. No real secret was
  sent.
- **Cloud spend.** The live tests were consented to spend the signed-in cloud allowance under a
  recorded decision. The pin-9 round's count is in the run record, not here.
- **Model pull under a recorded decision.** `ollama pull deepseek-v4.1-flash:cloud` was run once by
  the run lead on the user's instruction. No other step ran `ollama` commands.
- **Stopped check, pin 7.** The PT-7 check did not run on its first pin-7 attempt, because harness
  setup needed one daemon model-list read. Its second attempt passed and is credited on pin 7; pin 9
  ran PT-7 again and passed.

## Follow-ups carried from this note

| ID | Status | Item | Owner |
|---|---|---|---|
| FU-M0-40 | CLOSED (this final) | draft markers removed; `--strict`, `degraded` and exit 3 documented | the documentation |
| FU-M0-34 | OPEN | Exit 70 outside `doctor` for operator-visible refusals | the observability work, the implementation |
| FU-M0-37 | CLOSED fd999ea | Materials Project 429 and refusals exit 3 in `doctor` | the implementation |
| FU-M0-32 | OPEN | Unpaywall contact address: decide the source before any Unpaywall call | the implementation, the user |
| FU-M0-33 | OPEN | OQMD filter latency against the 30-second timeout; pin 9 timed out (PT-3 FAIL) | the provider review, the implementation |
| FU-M0-29 | OPEN | Deepseek reply-name measurement after the pull | the verification |
| FU-M0-05 | OPEN | Wording for admitted local PDFs going to the cloud ingestion role; add when local PDF ingestion lands | the documentation (M3, M6) |
| FU-M0-08 | OPEN | Log caps for the parser and the exception site field | the observability work |
| FU-M0-10 | OPEN (licence decided) | Open user decisions: classifier model, search provider. Repo licence decided 2026-12-08: AGPL-3.0-only | the run lead |
| FU-M0-27 | OPEN | Transcription output length (about 12,200 tokens per call) | the prompt work |
| FU-M0-30 | OPEN | PT-4 accuracy failure routed to M3's review. Pin 9 passed PT-4, so the routing is to be confirmed | the design review |

FU-M0-30 wording: the pin-9 PT-4 pass does not close the pin-7 failure, which stays on record. The
run lead should decide whether the routing still applies.
