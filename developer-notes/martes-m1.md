# martes M1: maintainer note (carry items)

Date: 2026-11-29. Status: **carry items only.** A later part completes this note as the M1 closing
note. This part records the threats that the READMEs no longer state, and where each one is
stated in full.

Run record: the M1 run record (not in version control; evidence only).

## Why these are not in the READMEs

- **A recorded decision.** "We only care about Martes … we're not the user's dad." Other programs on the
  user's Mac are out of M1's scope. The READMEs carry no warning about third-party programs.
  Source: the M1 run record, user-decisions section.
- **A second recorded decision.** The three M0 README bullets about other programs were removed. The residuals stay
  here and in the design record. Source: the M1 run record, user-decisions section.
- **Removal set.** The exact passages removed from `martes/README.md` and
  `martes/deploy/host/README.md` are pinned in the change record § 14 and read with
  a second change record § 3.

**Design record (all five items).** The design record's round-four proposal, sha256
`a21499e58e00beaf1674c80051f5d99a77a8d1bf7906be6a043090066bd48e9f`, read with its
design-text amendment. The design record is not edited by M1.

**Out-of-scope note (all five items).** A recorded decision in the M1 run record: these threats are out of M1's
threat model, so the README does not warn about them.

## Residual 5: only part of the system is isolated

The engine and Qdrant run in containers with no published ports. Ollama runs as one program on
your Mac, outside those containers, with no password. It talks to Ollama's cloud by itself, and
martes's network rules and any proxy do not cover that traffic. Outside the container setup, no
isolation claim holds.

Design record: residual 5. Out-of-scope note: a recorded decision.

## Residual 6: a program on your Mac can point the checking model at a cloud model

The daemon serves both the local checking model and the cloud models. martes checks the model
before and after each use and stops with an error if it changed. By then the request may already
have been sent. martes cannot see whether it was, and cannot undo it. A change made and undone
within one use leaves no trace. The same program can also test phrasings against the checker,
spend the signed-in account's cloud allowance, or delete models. All of martes's model checks rely
on what the daemon reports about itself.

Scope of the audit claim (M1, A10): the claim is tamper-evidence against edits made without the
key, for martes's writers and misconfiguration. It is not "tamper-proof", and it is not a defence
against same-user programs.

Design record: residual 6. Out-of-scope note: a recorded decision.

## Residual 17: martes cannot tell the real Ollama from an impostor

If another program takes the port when Ollama is stopped, martes's checks ask that program, and it
can answer them all. The M0 controls started the engine against a stand-in program on the port and
did not detect it. This limit is confirmed by a characterisation test, not a control. The listener
check in `martes/deploy/host/README.md`, step 6, is an operator-run, point-in-time record that is
attestation-grade and prose-dependent. It does not detect an impostor listener.

Design record: residual 17. Out-of-scope note: a recorded decision.

## Admin-path and account reach (SEC-R4-07 (b))

Residual 14, W-16 and the T-7 bullet name admin-path and account reach. In-process code that avoids
the client can delete or copy the user's models, pull or push under the signed-in account, and
spend the account. The M0 record shows only that a second process inside the engine container can
reach the model list. Other routes and the account's usage are not measured.

Design record: SEC-R4-07 (b) and residual 14. Out-of-scope note: a recorded decision.

## SEC-R4-03 label (verbatim)

> mechanical against misconfiguration and a re-point of the real daemon between invocations; not against a listener impostor (K-49, residual 17).

Design record: SEC-R4-03 in the round-four design proposal. Out-of-scope note: a recorded decision
and residual 17 above.

## Verification

Checked against the two READMEs after the edits (greps, counts per file):

- Each § 14 bold lead and distinctive phrase: 0 occurrences in both READMEs.
- `lsof -nP -iTCP:11434 -sTCP:LISTEN` and "Record the result at install and after each upgrade."
  are present in `martes/deploy/host/README.md`, step 6.
- No remaining reference to the removed text ("Residuals section", "step 6", "impostor",
  "residual 17", "K-49").

Full results: the verification record for this step.

## Follow-ups

- The READMEs still name the closure review ("Known limits", "decided at the closure review"). Not
  removed by this step, which is limited to § 14 and dangling references.
