# M0 host steps: the Ollama daemon on your Mac

Status: **M0 final text.** martes never runs any `ollama` command. You run these steps
yourself. Each step ends with a check.

The host daemon is the only model server. martes never signs in for you, never holds your
Ollama key, and never stops, restarts or re-binds the daemon.

## 1. Install Ollama

Install the Ollama app for macOS. The M0 proving runs used daemon **0.40.19**. Record the
version your install reports, and record it again after every upgrade.

Check: the version you record matches the one the daemon reports.

## 2. Sign in to Ollama with cloud access

```sh
ollama signin
```

This is the vendor sign-in. martes is given no key. The cloud models run on Ollama's cloud
through this signed-in account, and that account's cloud allowance is spent by the M0 live
tests.

Check: the signed-in account is the one whose cloud allowance you intend to spend.

## 3. Make the cloud tags present

The M0 model tags are these:

| Role | Tag | Digest and status |
|---|---|---|
| Ingestion (and the chat check of the proving run) | `glm-5.3-flash:cloud` | Listed on the M0 proving run. Digest `3e780905abc0e7240dd1489935ec1e3c7fcf1854a6f4e7f8688f9bb0bdacb1a5`. The proving records hold no pull line for this tag. Use the tag your `ollama list` shows. |
| martes and helpers | `deepseek-v4.1-flash:cloud` | Listed after its pull: listed id `4ac3801a8d7e`, remote model `deepseek-v4.1-flash:1017`. Pull line: `ollama pull deepseek-v4.1-flash:cloud`. You run it; martes never does. |

An un-pulled `:cloud` tag can answer a call without being listed. The model-list check in
`doctor` needs the tag listed, so the pull line matters.

Check: `doctor` prints each role's tag, whether it is listed, and the digest the daemon reports
for it. Inside `doctor`, a tag that is not listed fails its check with `tag_absent` and exit 3.

## 4. Pull the local embedding model

```sh
ollama pull embeddinggemma-2:440m
```

The pinned digest is `sha256:1740d08dd29c925b4290e2d1e10df4c1f9af977f637918c408f4215c23c249df`
(measured 2026-12-07 on daemon 0.40.20). This tag includes vision, so a crop embeds as an
image in the same vector space as text, and `/api/embed` returns exactly **768** floats for
text, for an image, and for both together.

`ollama show embeddinggemma-2:440m` reports `embedding length 512`. That is a metadata field,
**not** the endpoint's output length: do not set the tag's pin or the Qdrant collection to 512.
The boot assertion measures the vector `/api/embed` actually returns.

Check: the digest the daemon reports for `embeddinggemma-2:440m` equals the pinned digest.
`doctor` compares a local role's digest with its pin and fails a mismatch with
`digest_mismatch`, exit 6. A text-only tag (for example `embeddinggemma-2:270m`) has no vision
tower and fails the boot assertion with `embedding_identity_mismatch`, exit 6.

There is no classifier model at M0. The classifier layer is not active at M0.

## 5. Keep the daemon on loopback

- Keep the default bind, the loopback address on the daemon's default port. Do not set `OLLAMA_HOST`
  to a wildcard or LAN address.
- Leave `OLLAMA_ORIGINS` unchanged.
- Keep debug logging off: `OLLAMA_DEBUG` must not be set.
- The daemon log is `server.log` in your Ollama logs directory on macOS.

Check: the process listening on 11434 is bound to loopback only. The M0 proving run recorded
exactly this, the loopback address only.

## 6. Confirm the listener is the installed Ollama

Check that the process owning port 11434 is the Ollama app you installed:

```sh
lsof -nP -iTCP:11434 -sTCP:LISTEN
```

Record the result at install and after each upgrade.

## 7. Container reach (the supported path)

The container profile on macOS Docker Desktop was verified for daemon reach. It is not claimed for
the ingest chain. The engine reaches the
daemon at `host.docker.internal:11434`. On the M0 proving run, the engine's `/api/version` call through
that name returned 200 and reported daemon 0.40.19.

Set `MARTES_OLLAMA_URL` to that endpoint for the container profile.

Set `daemon.gateway_address` in the site file only if your Docker Desktop setup needs it. The
value must be the non-global address the engine reaches the daemon through. The M0 proving run
resolved `host.docker.internal` to a private Docker gateway address. The address is not copied into
these docs; use the one your own setup reports.

Linux is not supported before M6.

If the container-reach check fails, stop and report. Do not change the daemon's bind to make
it pass.

## 8. Environment file

Put the M0 settings in `martes/deploy/.env`. It is git-ignored and excluded from image builds.
Create it with mode `0600`. `MARTES_SECRETS_FILE` names it. For compose, which resolves the path
relative to `martes/deploy/`, the value is `.env`; the variables are listed in `martes/README.md`
under Prerequisites.

Never paste a key into a chat. Create or edit the file in an editor on your own machine. The
audit-key line is generated by the command in `martes/docs/admin.md`, section 2.

## 9. The off-host listener check (an open closure item)

The M0 closure condition asks for the listener to be checked from a second machine on the same
network, to see whether the daemon answers from off the host. That check has not been run.

A recorded user decision accepts the on-host check below in its place. It was run on the Mac
that hosts the daemon. This is a substitution, not the off-host check:

```sh
ipconfig getifaddr en0
nc -vz -w 3 <that address> 11434
```

The M0 on-host record shows that the listener is on the loopback address only, and that a connection to
the Mac's own LAN address on port 11434 was refused. A connection from the same machine does not
cross the network. So this record does not show what a second machine on the network would see.
The off-host probe is the check that does, and it stays open and is disclosed at the closing review.

If you run the off-host check: from a second machine on the same network, run
`nc -vz -w 3 <address> 11434`, with the address from `ipconfig getifaddr en0` on the daemon's Mac.
Record the exact output and the date. Do not change the daemon's bind to make the probe pass or
fail. A loopback-only listener is the state step 5 keeps; the probe shows whether the network
path agrees.

## Stop conditions

- The daemon listens on anything other than loopback: stop, and do not widen the bind.
- The container-reach check fails: stop and report. Never widen `OLLAMA_HOST`.
- The listener on port 11434 is not the Ollama app you installed: stop and report.

## Residuals that apply to the host

- The daemon and its own traffic sit outside martes's network rules. Ollama's own cloud
  traffic is not covered by martes's controls.
