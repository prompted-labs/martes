#!/bin/sh
# check-listener.sh [port]: host-side check that the Ollama daemon listens on loopback only.
#
# Run it on the Mac that hosts the daemon, before any proving or daemon-lane work. Label:
# attestation-grade, operator-run, point-in-time and prose-dependent. The engine in the container
# profile cannot see host listeners, so it records the bind check as `not_observed_by_engine`
# (plan A9; security ruling CP-S0 section 3); this script is the operator's side of that check.
#
# It runs `lsof -nP -iTCP:<port> -sTCP:LISTEN` and nothing else: no sudo, no daemon command, no
# write outside stdout. Port defaults to 11434.
#
# Exit codes
#   0  at least one listener, and every listener is on an accepted loopback address
#   1  any listener on a non-loopback address (wildcard, LAN, other interface, any name form)
#   2  no listener, an lsof error or lsof missing, unparseable output, or a bad port argument.
#      Exit 2 is a failure for the operator, not a pass: the script fails closed.
#
# Output names the condition only. It never prints an address, a port, a process name or any
# lsof line, because no record may carry the host IP (plan A12).
#
# Offline tests (deploy/host/tests) put a fake `lsof` first on PATH. Nothing here reads the
# environment for any other purpose.

set -u
set -f  # no globbing: the wildcard listener name is "*:<port>" and the table holds "[::1]"
LC_ALL=C
export LC_ALL

# --- RULE TABLE (one table; deploy/host/tests/fixtures/address_cases.tsv is the shared fixture
# file for this script and for the engine's bare-host classifier) -----------------------------
# An address is accepted only if it equals one of these, followed by ":<port>". Everything else
# that has the shape "<address>:<port>" is non-loopback, including "*", "0.0.0.0", "[::]", any
# LAN or other interface address, and every host name.
LOOPBACK_ADDRESSES='127.0.0.1 [::1]'
# --- END RULE TABLE --------------------------------------------------------------------------

DEFAULT_PORT=11434

say() {
    printf '%s\n' "$1"
}

if [ "$#" -gt 1 ]; then
    say "listener check failed: bad arguments"
    exit 2
fi
if [ "$#" -eq 0 ]; then
    port=$DEFAULT_PORT
else
    port=$1
fi
case $port in
    '' | *[!0-9]*)
        say "listener check failed: bad port argument"
        exit 2
        ;;
esac
if [ "${#port}" -gt 5 ] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    say "listener check failed: bad port argument"
    exit 2
fi

if ! command -v lsof > /dev/null 2>&1; then
    say "listener check failed: lsof not available"
    exit 2
fi

out=$(lsof -nP -iTCP:"$port" -sTCP:LISTEN 2> /dev/null)
status=$?
if [ "$status" -ne 0 ]; then
    if [ "$status" -eq 1 ] && [ -z "$out" ]; then
        say "listener check failed: no listener found"
    else
        say "listener check failed: lsof error"
    fi
    exit 2
fi

# is_loopback NAME: true if NAME is "<accepted address>:<port>" exactly.
is_loopback() {
    for accepted in $LOOPBACK_ADDRESSES; do
        if [ "$1" = "$accepted:$port" ]; then
            return 0
        fi
    done
    return 1
}

header_seen=0
loopback=0
non_loopback=0
unparseable=0

while IFS= read -r line; do
    set -- $line
    # A blank line has no fields: skip it.
    if [ "$#" -eq 0 ]; then
        continue
    fi
    if [ "$header_seen" -eq 0 ]; then
        header_seen=1
        if [ "$1" != "COMMAND" ]; then
            unparseable=1
        fi
        continue
    fi
    # A data line ends "... TCP <name> (LISTEN)".
    if [ "$#" -lt 4 ]; then
        unparseable=1
        continue
    fi
    last=""
    name=""
    proto=""
    for field in "$@"; do
        proto=$name
        name=$last
        last=$field
    done
    if [ "$last" != "(LISTEN)" ] || [ "$proto" != "TCP" ]; then
        unparseable=1
        continue
    fi
    # The name must end with ":<port>" and have a non-empty address before it.
    address=${name%":$port"}
    if [ "$address" = "$name" ] || [ -z "$address" ]; then
        unparseable=1
        continue
    fi
    if is_loopback "$name"; then
        loopback=$((loopback + 1))
    else
        non_loopback=$((non_loopback + 1))
    fi
done << EOF
$out
EOF

if [ "$non_loopback" -gt 0 ]; then
    say "non-loopback listener present"
    exit 1
fi
if [ "$unparseable" -gt 0 ] || [ "$header_seen" -eq 0 ] || [ "$loopback" -eq 0 ]; then
    say "listener check failed: unparseable lsof output"
    exit 2
fi
say "all listeners on loopback"
exit 0
