#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end streaming-mode loopback: a 16 MiB segment's 8 KiB pages cross the
# diode as Reed-Solomon fragments over UDP and are reassembled (2048-bit bitmap)
# into a byte-identical segment, in the clear and AEAD-encrypted.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/env.sh"
cd "$here/.."

gprbuild -q -P wal_mysqldb.gpr >/dev/null 2>&1 || { echo "build failed"; exit 1; }

TMP="$(mktemp -d)"; PIDS=()
cleanup () { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done; rm -rf "$TMP"; }
trap cleanup EXIT

PORT=9801
KEY=$(printf '%064d' 0 | tr '0' 'a')
PACE=10
SEG=mariadb-bin.000042
SIZE_MB="${1:-16}"
dd if=/dev/urandom of="$TMP/$SEG" bs=1M count="$SIZE_MB" status=none
echo "== segment $SEG ($SIZE_MB MiB = $((SIZE_MB * 128)) pages), sha256 $(sha256sum "$TMP/$SEG" | cut -c1-16)… =="

run_one () {   # $1 = label, $2 = keyarg
    local label="$1"; local keyarg="$2"
    local stg="$TMP/stg_$label"; local arc="$TMP/arc_$label"
    mkdir -p "$stg" "$arc"

    ./bin/wt_stream_recv "$PORT" "$stg" "$arc" $keyarg 2>"$TMP/recv_$label.log" &
    local rpid=$!; PIDS+=("$rpid"); disown "$rpid" 2>/dev/null || true
    sleep 0.5

    ./bin/wt_stream_send "$TMP/$SEG" 127.0.0.1 "$PORT" $keyarg --parity 3 --pace-us "$PACE" \
        2>"$TMP/send_$label.log"

    for _ in $(seq 1 100); do
        [ -e "$arc/$SEG" ] && break
        sleep 0.1
    done
    kill "$rpid" 2>/dev/null

    if [ ! -e "$arc/$SEG" ]; then
        echo ">>> $label: FAIL (segment never finalized)"; sed -n '1,3p' "$TMP/recv_$label.log"; return 1
    fi
    if cmp -s "$TMP/$SEG" "$arc/$SEG"; then
        echo ">>> $label: PASS (byte-identical, reassembled from 8 KiB pages)"
    else
        echo ">>> $label: FAIL (corrupt: $(wc -c <"$arc/$SEG") B vs $(wc -c <"$TMP/$SEG") B)"; return 1
    fi
}

RC=0
run_one cleartext ""           || RC=1
run_one encrypted "--key $KEY" || RC=1

echo
[ "$RC" = 0 ] && echo ">>> STREAMING LOOPBACK PASSED" || echo ">>> STREAMING LOOPBACK FAILED"
exit $RC
