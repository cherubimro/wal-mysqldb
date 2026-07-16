#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end archive-mode loopback: a real "WAL segment" file crosses the diode
# (LT fountain over UDP) and is reconstructed byte-identical on the far side,
# both in the clear and AEAD-encrypted.  Also checks that a wrong key is dropped.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/env.sh"
cd "$here/.."

gprbuild -q -P wal_mysqldb.gpr >/dev/null 2>&1 || { echo "build failed"; exit 1; }

TMP="$(mktemp -d)"; PIDS=()
cleanup () { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done; rm -rf "$TMP"; }
trap cleanup EXIT

PORT=9901
SEED=12345678
KEY=$(printf '%064d' 0 | tr '0' 'a')   # 64 hex chars ("aaaa...")
SIZE_MB="${1:-16}"                     # 16 MiB = a real WAL segment (2 LT groups)
PACE=15                                # us/packet: keeps the single-threaded
                                       # receiver ahead of the kernel's small buffer

# A plausible WAL segment name + random contents.
SEG=mariadb-bin.000042
dd if=/dev/urandom of="$TMP/$SEG" bs=1M count="$SIZE_MB" status=none
echo "== test segment: $SEG ($SIZE_MB MiB), sha256 $(sha256sum "$TMP/$SEG" | cut -c1-16)… =="

run_one () {   # $1 = label, $2.. = extra send/recv args (paired via $KEYARG)
    local label="$1"; shift
    local keyarg="$1"; shift
    local out="$TMP/out_$label"; mkdir -p "$out"

    ./bin/wt_arch_recv "$PORT" "$out" "$SEED" $keyarg 2>"$TMP/recv_$label.log" &
    local rpid=$!; PIDS+=("$rpid"); disown "$rpid" 2>/dev/null || true
    sleep 0.5

    ./bin/wt_arch_send "$TMP/$SEG" 127.0.0.1 "$PORT" "$SEED" $keyarg --pace-us "$PACE" \
        2>"$TMP/send_$label.log"

    # wait for the file to appear (up to ~9s)
    for _ in $(seq 1 90); do
        [ -e "$out/$SEG" ] && break
        sleep 0.1
    done
    kill "$rpid" 2>/dev/null

    if [ ! -e "$out/$SEG" ]; then
        echo ">>> $label: FAIL (nothing received)"; sed -n '1,3p' "$TMP/recv_$label.log"; return 1
    fi
    if cmp -s "$TMP/$SEG" "$out/$SEG"; then
        echo ">>> $label: PASS (byte-identical across the diode)"
    else
        echo ">>> $label: FAIL (corrupt: $(wc -c <"$out/$SEG") B vs $(wc -c <"$TMP/$SEG") B)"; return 1
    fi
}

RC=0
run_one cleartext ""            || RC=1
run_one encrypted "--key $KEY"  || RC=1

# wrong-key must NOT produce a file
BADKEY=$(printf '%064d' 0 | tr '0' 'b')
out="$TMP/out_wrongkey"; mkdir -p "$out"
./bin/wt_arch_recv "$PORT" "$out" "$SEED" --key "$BADKEY" 2>/dev/null & wpid=$!
PIDS+=("$wpid"); disown "$wpid" 2>/dev/null || true
sleep 0.5
./bin/wt_arch_send "$TMP/$SEG" 127.0.0.1 "$PORT" "$SEED" --key "$KEY" --pace-us "$PACE" 2>/dev/null
sleep 2; kill "$wpid" 2>/dev/null
if [ -e "$out/$SEG" ]; then echo ">>> wrong-key: FAIL (a file was written!)"; RC=1
else echo ">>> wrong-key: PASS (forged/mismatched key dropped, nothing written)"; fi

echo
[ "$RC" = 0 ] && echo ">>> ARCHIVE LOOPBACK PASSED" || echo ">>> ARCHIVE LOOPBACK FAILED"
exit $RC
