#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Fragment interleaving vs a BURST loss.  A UDP forwarder drops 8 consecutive
# packets in the middle of a streamed segment.  With --interleave 1 those 8 fall
# on ~one page's fragments (> M parity) and that page is lost -> the segment is
# finalized with a hole (NOT byte-identical).  With --interleave 16 the same
# burst is spread one-per-page (<= M) and every page is recovered.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/env.sh"
cd "$here/.."

command -v python3 >/dev/null 2>&1 || { echo "burst-test needs python3; skipping"; exit 0; }
gprbuild -q -P wal_mysqldb.gpr >/dev/null 2>&1 || { echo "build failed"; exit 1; }

TMP="$(mktemp -d)"; PIDS=()
cleanup () { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done; rm -rf "$TMP"; }
trap cleanup EXIT

SEG=mariadb-bin.000042
dd if=/dev/urandom of="$TMP/$SEG" bs=1M count=2 status=none    # 256 pages

cat > "$TMP/drop.py" <<'PY'
import socket, sys
lp, fp, ds, dl = (int(a) for a in sys.argv[1:5])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', lp)); s.settimeout(3.0)
d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); n = 0
while True:
    try: data, _ = s.recvfrom(2048)
    except socket.timeout: break
    n += 1
    if ds <= n < ds + dl: continue      # drop this one
    d.sendto(data, ('127.0.0.1', fp))
PY

run_ab () {   # $1 = interleave depth ; prints the verdict
    local il="$1" arc="$TMP/arc_$1"; mkdir -p "$arc" "$TMP/stg_$1"
    ./bin/wt_stream_recv 9862 "$TMP/stg_$1" "$arc" 2>/dev/null &
    local R=$!; PIDS+=("$R"); disown "$R" 2>/dev/null || true
    python3 "$TMP/drop.py" 9861 9862 1500 8 2>/dev/null &
    local D=$!; PIDS+=("$D"); disown "$D" 2>/dev/null || true
    sleep 0.5
    ./bin/wt_stream_send "$TMP/$SEG" 127.0.0.1 9861 --parity 3 --interleave "$il" \
        --pace-us 25 2>/dev/null
    sleep 3.5
    kill "$R" "$D" 2>/dev/null
    if [ -e "$arc/$SEG" ] && cmp -s "$TMP/$SEG" "$arc/$SEG"; then echo recovered
    elif [ -e "$arc/$SEG" ]; then echo corrupt
    else echo lost; fi
}

echo "== 8-packet burst, parity 3 =="
V1="$(run_ab 1)"
V16="$(run_ab 16)"
echo "  --interleave 1 : $V1"
echo "  --interleave 16: $V16"

if [ "$V1" != "recovered" ] && [ "$V16" = "recovered" ]; then
    echo; echo ">>> INTERLEAVE BURST TEST PASSED"
    echo "    (the burst that broke a non-interleaved segment was fully recovered interleaved)"
    exit 0
fi
echo; echo ">>> INTERLEAVE BURST TEST FAILED (1=$V1, 16=$V16)"
exit 1
