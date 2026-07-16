#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# binlog daemon + rotation: wt_stream_send --binlog-dir watches a spool,
# streams the current WAL segment page-by-page, and on rotation (a higher-named
# segment appears) sends SEGMENT_COMPLETE for the old one and switches.  Two
# segments cross the diode and are reassembled byte-identical (AEAD-encrypted).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/env.sh"
cd "$here/.."

gprbuild -q -P wal_mysqldb.gpr >/dev/null 2>&1 || { echo "build failed"; exit 1; }

TMP="$(mktemp -d)"; PIDS=()
cleanup () { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done; rm -rf "$TMP"; }
trap cleanup EXIT

PORT=9821; KEY=$(printf '%064d' 0 | tr '0' 'a'); PACE=8
S1=mariadb-bin.000001; S2=mariadb-bin.000002
mkdir -p "$TMP/spool" "$TMP/stg" "$TMP/arc"
dd if=/dev/urandom of="$TMP/ref1" bs=1M count=16 status=none
dd if=/dev/urandom of="$TMP/ref2" bs=1M count=16 status=none
echo "== two 16 MiB binlogs via a --binlog-dir daemon, with rotation =="

./bin/wt_stream_recv "$PORT" "$TMP/stg" "$TMP/arc" --key "$KEY" 2>"$TMP/rlog" &
rpid=$!; PIDS+=("$rpid"); disown "$rpid" 2>/dev/null || true
sleep 0.5
./bin/wt_stream_send "$TMP/spool" 127.0.0.1 "$PORT" --key "$KEY" --parity 3 \
    --pace-us "$PACE" --binlog-dir 2>"$TMP/slog" &
spid=$!; PIDS+=("$spid"); disown "$spid" 2>/dev/null || true
sleep 0.5

wait_for () { for _ in $(seq 1 150); do [ -e "$1" ] && return 0; sleep 0.1; done; return 1; }

cp "$TMP/ref1" "$TMP/spool/$S1"; wait_for "$TMP/arc/$S1" || true   # binlog 001
cp "$TMP/ref2" "$TMP/spool/$S2"; wait_for "$TMP/arc/$S2" || true   # rotate -> 002

kill "$spid" "$rpid" 2>/dev/null
RC=0
for pair in "$S1:$TMP/ref1" "$S2:$TMP/ref2"; do
    seg="${pair%%:*}"; ref="${pair#*:}"
    if [ -e "$TMP/arc/$seg" ] && cmp -s "$ref" "$TMP/arc/$seg"; then
        echo ">>> $seg: PASS (byte-identical)"
    else
        echo ">>> $seg: FAIL"; RC=1
    fi
done
echo
[ "$RC" = 0 ] && echo ">>> BINLOG ROTATION PASSED" || echo ">>> BINLOG ROTATION FAILED"
exit $RC
