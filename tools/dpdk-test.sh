#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# End-to-end test of the DPDK code path, with NO root, NO hugepages and NO NIC.
#
#   wt_stream_send --with-dpdk --memif--> wt_stream_recv --with-dpdk
#
# The two DPDK ends are joined by DPDK's memif PMD: a shared-memory pipe on ONE
# machine.  It is a real ethdev port, so this genuinely drives EAL bring-up, the
# C shim, rte_eth_rx_burst/tx_burst and the raw-Ethernet framing (EtherType
# 0x88B9) -- but memif is NOT kernel bypass and does not cross a wire.  It needs
# no root precisely because it bypasses nothing.  Real bypass (vfio-pci) needs a
# spare NIC + IOMMU.
#
# Build first:  DPDK_PREFIX=... WITH_DPDK=yes ./tools/build.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/env.sh"
cd "$here/.."

if [ "$(nm bin/wt_stream_recv 2>/dev/null | grep -c ' T rte_eal_init' || true)" = "0" ]; then
    echo "wt_stream_recv has no DPDK linked in."
    echo "  build it:  DPDK_PREFIX=... WITH_DPDK=yes ./tools/build.sh"
    exit 1
fi

SOCK=/tmp/wal-mysqldb-memif.sock
TMP="$(mktemp -d)"; RX=""; SND=""
cleanup () { kill $RX $SND 2>/dev/null; rm -rf "$TMP" "$SOCK"; }
trap cleanup EXIT
rm -f "$SOCK"

KEY=$(printf '%064d' 0 | tr '0' 'a')
SEG=mariadb-bin.000042
SIZE_MB="${1:-4}"
dd if=/dev/urandom of="$TMP/$SEG" bs=1M count="$SIZE_MB" status=none
mkdir -p "$TMP/stg" "$TMP/arc"

# receiver = memif server (creates the socket); sender = memif client (waits).
EAL_RX="--no-huge --file-prefix=wtrx -l 0 --vdev=net_memif0,role=server,socket=$SOCK,socket-abstract=no"
EAL_TX="--no-huge --file-prefix=wttx -l 1 --vdev=net_memif0,role=client,socket=$SOCK,socket-abstract=no"

echo "== 1. receiver up on a DPDK port (memif server), encrypted =="
./bin/wt_stream_recv 0 "$TMP/stg" "$TMP/arc" --key "$KEY" --with-dpdk --eal "$EAL_RX" \
    >"$TMP/rx.log" 2>&1 & RX=$!
for _ in $(seq 1 60); do grep -q 'via DPDK' "$TMP/rx.log" 2>/dev/null && break; sleep 0.25; done
if [ -S "$SOCK" ] && kill -0 "$RX" 2>/dev/null; then
    echo "  PASS  receiver up, memif socket listening"
else
    echo "  FAIL  receiver did not come up"; sed -n '1,20p' "$TMP/rx.log"; exit 1
fi

echo "== 2. sender up (memif client), stream $SIZE_MB MiB over the bypass path =="
./bin/wt_stream_send "$TMP/$SEG" 0 0 --key "$KEY" --parity 3 --pace-us 20 \
    --with-dpdk --eal "$EAL_TX" >"$TMP/snd.log" 2>&1 & SND=$!

for _ in $(seq 1 200); do [ -e "$TMP/arc/$SEG" ] && break; sleep 0.1; done
kill "$SND" "$RX" 2>/dev/null

if [ -e "$TMP/arc/$SEG" ] && cmp -s "$TMP/$SEG" "$TMP/arc/$SEG"; then
    echo "  PASS  $SIZE_MB MiB reassembled byte-identical over the DPDK path"
else
    echo "  FAIL  segment not reassembled"; sed -n '1,15p' "$TMP/rx.log"; sed -n '1,8p' "$TMP/snd.log"
    exit 1
fi

echo
echo ">>> DPDK CODE PATH TEST PASSED"
echo "    (over memif: shared memory, one machine.  NOT kernel bypass -- see the"
echo "     header of this script and docs/ASSURANCE.md before quoting it as one.)"
