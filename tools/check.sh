#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# build + proof (this project's units) + core sanity + archive-mode loopback.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/env.sh"
cd "$here/.."

echo "=== build ==="; ./tools/build.sh >/dev/null 2>&1; echo ok

echo "=== SPARK proof (expect 0 unproved) ==="
./tools/prove.sh >/dev/null 2>&1
if grep -qE '(medium|high|low):' obj/gnatprove/gnatprove.out 2>/dev/null; then
    echo "UNPROVED checks remain:"; grep -E '(medium|high|low):' obj/gnatprove/gnatprove.out; exit 1
fi
grep -E '^Total' obj/gnatprove/gnatprove.out | tail -1

echo "=== core sanity ==="; ./bin/test_core

echo "=== archive-mode loopback (LT over UDP, 16 MiB) ==="
./tools/loopback-test.sh >/dev/null 2>&1 && echo "ok" || { echo FAIL; exit 1; }

echo "=== streaming-mode loopback (Reed-Solomon 8 KiB pages, 16 MiB) ==="
./tools/stream-test.sh >/dev/null 2>&1 && echo "ok" || { echo FAIL; exit 1; }

echo "=== binlog daemon + rotation ==="
./tools/binlog-test.sh >/dev/null 2>&1 && echo "ok" || { echo FAIL; exit 1; }

echo "=== fragment interleaving vs an 8-packet burst ==="
./tools/burst-test.sh >/dev/null 2>&1 && echo "ok" || { echo FAIL; exit 1; }

# Optional DPDK code-path test over memif -- only when DPDK_PREFIX points at an
# install (it needs no root/NIC, but it does need DPDK built).
if [ -n "${DPDK_PREFIX:-}" ]; then
    echo "=== DPDK code path (memif, streaming) ==="
    # Switching the WITH_DPDK scenario changes Net_Dir (stub -> dpdk); gprbuild
    # will not fully re-link against the new body from a stub obj tree, so wipe.
    rm -rf obj bin
    WITH_DPDK=yes ./tools/build.sh >/dev/null 2>&1
    ./tools/dpdk-test.sh >/dev/null 2>&1 && echo "ok" || { echo FAIL; exit 1; }
else
    echo "=== DPDK code path: skipped (set DPDK_PREFIX to run) ==="
fi

# prove.sh removed the vendored SPARKNaCl objects to scope itself, and a DPDK
# build leaves C objects behind; rebuild the default so the tree is left clean.
rm -rf obj bin
./tools/build.sh >/dev/null 2>&1 || true
echo "=== all green ==="
