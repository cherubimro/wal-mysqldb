#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/env.sh"
cd "$here/.."
# Bootstrap the vendored SPARKNaCl library once.  Its sparknacl.gpr defaults to
# Externally_Built=True (so gnatprove treats it as a proven black box, see
# tools/prove.sh); we flip that off here to actually compile the library, which
# the main build and the prover then consume pre-built.
if [ ! -e deps/sparknacl/lib/libSparknacl.a ]; then
    SPARKNACL_EXTERNAL=False gprbuild -q -P deps/sparknacl/sparknacl.gpr
fi

if [ "${WITH_DPDK:-no}" = "yes" ]; then
    : "${DPDK_PREFIX:?set DPDK_PREFIX=/path/to/dpdk-install}"
    export PKG_CONFIG_PATH="$DPDK_PREFIX/lib64/pkgconfig:$DPDK_PREFIX/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
    DPDK_CFLAGS="$(pkg-config --cflags libdpdk)"
    DPDK_LIBS="$(pkg-config --static --libs libdpdk)"
    export DPDK_CFLAGS DPDK_LIBS
fi
exec gprbuild -P wal_mysqldb.gpr "$@"
