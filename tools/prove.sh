#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# gnatprove over wal-mysqldb's OWN units -- the code written for this
# project.  Expect: 0 unproved, 0 justified.
#
# Scope, and why it is drawn here (docs/ASSURANCE.md 2):
#
#   PROVEN HERE  the units this project adds: the envelope / stream / segment
#                parsers that chew hostile wire bytes, the page reassembler, the
#                chunked-AEAD position gate, and the Secure wrapper.
#
#   VENDORED,    the two erasure codecs and the AEAD primitive are each proven
#   PROVEN       in their upstream homes and vendored verbatim, exactly as a
#   UPSTREAM     trusted-but-proven dependency (docs/ASSURANCE.md 4):
#                  * LT fountain codec  -> gnat-lt-pro  (175 checks, 0 unproved)
#                  * Reed-Solomon codec -> opc-diode    (part of its 387)
#                  * ChaCha20-Poly1305  -> SPARKNaCl    (its own published proof)
#                We do not re-run their proofs here; we rely on them.  (The LT
#                decoder is a 600k-edge generic instantiation that also trips
#                gnatprove's frontend in this closure -- another reason to treat
#                it as the sealed, already-proven unit it is.)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/env.sh"
cd "$here/.."

# gnatprove and gprbuild emit incompatible .ali formats; never let a prior
# gprbuild's artifacts sit in gnatprove's way.
rm -rf obj

UNITS=(
  wire_types.ads
  wal_envelope.adb
  wal_stream.adb
  wal_segment.adb
  wal_sealed.adb
  secure.adb
)
U_ARGS=()
for u in "${UNITS[@]}"; do U_ARGS+=(-u "$u"); done

exec gnatprove -P wal_mysqldb.gpr "${U_ARGS[@]}" \
     -j1 --level=2 --steps=25000 --no-subprojects --report=all "$@"
