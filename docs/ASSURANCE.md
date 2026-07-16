# Trusted-boundary assurance argument

This is the assurance case for **wal-mysqldb**: what is formally proven, what is trusted, exactly
where the line between them is drawn and why, what the proof rests on, and how the trusted side is
justified. Every claim points at a unit, a contract, or a piece of evidence you can re-run.

## 1. Claim

> On the path that carries MySQL/MariaDB binlog from the high-security network to the low-security network,
> the reconstruction code **cannot commit a language-defined run-time error** (no integer overflow, no
> out-of-bounds array access, no division by zero, no range violation), every loop **terminates**, and
> every functional contract holds — **machine-checked, with no assumptions injected into the proof**.
>
> A binlog that is corrupt, forged, spliced, or incomplete is **never handed to MariaDB**:
> the Poly1305 tag is checked by the proven core before anything reaches the archive directory, and a
> segment is finalized only when the proven reassembler says *every* page arrived.

The claim is scoped deliberately. It is a **safety + integrity** claim about the reconstruction path
plus the authentication gate, together with **confidentiality** from the encryption — *not* a proof of
full functional correctness (§3.2), *not* the correctness of the cryptographic primitives (that is
SPARKNaCl's, §4), and *not* an availability guarantee (§7 — on a one-way link, availability is a
probability, and saying otherwise would be a lie).

### 1.1 Why the integrity half of that claim is the load-bearing one

Replaying WAL is **arbitrary write access to the mirror database**. A forged segment is not a
denial-of-service; it is an attacker choosing the contents of your historian. And because a diode has
no back-channel, the standby cannot ask "was that really you?" — it must decide from the bytes alone.

Two failure modes matter more than a crash, because both are *silent*:

1. **A forged or spliced segment is replayed.** The C original authenticated segments with MD5, which
   is a corruption check, not an authenticator. Anyone able to inject frames onto the fibre could
   produce a segment with a matching digest. Fixed by AEAD (§6).
2. **An incomplete segment is finalized.** A segment with a zero-filled hole is not obviously broken;
   MariaDB replays binlog events until one does not parse. Depending on where the hole falls, recovery
   may stop with an error — or may have already replayed a prefix. Fixed by making completeness a
   quantifier, not a counter (§3.1).

## 2. The boundary

| Layer | Files | `SPARK_Mode` | Status |
|---|---|---|---|
| **Proven here** | `src/core/` — `wire_types`, `wal_envelope`, `wal_stream`, `wal_segment`, `wal_sealed`, `secure` | `On` | proved by `gnatprove` in *this* project (`tools/prove.sh`) |
| **Vendored, proven upstream** | `src/core/lt/` (LT codec, from gnat-lt-pro); `src/core/rs/` — `gf256`, `rs_matrix`, `rs`, `diode_wire`, `relay` (Reed-Solomon codec, from opc-diode); `deps/sparknacl/` (ChaCha20-Poly1305) | `On` | proved in their upstream homes; relied upon (§2.1, §4) |
| **Trusted I/O shell** | `src/wt_arch_send` / `wt_arch_recv` (archive mode, LT over UDP), `src/wt_stream_send` / `wt_stream_recv` (streaming mode, Reed-Solomon 8 KiB pages), `src/wt_key`, `src/net/wt_dpdk` (+ the C shim, DPDK build only); plus MariaDB invocation | `Off` | reviewed + loopback-tested |

The proven-here units are **self-contained and allocation-free**: they work on caller-supplied buffers
with fixed-capacity storage, have no global mutable state, and never call out to the shell.

### 2.1 What is new, and what is inherited

The security-critical *new* code — the units this project adds — is proven here: the envelope, page
and segment parsers that chew hostile bytes off the wire, the page reassembler, the chunked-AEAD
position gate, and the `Secure` wrapper. That is what `tools/prove.sh` verifies.

The three erasure/crypto engines underneath are **not new** and are **not re-verified here**. Each is
proven in its upstream home and vendored verbatim, exactly as a trusted-but-proven dependency (§4):

- the **LT fountain codec** from [gnat-lt-pro](../unidir) — 175 checks, 0 unproved;
- the **Reed-Solomon codec** and fragment relay from [opc-diode](../opc) — part of its 387;
- **ChaCha20-Poly1305** from [SPARKNaCl](https://github.com/rod-chapman/SPARKNaCl) — its own published proof.

We rely on those proofs; we do not re-run them. (Beyond the principle, the LT decoder is a
600 000-edge generic instantiation whose re-analysis trips `gnatprove`'s frontend in this closure — a
concrete reason to consume it as the sealed, already-proven unit it is, alongside the crypto.) The
codecs are still exercised end-to-end for *function* by `bin/test_core` (byte-exact LT and RS
round-trips, AEAD seal/open), which is a different question from safety (§3.2).

## 3. What the proof establishes

`gnatprove` (level 2, `--steps=25000`) over the units proven here discharges **224 verification
conditions, 0 unproved, 0 justified** (86 run-time checks, 76 assertions + functional contracts, 18
loop-termination, 44 initialization + non-aliasing).

Reproduce with `./tools/prove.sh`.

### 3.1 The three obligations that are the point of the exercise

Absence of run-time errors is the floor, not the ceiling. Three specific contracts carry real security
weight, and each replaces something the shell would otherwise have to be *trusted* to get right:

**Path traversal — `Wal_Envelope.Parse`.** The receiver builds `archive_dir/<filename>` from a 64-byte
field that arrived over the wire. `Parse` proves the name is a bare, safe path component: non-empty,
no `/`, no leading `.` (which kills `.` and `..`), no control bytes, and nothing smuggled past a NUL.
Its postcondition hands that fact to the caller, so **the shell may concatenate the name without any
further check** — that obligation is discharged, not assumed.

**Out-of-bounds write — `Wal_Stream.Parse`.** A page header's `offset` field selects where in a 16 MiB
segment its 8 KiB payload lands. `Parse` proves the offset is page-aligned and strictly inside the
segment, which is what makes `Page_Of` total and its result a valid page index. A hostile offset is
rejected at the parse, never as an index.

**Silent corruption — `Wal_Segment.Is_Complete`.** Defined as a *quantifier over the bitmap* — "every
one of the 2048 pages is present" — not as `count = 2048`. This is the one place where an ordinary
implementation is quietly dangerous: a counter that over-counts by one (a duplicate page mis-classified
as fresh) declares a segment whole while a hole remains in it, and the shell renames it into the
archive, where MariaDB replays it as if it were sound. As a quantifier, "complete" is true **by
definition**, and no arithmetic argument about a counter has to hold for the mirror to be sound. `Count`
survives only for progress reporting and eviction, and nothing downstream may conclude completeness
from it.

### 3.2 What the proof does **not** establish

- **Not** "the LT decoder recovers the segment when enough symbols arrive," nor "Reed-Solomon rebuilds
  the page from any K fragments." Those are functional properties: they are validated empirically
  (byte-exact erasure round-trips in `tests/`) and *contained* by the authentication gate (§6), not
  proved.
- **Not** the correctness of ChaCha20 or Poly1305 — that is SPARKNaCl's proof (§4).
- **Not** anything about the trusted shell (§5), MariaDB, or the capture path.

## 4. The proof's trusted computing base (assumptions)

1. **Toolchain soundness.** GNAT 14.2.0 implements Ada correctly, and `gnatprove` with CVC5/Z3 is
   sound. The standard SPARK assumption.
2. **No injected assumptions.** There is **no `pragma Assume` and no justification** anywhere in the
   core — the "Justified" column of the proof summary is empty. Nothing is taken on faith inside the
   analysis.
3. **The vendored codecs' upstream proofs.** `tools/prove.sh` uses the LT codec, the Reed-Solomon
   codec, and SPARKNaCl through their *contracts* without re-verifying their bodies (§2.1). Each is
   proven in its own project; their strength is inherited, their soundness assumed exactly as the
   toolchain's is. SPARKNaCl's `sparknacl.gpr` is marked `Externally_Built`, and the LT/RS units are
   outside the proof scope, so `gnatprove` reads their contracts and analyses none of their bodies.
4. **Analyzed instance.** The proven-here units are verified at their concrete capacities
   (`Pages_Per_Seg = 2048`, `Max_Inflight = 4`, `Max_Payload = 16 MiB`, AEAD chunk `= 64 KiB`).
   Over-capacity input is dropped, never overflows. The vendored codecs carry their own instance
   bounds (LT `K = 7375`; RS `Max_K = 72`), fixed where they were proven.

## 5. Justifying the trusted shell

The shell does what a proof cannot reach: it opens sockets, reads and renames files, watches
directories with `inotify`, and hands finished binlogs to MariaDB. It is justified by three means,
in descending order of strength:

1. **It cannot cause the failures we care about.** The shell never decides that a segment is authentic
   or complete — the core does, and it will not say yes to a bad tag or a hole. The worst a buggy shell
   can do is lose data (which the diode's failure model already admits) or write a file the core has
   already vouched for.
2. **The dangerous string never comes from the shell.** Filenames are proven safe *before* the shell
   sees them (§3.1), so the classic shell bug — path traversal through a concatenation — is not
   available to it.
3. **Review and end-to-end test.** It is small, and it is exercised end-to-end by the loopback tests
   (archive over LT, streaming over Reed-Solomon, binlog rotation) and — on the DPDK path — over memif.

### 5.1 The optional DPDK transport

A default build is pure Ada over `GNAT.Sockets` UDP and pulls in no DPDK. With `WITH_DPDK=yes`, the
streaming daemons move packets as raw Ethernet frames through a poll-mode driver instead. This **grows
the TCB**: DPDK's EAL, mempool and NIC PMD — a large third-party C body — plus a small **mandatory C
shim** (`src/net/dpdk/wt_dpdk_shim.c`) land on the data path, because DPDK's `rte_eth_rx/tx_burst` are
`static inline` and export no symbol Ada can link. The shim is kept small and total so it can be
reviewed line by line: an mbuf never escapes it, RX is bounded and drops non-matching EtherTypes, and
Ada holds no DPDK pointer. What the DPDK build changes is *what you trust*, not what is proven —
`tools/prove.sh` is byte-for-byte the same (224 checks), because the proven core never names a
transport. Real kernel bypass (`vfio-pci`) additionally needs root, an IOMMU and a spare NIC; the
memif test in `tools/dpdk-test.sh` drives the same code path with none of those, and is **not** itself
a bypass.

## 6. The integrity and confidentiality gate

**Encrypt-then-encode.** An object is sealed *before* it is fragmented, so the erasure code protects
ciphertext. A mis-decode (from loss) and a forgery (from an attacker on the fibre) are therefore the
same event to the receiver: a Poly1305 tag that fails. Both are **dropped**, never written.

**Position is authenticated, not just content.** Every chunk of an object is sealed with a nonce that
contains its index, so an attacker cannot rebuild a segment out of correctly-tagged chunks taken from
*other* segments. Without this, the tag would be sound and the segment would still be a forgery —
assembled entirely from authentic material. See `Wal_Sealed`.

**Safe degradation.** Every failure path drops. There is no path on which a doubtful object is written
"just in case", because on a one-way link there is no way to resolve the doubt later.

## 7. Residual risks (what can still go wrong)

Stated plainly, because a diode's honest failure mode is loss:

- **Unrecoverable loss.** If a segment fails to decode even with the fountain's overhead, the standby
  blocks forever — MariaDB will wait for that binlog and replay nothing after it. This is inherent
  to one-way WAL shipping, not a defect of this implementation. Mitigations: raise the LT overhead;
  keep re-emitting fresh coding symbols for recent segments in the background (a rateless code makes
  this nearly free); and, in the last resort, a fresh base backup.
- **Replay of a whole, authentic, old object.** Chunk-position binding stops splicing *within* an
  object, but an attacker who replays an entire old segment verbatim presents something genuinely
  authentic. MariaDB's own GTID ordering rejects a binlog it has already replayed, which contains
  this — but it is the database, not the proof, that does so.
- **Nonce uniqueness** rests on the per-run random salt plus a monotone sequence; a salt collision
  across runs would break AEAD's guarantees.
- **Key management** is out of band, by design.
- **The link is assumed physically one-way.** If the "diode" passes traffic backwards, none of this
  argument is about your system.

## 8. Reproducing the evidence

```sh
./tools/build.sh     # build (bootstraps the vendored SPARKNaCl library once)
./tools/prove.sh     # gnatprove over this project's units: 224 checks, 0 unproved, 0 justified
./bin/test_core      # functional sanity: round-trips + path-traversal & OOB refusals
```
