# Security policy

Report a vulnerability privately to **security@jjir.org**, or through GitHub's
"Report a vulnerability" (private advisory) on this repository. Please do not
open a public issue for a security problem.

We answer within 3 business days. A fix for a confirmed issue ships as a new
release with a RustSec advisory where one applies.

Supported: the latest released version only. This crate is released every
time a dependency changes or a weakness is found (see README, "Release
policy"); several releases a day is normal. Fixes are not backported, so stay
on the newest `0.1.x` (patch releases never change the API).

This crate has **not** been formally audited (see README, "What this is not").

## Doors: how this crate is checked (no paid audit)

Every known way in, the test that closes it, and its status. A paid audit
would add a signature, not more evidence; we publish the evidence instead.

| Door | Test | Status |
|---|---|---|
| Wrong math | Google Wycheproof + NIST ACVP (README, "Tested against") | all pass |
| Crash or garbage input | `tests/robustness.rs` (random signatures, key shares, records) | all pass |
| Known weaknesses | `cargo deny` with no ignored advisory; release on every dependency change | none |
| Memory bugs, C code | pure Rust; no C crate in the lockfile | none |
| Timing leaks | `tests/timing.rs` (dudect, Welch t-test; deciding tests draw a fresh random secret per sample) | Apple M5, 20M samples (2026-12-29/30): X25519 \|t\| 1.43, ML-KEM-768 valid vs invalid 1.78, ECDSA P-256 1.67, AES-GCM 1.13, ChaCha20-Poly1305 1.73, Ed25519 4.10. No leak seen in these tests (limit 4.5); still open: Ed25519 re-run, splits by the derived scalar and nonce (Ed25519, ECDSA), ML-KEM across keys, the A-vs-B test of the repeated-data explanation, and x86 |
| Logic holes in our own code | Kani proofs of parsing and glue | planned |
| Unexpected inputs over hours | long fuzzing run | planned |

The math inside the RustCrypto crates is not re-proven here; this crate's own
code around it is.

## Why ML-KEM stays on RustCrypto `ml-kem` (libcrux checked 2026-12-29)

`libcrux-ml-kem` 0.0.13 (Cryspen) was examined as a replacement. It is pure
Rust (no C, build scripts only set cfg flags) and its math is partly proven
with hax/F*, but:

- the proofs cover the portable code and most of the x86 AVX2 code; the ARM
  NEON code (iPhone, Mac, Android) is 0% proven for its math, and that code
  shipped RUSTSEC-2025-0133 (wrong shared secrets on aarch64);
- forcing the proven portable code needs build-time env vars
  (`LIBCRUX_DISABLE_SIMD128/256=1`) that every user of this crate would have
  to set; we cannot enforce them;
- inline `asm!` on aarch64 (libcrux-secrets), ~345 `unsafe` (RustCrypto: 34),
  0.0.x API, no published constant-time proof.

Decision: keep RustCrypto `ml-kem` in the crate. Planned: libcrux as a
test-only dependency, cross-checking both implementations on many random
seeds (same keys, ciphertexts and shared secrets, ML-KEM-768 and 1024).

## Timing test: how to get a clean result

- A Mac cannot reserve a core. Run the test at NORMAL priority (`nice` sends it
  to the efficiency cores, where it is interrupted more) and ask every other
  session to limit builds to 6 jobs (`CARGO_BUILD_JOBS=6`) for the night, so the
  4 performance cores stay mostly free.
- Other load cannot fake a leak (the two input classes are interleaved at
  random); it only makes small leaks harder to see. A suspicious result is
  re-run on a quiet machine.
- Results hold only for the chip they ran on: run on Apple Silicon AND once on
  the x86 of Cloud Run.

### Results 2026-12-29/30 (Apple M5) and what they taught

- The classic fixed-vs-random design flagged ML-KEM (|t| 265), X25519 (145)
  and ECDSA (540) at 20M samples, with differences of only 0.03-0.35%. A
  control run with BOTH classes random was clean, and DIT did not change it.
  Likely cause (a hypothesis, not yet proven by an A-vs-B test): on this chip one input repeated millions of times runs slightly
  differently from fresh data (fixed-invalid vs random-invalid ML-KEM gave the
  same flag, so it is not the rejection path).
- So those tests now only REPORT. The deciding tests draw a new random secret
  every sample and split by a property of it (Hamming weight; valid vs invalid
  ciphertext). At 20M samples none flagged (table above). Gaps: weight of an Ed25519 seed says nothing about the hashed scalar or nonce; ECDSA is not split by k; ML-KEM uses one key.
