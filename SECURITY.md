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
| Timing leaks | `tests/timing.rs` (dudect, Welch t-test; deciding tests draw a fresh random secret per sample) | Apple M5, 20M samples (2026-12-29/30): X25519 \|t\| 1.43, ML-KEM-768 valid vs invalid 1.78, ECDSA P-256 1.67, AES-GCM 1.13, ChaCha20-Poly1305 1.73, Ed25519 4.10. No leak seen in these tests (limit 4.5); still open: Ed25519 re-run, splits by the derived scalar and nonce (Ed25519, ECDSA), ML-KEM across keys, the A-vs-B test of the repeated-data explanation. x86: ML-KEM-768 valid vs random flagged, but valid vs one bit flipped (the attack) clean 3 of 3 (section below) |
| Logic holes in our own code | Kani proofs (`src/**/proofs.rs`, `cargo kani`) | 2026-12-30: 4 of 5 proven (key share lengths and split, QUIC header protection round trip, ML-DSA seed-only form). Open: ML-DSA `parts` never panics on ANY input; the DER reader is too big for Kani even at 12 bytes (no answer in 9 min); covered by the robustness test and the keyload fuzzer (1 h, 0 crashes) |
| Unexpected inputs over hours | learning fuzzers on our pure-Rust engine (`fuzz/`: keyload incl. ML-DSA `parts`, verify, kx; run in fuzz/README.md) | 2026-12-30: 1 h each on one core, about 13M inputs in all, 0 crashes, nothing verified. Longer runs next |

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

## Which algorithms are trash after 2027 (NIST, checked 2026-12-30)

NIST (algorithm transition page, updated 2026-12-30; IR 8547, Oct 2026):
elliptic curves under 384 bits (P-256, Ed25519, X25519) are deprecated now
and disallowed for signing and new key exchange after 2027-12-31. Checking
old signatures stays allowed. RSA and P-384+ follow (deprecated 2029,
disallowed 2031+).

- **X25519MLKEM768 (our default) stays secure.** IR 8547 §4.1.2: a hybrid
  is fine "as long as at least one of the inputs … comes from an approved
  key-establishment scheme … even if other inputs are disallowed".
  SP 800-227 §4.6 uses ML-KEM + X25519 as its own example. If X25519 is
  broken, ML-KEM still protects the key.
- **ML-KEM-only mode:** fine.
- **Plain X25519 / P-256 / Ed25519 / ECDSA alone:** do not use for new
  connections or signatures after 2027; kept only to talk to old peers.
  Plan: mark them deprecated in the docs and make ML-KEM / ML-DSA the
  documented defaults.
- **Signatures have no hybrid escape:** anything signing with P-256 (the
  C2PA certificates in jjir-c2pa, any P-256 receipt signing in ruchecker)
  must move to ML-DSA (or P-384 as a stopgap) before 2028.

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


### x86 results 2026-12-30 (Cloud Run job, 1 vCPU gen2, 2M samples, shared machine)

| Test | Run 1 | A/A control | Run 2 (TIMING_SEED=1) |
|---|---|---|---|
| ML-KEM-768 fresh valid vs fresh random | **28.78** | 2.05 | **22.85** |
| X25519 fixed vs random secret | +10.00 | 1.93 | -10.53 |
| Ed25519, ECDSA P-256 (fixed and by weight), X25519 by weight, AES-GCM and ChaCha tag | 0.44 to 1.58 | | |

**OPEN: ML-KEM-768 flagged twice on x86, same sign, mostly in the faster crops.** The mean moved the other way in run 2, and the control ran on a faster host (13 us per call vs 18 us), so the control does not rule out the hardware. Next: control on the same host type, then find the step. X25519 changed sign between runs and shows only in the 50-70% crops: most likely noise, closed only by a quiet-machine run. Cost of all three runs about USD 0.13.

**Same-moment runs (2026-12-30 afternoon, ML-KEM only, each real run started together with a control):** real runs |t| 13.10, 20.37, 23.37 (all LEAK); controls 1.71, 1.46, 2.35 (all clean), on hosts of both speeds. So the signal is NOT the cloud host: decapsulating a valid ciphertext and a random one has a different time profile on x86. The sign changes across crops (slower tail, faster middle), so it is a shape difference, not a plain "slower". Caveat: random bytes differ from a valid ciphertext in PUBLIC ways too; the deciding test is a valid ciphertext vs the same ciphertext with ONE bit flipped (what a real attacker sends). That test runs tonight.

**Deciding test, valid vs ONE bit flipped (2026-12-30, `mlkem768_valid_vs_one_bit_flipped`, 3 runs + 3 same-moment controls):** real 1.31, 1.75, 1.68; controls 2.04, 1.03, 1.34. **No leak seen.** What an attacker can actually send (a valid ciphertext with a small change) is decapsulated in the same time as the valid one. The valid-vs-random flag came from how random bytes differ from a ciphertext in public ways, not from the secret key. ML-KEM-768 on x86: CLOSED for this test design.

**Full round 2 on x86 (job `pq-timing-dfx6z`, 2M samples, finished 2026-12-31 02:27 UTC, 8 passed):** every test clean. A/B pairs: ECDSA P-256 1.39/1.56/1.56, ML-KEM-768 2.57/1.32/1.41, X25519 1.76/1.48/2.51. Ed25519 by nonce 0.68, by scalar 1.85; ML-KEM fresh keys 2.08, valid vs one bit flipped 1.76; P-256 k*G by weight of k 1.62. X25519's earlier ±10 did not come back: noise. Total GCP cost under USD 1.

### Quiet-Mac night run 2026-12-31 (Apple M5, 20M samples, `target/timing-night-2026-12-30.log`)

| Test | Result (max \|t\|) |
|---|---|
| ML-KEM-768 A/B pairs | 3.21, 2.73, 1.34 (clean) |
| ML-KEM-768 valid vs one bit flipped | 2.11 (clean) |
| ML-KEM-768 fresh keys by seed weight | 1.01 (clean) |
| X25519 A/B pairs | 1.39, 1.47, 1.36 (clean) |
| Ed25519 by nonce / by scalar weight | 2.47 / 2.06 (clean) |
| **ECDSA P-256 sign, key A vs key B** | **2103, 1551, 2021 (LEAK)**, about 1.4 us of 94 us, sign flips between pairs |
| **P-256 k*G, fresh k, by weight of k** | **64.70 (LEAK)**, about 55 ns of 90 us, in the 90-99% crops |

Stopped by the owner at 07:42 while the A/A control was still on its first
ECDSA pair (20M samples of 94 us take hours), so **no Mac control result**,
and the X25519 fixed-vs-random step did not run.

**Verdict for this release:** ML-KEM-768, X25519 and Ed25519 show no leak on
either machine. **P-256 (ECDSA signing and k*G) is NOT clean on Apple
Silicon:** the k*G test uses a fresh random k every sample, so repeated data
cannot explain it; the time depends a little on the secret. Treat P-256 here
as leaky on ARM until proven otherwise. It lives in RustCrypto `p256` /
`primeorder`, not in this crate. Action: prefer X25519MLKEM768 (default) for
key exchange and ML-DSA or Ed25519 for signatures; keep P-256 only to talk to
old peers; report upstream to RustCrypto with these numbers.

**OPEN: ECDSA P-256 signing time depends on which key signs, on Apple Silicon.** With a fixed key and message the RFC 6979 nonce is fixed too, so A vs B differs in both the key and the nonce. The same test on x86 was clean (but at 2M samples and 360 us per call, far noisier). Next, in this run: the A/A control (same key on both sides) and P-256 k*G by weight of k. If the A/A control is clean, the difference is real and sits in RustCrypto `p256`/`primeorder` signing on ARM (candidates: the nonce inversion, the scalar multiplication, or Apple's data-dependent hardware behaviour without DIT). ML-KEM, X25519 and Ed25519 are not affected. P-256 is already on NIST's 2027 list (section above), so the fix path is ML-DSA, not patching P-256.
### Mistakes in the first round (2026-12-29/30), and the fixes

Written down so nobody repeats them. Found by a second Claude session reviewing
`tests/timing.rs`; all fixed in `tests/timing_round2.rs` (harness shared in
`tests/timing_common/`).

| Mistake | Why it hid a leak or misled | Fix |
|---|---|---|
| Called the result "no leak" | A test can only say "no leak SEEN in this design" | Wording changed; open gaps listed |
| Ed25519 split by the weight of the SEED | Signing uses SHA-512(seed) as scalar and a hashed nonce; seed weight says nothing about either | Split by the weight of the derived scalar, and of the nonce r |
| ECDSA never split by the nonce k | k*G is the most sensitive step; k is hashed from key and message (RFC 6979) | Time P-256 k*G with fresh k, split by the weight of k |
| ML-KEM with one fixed key | Says nothing about timing that depends on the decapsulation key | New key every sample, split by seed weight |
| "Repeated data" stated as the cause | The both-random control does not test it | A vs B fixed secrets (3 pairs) next to A vs A |
| Ed25519 \|t\| 4.10 waved through | Close to 4.5; only a longer run with another seed tells chance from a real effect | Re-run with `TIMING_SEED` and 80M samples |
| Estimated 32 min for ECDSA | A fresh key per sample costs more than the signing; the run took 9 h and ran past 6am | Estimate from the per-sample time including prep |
| ML-KEM "valid vs random" was the deciding test | Random bytes differ from a real ciphertext in public ways (format, compression), so x86 flagged it (|t| 13 to 29) and it looked like a leak for a day | Deciding test is now valid vs the same ciphertext with one bit flipped (what an attacker sends); clean 3 of 3 |

Kani mistake (same night): the first proof hung 10+ minutes. Dropping a
rustls `Error` (it can hold a Vec) is a loop with no bound, which Kani cannot
finish. Fix: the proven logic (`split_exact`) returns `Option`; the QUIC proof
reads the `Result` without dropping it. Rule: a Kani harness never drops a
type that owns a Vec or String.
