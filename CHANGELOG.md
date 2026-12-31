# Changelog

## 0.1.18 (2026-12-31)

- Timing, round 2 (`tests/timing_round2.rs`): A/B pairs, fresh-key tests and
  the deciding ML-KEM test, valid ciphertext vs the same one with ONE bit
  flipped. Run on x86 (Cloud Run, 2M samples) and Apple M5 (20M samples).
  **ML-KEM-768, X25519 and Ed25519: no leak seen on either machine.**
  **P-256 (ECDSA signing and k*G) leaks a little time on Apple Silicon**
  (in RustCrypto `p256`, not this crate): prefer X25519MLKEM768 and
  ML-DSA/Ed25519; keep P-256 only for old peers. Details in SECURITY.md.
- New: learning fuzzers in `fuzz/` (keyload incl. ML-DSA key parts, verify,
  kx) on the pure-Rust pure-fuzz engine; 1 h each, about 13M inputs, 0
  crashes.
- SECURITY.md: NIST's 2027 deadline for curves under 384 bits; the hybrid
  X25519MLKEM768 stays secure because ML-KEM carries it.
- Internal: ML-DSA key loading refactor; Cargo.lock updated (rustls-webpki
  fork, serde_json 1.0.158). No API change.

## 0.1.17 (2026-12-30)

- Fix: `extract_keys` of ChaCha20-Poly1305 (a public trait method) panicked
  on an IV of the wrong length; it now returns an error, as AES-GCM does.
- Hardening: the hybrid key share split (X25519MLKEM768, SecP256r1MLKEM768)
  goes through one checked helper that refuses any other length and never
  panics.
- New: Kani proof harnesses (`src/**/proofs.rs`, `cfg(kani)`, dev tool only,
  not compiled into normal builds) for the share split, QUIC header
  protection and the ML-DSA key parts.
- New: `tests/timing.rs` (dudect-style, `#[ignore]`). 20M-sample runs on
  Apple M5 flagged nothing in the fresh-secret tests; open gaps are listed
  in SECURITY.md. No new dependencies. Not audited.

## 0.1.16 (2026-12-27)

- New: ML-DSA-44/65/87 (FIPS 204) signing keys, `sign::mldsa`, so a server or
  client can prove itself with a post-quantum certificate or raw public key in
  TLS 1.3. Until now this crate only verified them. Loaded by the provider
  from PKCS#8 (seed, or seed and expanded key; RFC 9881) or from a seed.
  Randomized signing; keys wiped on drop (feature `zeroize`). The verifying
  side still needs the `mldsa_certs` switch; the default provider is unchanged.
- New: QUIC. The three TLS 1.3 suites now carry their QUIC keys (RFC 9001),
  so `rustls::quic` and QUIC libraries work with the provider as it is; the
  keys were in the crate but not connected. TLS over TCP is unchanged.
- Tests: `tests/mldsa_sign.rs`, `tests/quic.rs`. By hand: OpenSSL 4.1.1 and
  3.5.10 clients complete TLS 1.3 handshakes over X25519MLKEM768 with this
  provider as the server on ML-DSA-44, 65 and 87 certificates.
- Full test suite with all features and without `zeroize`, clippy and
  cargo deny: no warnings. No new dependencies. Not audited.
- README: the title and one table row were damaged since 0.1.3; repaired.

## 0.1.15 (2026-12-27)

Dependency update, no API change:

- pastey 0.2.3 -> 0.2.4 (minimum raised).
- Lockfile: cipher 0.5.2 -> 0.5.3 (stream cipher traits: performance),
  curve25519-dalek 5.1.0 -> 5.1.1 (AVX-512 build fix without
  `precomputed-tables`), cc 1.15.0 -> 1.16.0, proc-macro2 1.0.107 -> 1.0.112.
- Tests: the two wipe-on-drop checks now need the `zeroize` feature they check,
  so the test suite also builds without it.
- Full test suite with all features and without `zeroize`, clippy and
  cargo deny: no warnings.

## 0.1.14 (2026-12-21)

Dependency update, no API change:

- Lockfile: block-buffer 0.12.2 -> 0.12.3 (hashes), cc 1.14.0 -> 1.15.0,
  libc 0.2.191 -> 0.2.192.
- Full test suite: no failures.

## 0.1.13 (2026-12-17)

Dependency update, no API change:

- Lockfile: keccak 0.2.3 -> 0.2.4 (through sha3, used by ML-KEM and
  ML-DSA).
- Full test suite, clippy and cargo deny: no warnings.

## 0.1.12 (2026-12-14)

Dependency update, no API change:

- Lockfile: autocfg 1.5.1 -> 1.5.2 (build script of num-traits, reached
  through rsa, crypto-bigint and elliptic-curve).
- Full test suite, clippy and cargo deny: no warnings.

## 0.1.11 (2026-12-13)

Dependency update, no API change:

- ml-kem 0.3.7 -> 0.3.8 (minimum raised).
- module-lattice 0.2.6 -> 0.2.7 (through ml-kem).
- Full test suite, clippy and cargo deny: no warnings.

## 0.1.10 (2026-12-11)

Dependency update, no API change:

- rustls 0.23.48 -> 0.23.49 (minimum raised). Upstream changes that reach
  this provider:
  - A TLS 1.3 client sends key shares for its most preferred post-quantum
    group and its most preferred classical group. With this provider's
    defaults that stays X25519MLKEM768 and X25519.
  - A TLS 1.3 server picks the most secure group the client supports
    (post-quantum first, then P-384), not the first one the client listed.
    A server using this provider with a client that has no ML-KEM may now
    settle on P-384 instead of X25519.
  - Fix: a server no longer rejects a second ClientHello without
    `pre_shared_key` after a HelloRetryRequest (broken since 0.23.45).
  - The `ClientConfig::builder()` family that uses the process-default
    provider is deprecated upstream. This crate does not use it.
- Lockfile: cc 1.14.0, find-msvc-tools 0.1.18 (lockfile only, never built:
  this crate compiles no C).
- Full test suite, clippy and cargo deny: no warnings.

## 0.1.9 (2026-12-10)

Documentation only, no code or dependency change:

- README: formal release policy. This crate is released every time any
  dependency changes or any weakness is found, with no exceptions; several
  releases a day is normal. Patch releases never change the API.
- README: alternatives for projects that want fewer updates (pinning,
  rustls with aws-lc-rs, upstream rustls-rustcrypto, rustls with ring).
- SECURITY.md: only the newest release is supported; fixes are not
  backported.

## 0.1.8 (2026-12-10)

Dependency update, no API change:

- ecdsa 0.17.0 -> 0.17.1 (minimum raised). Upstream yanked 0.17.0: it
  truncated long prehashes wrongly for P-521, which could reuse a
  deterministic nonce and expose a P-521 signing key. This crate has no P-521
  signing or verification (P-256 and P-384 only), so it was never affected;
  the minimum is raised so no build can resolve the yanked release.
- ml-dsa 0.1.2 -> 0.1.3 (minimum raised, standby ML-DSA verification):
  constant-time long multiplies on Arm Cortex-M3 and stricter hint-decode
  tests. Phones, desktops and servers were not affected.
- Lockfile: keccak 0.2.3, hybrid-array 0.4.16, cpufeatures 0.3.2.
- deny.toml: ring, aws-lc-rs, aws-lc-sys and security-framework are banned
  outright (the per-crate exceptions inherited from the oxitls workspace are
  gone; none of those crates is used here). cargo deny: no warnings.
- Every test passes on the new versions (63): Wycheproof, NIST ACVP ML-KEM,
  the two review suites and api_coverage. cargo audit: no warnings.

## 0.1.7 (2026-12-09)

Dependency update, no API change:

- ml-kem 0.3.4 -> 0.3.7 (minimum raised): upstream fixes for secret-dependent
  timing on Arm Cortex-M3 (0.3.5) and plain RV32I (0.3.7), faster 16-bit NTT
  arithmetic, and the cached public matrix. Phones, desktops and servers
  (aarch64, x86_64) were not affected by those timing issues.
- getrandom 0.4.4 (minimum raised).
- Test-only: serde_json 1.0.157 (RUSTSEC-2026-0649, -0650, -0659; used only
  to read the NIST ACVP fixture, never shipped).
- Every test passes again on the new versions: Wycheproof, NIST ACVP ML-KEM,
  the two review suites and api_coverage.

## 0.1.6 (2026-12-06)

Fixes from a second, complete independent review (every file, Cargo.toml
included, each finding confirmed by a failing test, `tests/review2_fixes.rs`):

- Feature `zeroize` (default) now also wipes the traffic-key ciphers (AES-GCM
  round and GHASH keys, ChaCha20-Poly1305 and ChaCha20 keys) on drop, and the
  ML-KEM shared secrets after use. Affects every connection.
- RSA signing keys are measured in exact bits (2041-2047-bit keys loaded and
  then failed every handshake).
- QUIC (not offered by `provider()`): ChaCha20 header protection gives the
  RFC 9001 mask for every counter, including 0xffffffff (0.1.5 returned an
  error there, which quinn unwraps).

## 0.1.5 (2026-12-06)

Fixes from a full independent review of every file (inherited code
included), each with a regression test (`tests/review_fixes.rs`), plus a new
test that calls every public piece at least once (`tests/api_coverage.rs`:
every cipher suite x key-exchange group handshake with data, every signing
key type and scheme, every QUIC key builder).

- P-256/P-384 key shares and ECDSA certificate keys: only uncompressed points
  are accepted (RFC 8446 4.2.8.2; same as ring / aws-lc-rs). Reachable by
  default, but only made the provider more lenient.
- Signing keys implement `public_key()`, so rustls refuses a certificate
  paired with the wrong private key when the config is built.
- RSA signing keys must be 2048 to 8192 bits at load (a 1024-bit key loaded and
  then failed every RSA-PSS-SHA512 handshake).
- QUIC (not offered by `provider()`): the AES-128/AES-256 key builders now
  build AES-GCM packet keys of the right length (they built ChaCha20-Poly1305
  with 32-byte keys, so AES QUIC could not interoperate; checked against the
  RFC 9001 Appendix A keys), with the RFC 9001 6.6 limits; ChaCha20 header
  protection no longer panics when the peer's sample is the last block
  counter. New `quic::PacketKey::with_cipher`.

## 0.1.4 (2026-12-06)

Fixes from an outside code review of 0.1.3. None reach a default TLS connection
(QUIC is not offered by `provider()`; the others are key export and zeroing),
so no hurry to update, but each was a real bug inherited from upstream
rustls-rustcrypto, now with a regression test (`tests/review_fixes.rs`):

- QUIC `PacketKey::decrypt_in_place` panicked on every valid packet (copied the
  tag-length buffer back into a slice of a different length).
- `extract_keys` (kTLS / `extract_secrets`) reported the wrong cipher: TLS 1.3
  AES-128-GCM as AES-256, TLS 1.2 AES-256-GCM as AES-128; and TLS 1.2 AES-GCM
  panicked building the nonce (now fixed IV ‖ explicit nonce, as in rustls).
- Feature `zeroize` now also zeroes ML-KEM decapsulation keys on drop.
- `deny.toml`: the inherited advisory ignore list was stale; it is now empty
  and `cargo deny check` passes.
- README: for a fixed TLS policy, install `provider_with(Standby::OFF)`
  instead of `provider()`, which reads the standby env switches.

## 0.1.3 (2026-12-06)

Standby post-quantum switches, OFF by default: nothing changes for existing
users until one is switched on (in code with `provider_with(Standby { .. })`,
or without a rebuild with `RUSTLS_PQ_MLDSA_CERTS=1` / `RUSTLS_PQ_MLKEM_ONLY=1`).

- `mldsa_certs`: ML-DSA-44/65/87 verification for certificates and TLS 1.3
  handshake signatures (RustCrypto `ml-dsa`, pure Rust). Tested with the 610
  Google Wycheproof ML-DSA verify vectors that use the empty context.
- `mlkem_only`: ML-KEM-1024 key exchange (NamedGroup 0x0202) first, then
  X25519MLKEM768, and no classical-only group.
- Tests: handshakes in every switch combination, env switches, random-input
  robustness for the new verifiers and key exchange.
- README example no longer wraps the doctest in `fn main` (clippy).

## 0.1.2 (2026-12-04)

- Security: an all-zero X25519 shared secret (a low-order peer key) now aborts
  the handshake, in plain X25519 and in both halves of X25519MLKEM768 (server
  answer, client completion and the X25519 fallback), as RFC 8446 §7.4.2
  requires and rustls's ring / aws-lc-rs providers do. Found by the new
  Wycheproof run.
- Tests: Google Wycheproof (8,449 vectors through the provider's own
  verifiers, key exchange and key schedule, plus the AEAD and ML-KEM
  primitives it uses), NIST ACVP ML-KEM-768 (80 vectors) and a randomized
  robustness test. See the README table.

## 0.1.1 (2026-12-04)

Hardening of code inherited from upstream rustls-rustcrypto, each with a test:

- AES-GCM suites (TLS 1.2 and 1.3) now set `confidentiality_limit` to 2^24
  records (RFC 8446 §5.5, same as rustls's ring / aws-lc-rs providers), so
  rustls rotates the key or closes the connection; upstream had no limit.
- RSA signature verification rejects moduli under 2048 or over 8192 bits
  (upstream accepted 1024-bit keys).
- TLS 1.2 ChaCha20-Poly1305: a record shorter than the 16-byte tag is a clean
  `DecryptError` instead of a length underflow (panic in debug builds).

## 0.1.0 (2026-12-04)

First release as `rustls-pq-rustcrypto`.

- Post-quantum hybrid key exchange X25519MLKEM768 (ML-KEM-768 + X25519,
  FIPS 203), offered first by default; classical X25519 / P-256 / P-384 kept
  as fallbacks, with the X25519 share sent alongside so a classical-only
  server answers without a HelloRetryRequest.
- Current RustCrypto generation; fixes for RUSTSEC-2026-0104, RUSTSEC-2026-0387,
  RUSTSEC-2026-0620 and RUSTSEC-2024-0436.
- Test: the default provider negotiates X25519MLKEM768 in a real handshake.
