# rustls-pq-rustcrypto

A pure-Rust [RustCrypto]-based `CryptoProvider` for [rustls] 0.23 that offers
the **post-quantum hybrid key exchange X25519MLKEM768 first, by default**.

- **Post-quantum by default.** Every TLS 1.3 handshake offers
  X25519MLKEM768 (ML-KEM-768, NIST FIPS 203, combined with X25519; IANA
  0x11ec, the same group browsers, Cloudflare and Google already negotiate).
  Peers without ML-KEM fall back to X25519, P-256 or P-384 with no extra
  round trip.
- **Nothing but Rust.** No C, no `ring`, no `aws-lc`, no OpenSSL, no build
  scripts compiling C. Cross-compiles anywhere Rust does (musl, iOS,
  Android, WASI).
- **Updated constantly.** A new release follows every dependency update and
  every advisory, the same day when possible; see
  [Release policy](#-release-policy-updated-constantly-no-exceptions).
- **Current RustCrypto generation, no known advisories.** Includes the fixes
  for RUSTSEC-2026-0104 (rustls-webpki CRL panic: dependency removed),
  RUSTSEC-2026-0387 (crypto-bigint), RUSTSEC-2026-0620 (curve25519-dalek)
  and RUSTSEC-2024-0436 (`paste` replaced by `pastey`).

## Why

Traffic recorded today can be decrypted later once a large enough quantum
computer exists ("harvest now, decrypt later"). The fix is a hybrid key
exchange: an attacker must break **both** ML-KEM-768 and X25519. Until now
the pure-Rust RustCrypto providers for rustls offered only classical groups;
the providers that do offer X25519MLKEM768 rely on C or assembly
(`aws-lc-rs`) or on assembly backends.

## Use

```toml
[dependencies]
rustls = { version = "0.23", default-features = false, features = ["std", "tls12"] }
rustls-pq-rustcrypto = "0.1"
```

```rust
// First thing in main: install the provider for the whole process.
rustls_pq_rustcrypto::provider()
    .install_default()
    .expect("no other provider installed");
// ... build ClientConfig / ServerConfig as usual.
```

Check that a connection really used the post-quantum group:

```rust,ignore
let group = conn.negotiated_key_exchange_group().map(|g| g.name());
assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
```

## What it supports

| | |
|---|---|
| Key exchange | **X25519MLKEM768** (TLS 1.3, first), X25519, P-256, P-384 |
| Cipher suites | TLS 1.3: AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305; TLS 1.2 (feature `tls12`): ECDHE with the same AEADs |
| QUIC | the TLS 1.3 suites with their RFC 9001 packet and header keys (0.1.16), checked against the RFC's own values |
| Signatures | ECDSA P-256/P-384, Ed25519, RSA-PSS, RSA PKCS#1 v1.5; ML-DSA-44/65/87: signing with your key, verifying with the switch below |

Signatures are classical by default. ML-DSA certificates are not yet issued by
public certificate authorities; ML-DSA verification is built in as a standby
switch (below).

## ML-DSA signing keys (0.1.16)

For services where you hold both ends (your own certificate authority, pinned
or raw public keys): ML-DSA-44, 65 and 87 (FIPS 204) private keys sign TLS 1.3
handshakes. `with_single_cert` and `with_client_auth_cert` load them like any
other key, from PKCS#8 with the seed, or with the seed and the expanded key
(RFC 9881; what OpenSSL 3.5 writes). A file with the expanded key alone is
refused. From a seed of your own:

```rust
use rustls_pq_rustcrypto::sign::mldsa::MlDsa87SigningKey;
# let seed = [7u8; 32];
// 32 bytes from a cryptographic random generator; keep them secret.
let key = MlDsa87SigningKey::from_seed(&seed)?;
let spki = key.public_key_der(); // what the other end pins
# let _ = spki;
# Ok::<(), rustls::Error>(())
```

The side that **verifies** must have the `mldsa_certs` switch on (below): a
peer without it does not offer ML-DSA and the handshake fails instead of
falling back. Nothing changes for classical keys.

## Standby switches (0.1.3, OFF by default)

Two post-quantum options are compiled in but switched off, so the day one is
needed it is a setting, not a new release. With both off the provider is
exactly the 0.1.2 provider.

| Switch | Env (std) | Turns on |
|---|---|---|
| `mldsa_certs` | `RUSTLS_PQ_MLDSA_CERTS=1` | ML-DSA-44/65/87 certificate and handshake signature verification (FIPS 204, RFC 9881, draft-ietf-tls-mldsa) |
| `mlkem_only` | `RUSTLS_PQ_MLKEM_ONLY=1` | key exchange ML-KEM-1024 first, then X25519MLKEM768, and **no classical-only group** (TLS 1.3 only; a peer without ML-KEM fails) |

`provider()` reads the env switches, so a running service can be flipped
without a rebuild. If your process environment is not fully under your
control, or you want a policy fixed at build time, install
`provider_with(Standby::OFF)` (or an explicit `Standby`) instead: then no
environment variable can change it. In code:

```rust
use rustls_pq_rustcrypto::{provider_with, Standby};
let p = provider_with(Standby { mldsa_certs: true, ..Standby::OFF });
# let _ = p;
```

## Tested against public test vectors

Every release runs, in `cargo test`:

| Suite | What | Vectors |
|---|---|---|
| [Google Wycheproof](https://github.com/C2SP/wycheproof) (via the [`wycheproof`](https://crates.io/crates/wycheproof) crate) | ECDSA P-256/P-384, Ed25519, RSA PKCS#1 v1.5 and PSS (2048–4096), through this provider's own verifiers | 4,726 |
| Google Wycheproof | X25519, P-256/P-384 ECDH and the X25519MLKEM768 key shares, through this provider's key exchange; exact X25519 and ML-KEM-768 values | 3,105 |
| Google Wycheproof | HKDF-SHA256/384 through the provider's TLS 1.3 key schedule; AES-GCM and ChaCha20-Poly1305 | 618 |
| Google Wycheproof | ML-DSA-44/65/87 verify (empty context, as TLS and X.509 use it), through the standby ML-DSA verifiers | 610 |
| ML-DSA signing (`tests/mldsa_sign.rs`) | keys and certificates written by OpenSSL 3.5, the public key of every Wycheproof signing seed, signatures checked by the verifiers above, TLS 1.3 handshakes with server and client certificates | 3 levels |
| [NIST ACVP](https://github.com/usnistgov/ACVP-Server) ML-KEM-768 (FIPS 203) | key generation, encapsulation, decapsulation, encapsulation- and decapsulation-key checks (fixture with source commit in `tests/fixtures/acvp_mlkem768.json`) | 80 |
| Randomized robustness (`tests/robustness.rs`) | random signatures, key shares and TLS records of random length: must never verify, decrypt or panic | 3,000 rounds (more: `ROBUSTNESS_ITERS`) |

All pass. Running Wycheproof found one real gap, fixed in 0.1.2: an all-zero
X25519 result from a low-order peer key was accepted (RFC 8446 §7.4.2 says the
handshake MUST abort). These tests are not an audit; see below.

**Timing (side channels):** `tests/timing.rs` checks, dudect-style, that the
operations using a secret (ML-KEM-768 decapsulation, X25519, ECDSA P-256 and
Ed25519 signing, the AES-GCM and ChaCha20-Poly1305 tag checks) take the same
time whatever the secret is. Slow and machine-specific, so not run by default:
`cargo test --release --test timing -- --ignored --nocapture --test-threads=1`;
longer: `TIMING_SAMPLES=20000000`. It finds leaks, it cannot prove their absence.

## ⚠️ What this is not

**No formal audit.** Neither this crate nor the RustCrypto crates it builds on
(including `ml-kem`) have been formally audited or FIPS-validated. The upstream
`rustls-rustcrypto` README says so plainly, and so do we. If you need a
validated module, use `aws-lc-rs` (FIPS) and accept its C code. What this
crate gives you is post-quantum key exchange with nothing but Rust in the
build, maintained against every published RustSec advisory.

**Post-quantum protects the key exchange.** It stops "record now, decrypt
later". It does not make certificate signatures post-quantum (see above).

## 📢 Release policy: updated constantly, no exceptions

**This crate is released every time something underneath it changes.** That
is a deliberate, permanent policy, not an accident of a busy week:

- **Any dependency release** (a RustCrypto crate, `rustls`, `ml-kem`,
  `ml-dsa`, anything in `Cargo.lock`) → a new release of this crate, with the
  minimum versions raised, the full test suite re-run (Wycheproof, NIST ACVP,
  the review suites) and the change written in [CHANGELOG.md](CHANGELOG.md).
- **Any weakness** (a RustSec or GitHub advisory, a yanked dependency, an
  upstream security fix, or a problem found in our own code) → a release as
  soon as the fix is tested, the same day when possible.
- **No ignores.** An advisory is never silenced or marked "not reachable".
  It is fixed by updating, replacing or patching the dependency.
- **Several releases a day is normal.** If upstream ships five fixes in a
  day, you get five releases. crates.io, the GitHub `main` branch, the tag
  and the GitHub release always move together and contain the same files.
- **Patch releases never change the API.** `0.1.x` updates are drop-in:
  `cargo update -p rustls-pq-rustcrypto` is all you need. A breaking change
  would get a new minor version (`0.2`) and a migration note.

Two rules never change: **nothing but Rust**, and **post-quantum key
exchange first by default**. A change that breaks either is not merged. We
track upstream [`rustls-rustcrypto`] and
[`oxitls`](https://github.com/cool-japan/oxitls) and merge their changes.
When upstream ships the same post-quantum default, we will say so here and
point you to it. This crate exists to fill the gap, not to compete.

### Want fewer updates? Alternatives

If a release this frequent does not suit your project, that is a fair choice,
and these are good options:

- **Pin a version**: `rustls-pq-rustcrypto = "=0.1.8"` and update on your own
  schedule. You will miss security fixes until you do.
- **`rustls` with its default `aws-lc-rs` provider**: offers X25519MLKEM768
  by default, has a FIPS-validated mode, and is maintained by the rustls and
  AWS teams. It contains C and assembly.
- **[`rustls-rustcrypto`]** (upstream, RustCrypto developers): pure Rust,
  released less often, classical key exchange only (no post-quantum).
- **`rustls` with the `ring` provider**: mature and widely used; C and
  assembly; no post-quantum key exchange.

## Origin and credit

This is a fork of [`rustls-rustcrypto`] by the RustCrypto developers, by way
of `oxitls-rustcrypto-provider` by COOLJAPAN OU (Team Kitasan). The
post-quantum key exchange (`src/pq.rs`), the move to the current RustCrypto
generation and the advisory fixes are by
[JJ INNOVATIVE RESULTS LLC](https://jjir.org), which uses this crate in
production. See `NOTICE`.

Security reports: see [SECURITY.md](SECURITY.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option, same as upstream.

[RustCrypto]: https://github.com/RustCrypto
[rustls]: https://github.com/rustls/rustls
[`rustls-rustcrypto`]: https://github.com/RustCrypto/rustls-rustcrypto
