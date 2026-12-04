# Changelog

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
