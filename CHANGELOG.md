# Changelog

## 0.1.0 (2026-12-04)

First release as `rustls-pq-rustcrypto`.

- Post-quantum hybrid key exchange X25519MLKEM768 (ML-KEM-768 + X25519,
  FIPS 203), offered first by default; classical X25519 / P-256 / P-384 kept
  as fallbacks, with the X25519 share sent alongside so a classical-only
  server answers without a HelloRetryRequest.
- Current RustCrypto generation; fixes for RUSTSEC-2026-0104, RUSTSEC-2026-0387,
  RUSTSEC-2026-0620 and RUSTSEC-2024-0436.
- Test: the default provider negotiates X25519MLKEM768 in a real handshake.
