Test-only self-signed P-256 certificate and key for "localhost", used by
tests/pq_default.rs for an in-memory TLS 1.3 handshake. Not a secret: it
protects nothing and must never be used outside the tests.

mldsa*_cert.der / mldsa*_key.pk8.der: the same for ML-DSA-44/65/87, written by
OpenSSL 3.5 (`genpkey -algorithm ML-DSA-87`, `req -x509`; seed and expanded
key), and the ML-DSA-87 key again as seed only and as expanded key only.
Not secrets. Used by tests/mldsa_sign.rs.

rsa*_pub_pkcs1.der / rsa*_sig_pkcs1_sha256.bin / rsa_msg.bin: test-only RSA
public keys (1024 and 2048 bits) and PKCS#1 v1.5 SHA-256 signatures over
rsa_msg.bin; the private keys were discarded. Used by src/verify/rsa.rs tests.
