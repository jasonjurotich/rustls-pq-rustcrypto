//! Randomized robustness test ("fuzzing" in pure Rust): feeds the provider's
//! entry points that see attacker-controlled bytes (certificate signatures,
//! peer key shares, encrypted records) with random input of random length.
//! Every call must return normally: a panic or an overflow here would be a
//! remote crash. Random signatures must never verify; random records must
//! never decrypt.
//!
//! Why not cargo-fuzz: libFuzzer is C++, and this crate is pure Rust by
//! design. The generator below is deterministic (fixed seed), so any failure
//! is reproducible. More rounds: `ROBUSTNESS_ITERS=1000000 cargo test --release
//! --test robustness`.

use rustls::crypto::cipher::{AeadKey, InboundOpaqueMessage, Iv};
use rustls::{ContentType, ProtocolVersion, SupportedCipherSuite};

/// xorshift64*: tiny, deterministic, good enough to pick lengths and bytes.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = (self.next() as usize) % (max + 1);
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// Mostly random lengths, but often exactly the length the code expects,
    /// so the inner parsing (not only the length check) gets exercised.
    fn shaped(&mut self, lens: &[usize], max: usize) -> Vec<u8> {
        if self.next().is_multiple_of(2) {
            let len = lens[(self.next() as usize) % lens.len()];
            (0..len).map(|_| self.next() as u8).collect()
        } else {
            self.bytes(max)
        }
    }
}

fn iters() -> usize {
    std::env::var("ROBUSTNESS_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3_000)
}

#[test]
fn random_signatures_never_verify_and_never_panic() {
    let p = rustls_pq_rustcrypto::provider();
    let mut rng = Rng(0x5eed_0001);
    for _ in 0..iters() {
        for v in p.signature_verification_algorithms.all {
            let pk = rng.shaped(&[32, 65, 97, 270, 526], 600);
            let msg = rng.bytes(200);
            let sig = rng.shaped(&[64, 72, 104, 256, 512], 600);
            assert!(
                v.verify_signature(&pk, &msg, &sig).is_err(),
                "{v:?} verified random bytes"
            );
        }
    }
}

#[test]
fn random_key_shares_never_panic() {
    let p = rustls_pq_rustcrypto::provider();
    let mut rng = Rng(0x5eed_0002);
    // X25519 32, P-256 65, P-384 97, hybrid client 1216, hybrid server 1120.
    let lens = [32, 65, 97, 1216, 1120];
    for _ in 0..iters() / 10 {
        for g in &p.kx_groups {
            let peer = rng.shaped(&lens, 1300);
            let _ = g.start().unwrap().complete(&peer);
            let peer = rng.shaped(&lens, 1300);
            let _ = g.start_and_complete(&peer);
        }
    }
}

#[test]
fn random_records_never_decrypt_and_never_panic() {
    let p = rustls_pq_rustcrypto::provider();
    let mut rng = Rng(0x5eed_0003);
    for _ in 0..iters() {
        for suite in &p.cipher_suites {
            let mut key = [0u8; 32];
            key.iter_mut().for_each(|b| *b = rng.next() as u8);
            let mut record = rng.bytes(300);
            let msg = InboundOpaqueMessage::new(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                record.as_mut_slice(),
            );
            let seq = rng.next();
            let refused = match suite {
                SupportedCipherSuite::Tls13(s) if s.aead_alg.key_len() == 32 => s
                    .aead_alg
                    .decrypter(AeadKey::from(key), Iv::new([7; 12]))
                    .decrypt(msg, seq)
                    .is_err(),
                SupportedCipherSuite::Tls12(s) if s.aead_alg.key_block_shape().enc_key_len == 32 => {
                    let iv_len = s.aead_alg.key_block_shape().fixed_iv_len;
                    s.aead_alg
                        .decrypter(AeadKey::from(key), &[7; 12][..iv_len])
                        .decrypt(msg, seq)
                        .is_err()
                }
                // AES-128 suites take a 16-byte key, which only the rustls key
                // schedule can build; their record code is shared with AES-256.
                _ => true,
            };
            assert!(refused, "{:?} decrypted a random record", suite.suite());
        }
    }
}

#[test]
fn standby_switches_random_input_never_verifies_and_never_panics() {
    let p = rustls_pq_rustcrypto::provider_with(rustls_pq_rustcrypto::Standby {
        mldsa_certs: true,
        mlkem_only: true,
    });
    let mut rng = Rng(0x5eed_0004);
    // ML-DSA-44/65/87 public keys and signatures; ML-KEM-1024 key and ciphertext.
    let pk_lens = [1312, 1952, 2592];
    let sig_lens = [2420, 3309, 4627];
    for _ in 0..iters() / 10 {
        for v in p.signature_verification_algorithms.all {
            let pk = rng.shaped(&pk_lens, 2700);
            let msg = rng.bytes(200);
            let sig = rng.shaped(&sig_lens, 4700);
            assert!(
                v.verify_signature(&pk, &msg, &sig).is_err(),
                "{v:?} verified random bytes"
            );
        }
        for g in &p.kx_groups {
            let peer = rng.shaped(&[1568, 1216, 1120], 1700);
            let _ = g.start().unwrap().complete(&peer);
            let peer = rng.shaped(&[1568, 1216, 1120], 1700);
            let _ = g.start_and_complete(&peer);
        }
    }
}
