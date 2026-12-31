//! Timing (side-channel) test, dudect method: does an operation that uses a
//! secret take a different time depending on that secret?
//!
//! How it works (Reparaz, Balasch, Verbauwhede, "Dude, is my code constant
//! time?", 2017):
//! 1. Two classes of input. Deciding tests (`*_by_*weight`, `*_fresh_*`, tag
//!    check): a NEW random secret every time, the class being a property of
//!    it (number of 1 bits, valid or not, which tag byte is wrong).
//!    Report-only tests: class 0 the SAME secret every time, class 1 random
//!    (classic dudect; on Apple M5 repeated data alone shifts the time).
//! 2. The classes are interleaved at random, so machine noise (other
//!    programs, heat, frequency changes) hits both the same way.
//! 3. Each run is timed; a Welch t-test compares the two time distributions,
//!    also with the slowest runs cut off (cut at several percentiles), because
//!    interrupts make a long tail that hides small leaks.
//! 4. |t| < 4.5: no leak seen. 4.5..10: suspicious, re-run longer.
//!    |t| > 10: the operation's time depends on the secret (test fails).
//!
//! It never PROVES constant time: it can only find leaks big enough to show in
//! the number of samples taken. More samples = smaller leaks found.
//!
//! These tests are `#[ignore]` (slow, and need a quiet machine):
//!   cargo test --release --test timing -- --ignored --nocapture
//! Long run (overnight): TIMING_SAMPLES=20000000 (default 200,000 per test).
//! The results are only valid for the chip they ran on: Apple Silicon and the
//! x86 servers in Cloud Run must both be tested.

mod timing_common;
use timing_common::*;

use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey768, KeyExport};
use rustls::crypto::cipher::{AeadKey, InboundOpaqueMessage, Iv, OutboundPlainMessage};
use rustls::{ContentType, ProtocolVersion, SupportedCipherSuite};

/// ML-KEM-768 decapsulation (the post-quantum half of X25519MLKEM768): a real
/// ciphertext vs random bytes. Rejecting a bad ciphertext must take exactly
/// as long as accepting a good one (implicit rejection; the KyberSlash bugs
/// were leaks of this kind).
#[test]
#[ignore]
fn mlkem768_decapsulation() {
    let mut setup = Rng(0x71_0001);
    let dk = DecapsulationKey768::from_seed(Array::from(setup.array::<64>()));
    let ek = dk.encapsulation_key();
    let (good, _) = ek.encapsulate_deterministic(&Array::from(setup.array::<32>()));
    let good = good.to_vec();
    let mut bad = vec![0u8; good.len()];
    setup.fill(&mut bad);
    // TIMING_MLKEM=invalid|valid narrows a finding down (default: valid vs random).
    let mode = std::env::var("TIMING_MLKEM").unwrap_or_default();
    let worst = measure(
        "ML-KEM-768 decapsulate",
        1,
        0x71_0002,
        |class, rng| {
            let mut random = vec![0u8; good.len()];
            rng.fill(&mut random);
            let fresh = ek.encapsulate_deterministic(&Array::from(rng.array::<32>())).0.to_vec();
            match (mode.as_str(), class) {
                // fixed INVALID ciphertext vs random invalid ones
                ("invalid", 0) => bad.clone(),
                // fixed valid ciphertext vs fresh VALID ones
                ("valid", 1) => fresh,
                (_, 0) => good.clone(),
                _ => random,
            }
        },
        |ct| dk.decapsulate_slice(ct).map(|k| k.as_slice()[0]),
    );
    report("ML-KEM-768", worst);
    let _ = ek.to_bytes();
}

/// X25519 (the classical half of the hybrid, and plain X25519): a fixed
/// secret scalar vs a random one, against the same peer key.
#[test]
#[ignore]
fn x25519_shared_secret() {
    use x25519_dalek::{PublicKey, StaticSecret};
    let mut setup = Rng(0x71_0003);
    let fixed = setup.array::<32>();
    let peer = PublicKey::from(&StaticSecret::from(setup.array::<32>()));
    let worst = measure(
        "X25519",
        1,
        0x71_0004,
        |class, rng| {
            let random = rng.array::<32>();
            StaticSecret::from(if class == 0 { fixed } else { random })
        },
        |secret| secret.diffie_hellman(&peer).to_bytes()[0],
    );
    report("X25519", worst);
}

/// ECDSA P-256 signing (server certificates): fixed key vs random key, same
/// message. The nonce comes from the key (RFC 6979), so it is secret too.
#[test]
#[ignore]
fn ecdsa_p256_signing() {
    use p256::ecdsa::{Signature, SigningKey};
    use signature::Signer;
    let mut setup = Rng(0x71_0005);
    let fixed = setup.array::<32>();
    let key = |bytes: [u8; 32]| {
        SigningKey::from_slice(&bytes).unwrap_or_else(|_| SigningKey::from_slice(&[1; 32]).unwrap())
    };
    let worst = measure(
        "ECDSA P-256 sign",
        1,
        0x71_0006,
        |class, rng| {
            let random = rng.array::<32>();
            key(if class == 0 { fixed } else { random })
        },
        |k| {
            let s: Signature = k.sign(b"timing test message");
            s.to_bytes()[0]
        },
    );
    report("ECDSA P-256", worst);
}

/// Ed25519 signing: fixed key vs random key, same message.
#[test]
#[ignore]
fn ed25519_signing() {
    use ed25519_dalek::{Signer, SigningKey};
    let mut setup = Rng(0x71_0007);
    let fixed = setup.array::<32>();
    let worst = measure(
        "Ed25519 sign",
        1,
        0x71_0008,
        |class, rng| {
            let random = rng.array::<32>();
            SigningKey::from_bytes(&if class == 0 { fixed } else { random })
        },
        |k| k.sign(b"timing test message").to_bytes()[0],
    );
    report("Ed25519", worst);
}

/// Record decryption, every TLS 1.3 suite with a 32-byte key (AES-256-GCM,
/// ChaCha20-Poly1305): a record whose tag is wrong in its FIRST byte vs one
/// wrong in its LAST byte. A tag check that stops at the first difference
/// would be faster on the first kind and let an attacker forge tags byte by
/// byte.
#[test]
#[ignore]
fn aead_tag_check() {
    let p = rustls_pq_rustcrypto::provider();
    for suite in &p.cipher_suites {
        let SupportedCipherSuite::Tls13(s) = suite else { continue };
        if s.aead_alg.key_len() != 32 {
            continue;
        }
        let key = [0x42u8; 32];
        let iv = Iv::new([7; 12]);
        let sealed = s
            .aead_alg
            .encrypter(AeadKey::from(key), iv)
            .encrypt(
                OutboundPlainMessage {
                    typ: ContentType::ApplicationData,
                    version: ProtocolVersion::TLSv1_2,
                    payload: b"timing test record, sixty-four bytes long, padded to be exact!!".as_slice().into(),
                },
                9,
            )
            .unwrap()
            .encode();
        // Drop the 5-byte record header; the tag is the last 16 bytes.
        let body = sealed[5..].to_vec();
        let last = body.len() - 1;
        let first = body.len() - 16;
        let name = format!("{:?} tag check", suite.suite());
        let mut dec = s.aead_alg.decrypter(AeadKey::from(key), Iv::new([7; 12]));
        let worst = measure(
            &name,
            64,
            0x71_0009,
            |class, rng| {
                let mut bad = body.clone();
                let flip = (rng.next() as u8) | 1;
                bad[if class == 0 { first } else { last }] ^= flip;
                bad
            },
            |bad| {
                let mut buf = bad.clone();
                let msg = InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    buf.as_mut_slice(),
                );
                dec.decrypt(msg, 9).is_err()
            },
        );
        check(&name, worst);
    }
}


// ── Second design: fresh random secrets in BOTH classes ─────────────────────
// Fixed-vs-random repeats one input millions of times; on a laptop chip whose
// speed follows its power use, that alone can move the time by 0.1% and show
// as a "leak" in constant-time code. Here every measurement gets a NEW random
// secret; the class is a property of that secret (its number of 1 bits, or
// whether a ciphertext is valid). A real leak shows here; a repeated-data
// effect cannot.


#[test]
#[ignore]
fn x25519_by_secret_weight() {
    use x25519_dalek::{PublicKey, StaticSecret};
    let peer = PublicKey::from(&StaticSecret::from(Rng(0x72_0001).array::<32>()));
    let worst = measure(
        "X25519 (fresh secrets, by weight)",
        1,
        0x72_0002,
        |class, rng| StaticSecret::from(secret_by_weight(class, rng)),
        |secret| secret.diffie_hellman(&peer).to_bytes()[0],
    );
    check("X25519 by weight", worst);
}

#[test]
#[ignore]
fn ecdsa_p256_by_key_weight() {
    use p256::ecdsa::{Signature, SigningKey};
    use signature::Signer;
    let worst = measure(
        "ECDSA P-256 sign (fresh keys, by weight)",
        1,
        0x72_0003,
        |class, rng| loop {
            if let Ok(k) = SigningKey::from_slice(&secret_by_weight(class, rng)) {
                break k;
            }
        },
        |k| {
            let s: Signature = k.sign(b"timing test message");
            s.to_bytes()[0]
        },
    );
    check("ECDSA P-256 by weight", worst);
}

/// ML-KEM-768 implicit rejection with fresh data on both sides: a NEW valid
/// ciphertext vs NEW random bytes, every time. Both are built for every
/// measurement, so the preparation is the same for both classes.
#[test]
#[ignore]
fn mlkem768_fresh_valid_vs_fresh_invalid() {
    let mut setup = Rng(0x72_0004);
    let dk = DecapsulationKey768::from_seed(Array::from(setup.array::<64>()));
    let ek = dk.encapsulation_key();
    let worst = measure(
        "ML-KEM-768 decapsulate (fresh valid vs fresh random)",
        1,
        0x72_0005,
        |class, rng| {
            let valid = ek.encapsulate_deterministic(&Array::from(rng.array::<32>())).0.to_vec();
            let mut random = vec![0u8; valid.len()];
            rng.fill(&mut random);
            if class == 0 { valid } else { random }
        },
        |ct| dk.decapsulate_slice(ct).map(|k| k.as_slice()[0]),
    );
    check("ML-KEM-768 fresh", worst);
}

#[test]
#[ignore]
fn ed25519_by_key_weight() {
    use ed25519_dalek::{Signer, SigningKey};
    let worst = measure(
        "Ed25519 sign (fresh keys, by weight)",
        1,
        0x72_0006,
        |class, rng| SigningKey::from_bytes(&secret_by_weight(class, rng)),
        |k| k.sign(b"timing test message").to_bytes()[0],
    );
    check("Ed25519 by weight", worst);
}
