//! Timing, second round (2026-12-30): closes the gaps a review found in the
//! first round (see SECURITY.md, "Mistakes in the first round").
//!
//! 1. Ed25519 by the weight of the DERIVED scalar and of the NONCE (the seed's
//!    weight says nothing about either: both come out of SHA-512).
//! 2. P-256 k*G split by the weight of k (the most sensitive step of ECDSA).
//! 3. ML-KEM-768 decapsulation with a NEW key every sample, split by the
//!    weight of the key seed (round one used one key only).
//! 4. A/B test of the "repeated data" explanation: fixed secret A vs fixed
//!    secret B, both repeated equally, for 3 pairs. TIMING_AA=1 runs A vs a
//!    copy of A (the control). A/A clean and A/B clean supports the
//!    explanation; A/A clean and A/B flagged means time depends on the secret.
//!
//! Same method and limits as tests/timing.rs. TIMING_SEED=n changes the
//! random stream (re-run a borderline result with another seed and more
//! samples: a real effect grows, chance falls back). Run with --release,
//! --ignored, --nocapture and --test-threads=1, as tests/timing.rs says.

mod timing_common;
use timing_common::*;

use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey768};

fn weight(bytes: &[u8]) -> u32 {
    bytes.iter().map(|b| b.count_ones()).sum()
}

/// Ed25519's secret scalar and nonce prefix, derived as RFC 8032 says.
fn ed25519_expand(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    use sha2::{Digest, Sha512};
    let h = Sha512::digest(seed);
    let mut s = [0u8; 32];
    s.copy_from_slice(&h[..32]);
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&h[32..]);
    (s, prefix)
}

const MSG: &[u8] = b"timing test message";

#[test]
#[ignore]
fn ed25519_by_scalar_weight() {
    use ed25519_dalek::{Signer, SigningKey};
    let worst = measure(
        "Ed25519 sign (fresh keys, by weight of the derived scalar)",
        1,
        0x73_0001,
        |class, rng| loop {
            let seed = rng.array::<32>();
            // The clamped scalar has 251 free bits: median weight about 126.
            if usize::from(weight(&ed25519_expand(&seed).0) >= 127) == class {
                break SigningKey::from_bytes(&seed);
            }
        },
        |k| k.sign(MSG).to_bytes()[0],
    );
    check("Ed25519 by scalar weight", worst);
}

#[test]
#[ignore]
fn ed25519_by_nonce_weight() {
    use curve25519_dalek::Scalar;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha512};
    let worst = measure(
        "Ed25519 sign (fresh keys, by weight of the nonce r)",
        1,
        0x73_0002,
        |class, rng| loop {
            let seed = rng.array::<32>();
            let prefix = ed25519_expand(&seed).1;
            let digest = Sha512::new().chain_update(prefix).chain_update(MSG).finalize();
            let mut wide = [0u8; 64];
            wide.copy_from_slice(&digest);
            let r = Scalar::from_bytes_mod_order_wide(&wide).to_bytes();
            if usize::from(weight(&r) >= 126) == class {
                break SigningKey::from_bytes(&seed);
            }
        },
        |k| k.sign(MSG).to_bytes()[0],
    );
    check("Ed25519 by nonce weight", worst);
}

#[test]
#[ignore]
fn p256_base_mult_by_k_weight() {
    use p256::elliptic_curve::ff::PrimeField;
    use p256::{ProjectivePoint, Scalar};
    let worst = measure(
        "P-256 k*G (fresh k, by weight of k)",
        1,
        0x73_0003,
        |class, rng| loop {
            let bytes = secret_by_weight(class, rng);
            if let Some(k) = Option::<Scalar>::from(Scalar::from_repr(bytes.into())) {
                break k;
            }
        },
        |k| (ProjectivePoint::GENERATOR * *k).to_affine(),
    );
    check("P-256 k*G by weight of k", worst);
}

#[test]
#[ignore]
fn mlkem768_fresh_keys_by_seed_weight() {
    let worst = measure(
        "ML-KEM-768 decapsulate (new key every sample, by seed weight)",
        1,
        0x73_0004,
        |class, rng| loop {
            let seed = rng.array::<64>();
            if usize::from(weight(&seed) >= 256) == class {
                let dk = DecapsulationKey768::from_seed(Array::from(seed));
                let m = Array::from(rng.array::<32>());
                let ct = dk.encapsulation_key().encapsulate_deterministic(&m).0.to_vec();
                break (dk, ct);
            }
        },
        |(dk, ct)| dk.decapsulate_slice(ct).map(|k| k.as_slice()[0]),
    );
    check("ML-KEM-768 across keys", worst);
}

/// The deciding ML-KEM test (x86 flagged valid vs random, 2026-12-30): a
/// fresh valid ciphertext vs the SAME ciphertext with one random bit flipped,
/// which is what a chosen-ciphertext attacker sends. Both classes build the
/// same things every sample; only the flip differs.
#[test]
#[ignore]
fn mlkem768_valid_vs_one_bit_flipped() {
    let mut setup = Rng(0x73_0005);
    let dk = DecapsulationKey768::from_seed(Array::from(setup.array::<64>()));
    let ek = dk.encapsulation_key();
    let worst = measure(
        "ML-KEM-768 decapsulate (valid vs one bit flipped)",
        1,
        0x73_0006,
        |class, rng| {
            let mut ct = ek.encapsulate_deterministic(&Array::from(rng.array::<32>())).0.to_vec();
            let bit = (rng.next() as usize) % (ct.len() * 8);
            let flip = if class == 1 { 1u8 << (bit % 8) } else { 0 };
            ct[bit / 8] ^= flip;
            ct
        },
        |ct| dk.decapsulate_slice(ct).map(|k| k.as_slice()[0]),
    );
    check("ML-KEM-768 valid vs one bit flipped", worst);
}

// ── A/B: is the round-one flag "repeated data" or "this secret"? ────────────

fn aa() -> bool {
    std::env::var("TIMING_AA").is_ok_and(|v| v == "1")
}

/// Runs `op` on fixed input A (class 0) vs fixed input B (class 1), or A vs a
/// copy of A when TIMING_AA=1; both are built the same way every sample.
fn ab<I, O>(name: &str, seed: u64, make: impl Fn(&[u8; 32]) -> I, op: impl FnMut(&I) -> O) -> f64 {
    let mut setup = Rng(seed);
    let a = setup.array::<32>();
    let b = if aa() { a } else { setup.array::<32>() };
    let label = format!("{name} ({})", if aa() { "A vs A" } else { "A vs B" });
    measure(&label, 1, seed ^ 0xab, |class, _| make(if class == 0 { &a } else { &b }), op)
}

/// A/B results only report: the verdict needs the A/A control next to them.
fn report_ab(name: &str, worst: f64) {
    let side = if aa() { "A/A control" } else { "A/B" };
    println!("  => {name} {side}: max |t| {worst:.2} (limit {SUSPICIOUS})");
}

#[test]
#[ignore]
fn ab_x25519() {
    use x25519_dalek::{PublicKey, StaticSecret};
    let peer = PublicKey::from(&StaticSecret::from([7u8; 32]));
    for pair in 0..3 {
        let worst = ab(
            &format!("X25519 pair {pair}"),
            0x74_0010 + pair,
            |s| StaticSecret::from(*s),
            |s| s.diffie_hellman(&peer).to_bytes()[0],
        );
        report_ab("X25519", worst);
    }
}

#[test]
#[ignore]
fn ab_ecdsa_p256() {
    use p256::ecdsa::{Signature, SigningKey};
    use signature::Signer;
    let key = |s: &[u8; 32]| {
        SigningKey::from_slice(s).unwrap_or_else(|_| SigningKey::from_slice(&[1; 32]).unwrap())
    };
    for pair in 0..3 {
        let worst = ab(&format!("ECDSA P-256 pair {pair}"), 0x74_0020 + pair, key, |k| {
            let s: Signature = k.sign(MSG);
            s.to_bytes()[0]
        });
        report_ab("ECDSA P-256", worst);
    }
}

#[test]
#[ignore]
fn ab_mlkem768() {
    let dk = DecapsulationKey768::from_seed(Array::from([5u8; 64]));
    let ek = dk.encapsulation_key();
    for pair in 0..3 {
        // A and B are two valid ciphertexts for the same key.
        let worst = ab(
            &format!("ML-KEM-768 pair {pair}"),
            0x74_0030 + pair,
            |m| ek.encapsulate_deterministic(&Array::from(*m)).0.to_vec(),
            |ct| dk.decapsulate_slice(ct).map(|k| k.as_slice()[0]),
        );
        report_ab("ML-KEM-768", worst);
    }
}
