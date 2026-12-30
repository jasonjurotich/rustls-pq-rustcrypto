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

use std::hint::black_box;
use std::time::Instant;

use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey768, KeyExport};
use rustls::crypto::cipher::{AeadKey, InboundOpaqueMessage, Iv, OutboundPlainMessage};
use rustls::{ContentType, ProtocolVersion, SupportedCipherSuite};

/// xorshift64*: deterministic and fast; fine for test inputs (not for keys
/// anyone uses).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn fill(&mut self, out: &mut [u8]) {
        out.iter_mut().for_each(|b| *b = self.next() as u8);
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.fill(&mut a);
        a
    }
}

fn samples() -> u64 {
    std::env::var("TIMING_SAMPLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000)
}

/// Running mean and variance per class (Welford), so a run of any length uses
/// constant memory.
#[derive(Clone, Default)]
struct Welch {
    n: [f64; 2],
    mean: [f64; 2],
    m2: [f64; 2],
}

impl Welch {
    fn push(&mut self, class: usize, x: f64) {
        self.n[class] += 1.0;
        let d = x - self.mean[class];
        self.mean[class] += d / self.n[class];
        self.m2[class] += d * (x - self.mean[class]);
    }

    fn t(&self) -> f64 {
        if self.n[0] < 2.0 || self.n[1] < 2.0 {
            return 0.0;
        }
        let v0 = self.m2[0] / (self.n[0] - 1.0);
        let v1 = self.m2[1] / (self.n[1] - 1.0);
        let se = (v0 / self.n[0] + v1 / self.n[1]).sqrt();
        if se == 0.0 {
            return 0.0;
        }
        (self.mean[0] - self.mean[1]) / se
    }
}

/// Percentiles where the slow tail is cut off (100 = nothing cut).
const CROPS: [f64; 7] = [100.0, 99.0, 95.0, 90.0, 80.0, 70.0, 50.0];
const SUSPICIOUS: f64 = 4.5;
const LEAK: f64 = 10.0;

/// Times `op` on inputs made by `prep` (prep is NOT timed). `reps` repeats the
/// op inside one measurement, for operations shorter than the clock tick.
/// Returns the largest |t| over all crops.
fn measure<I, O>(
    name: &str,
    reps: u32,
    seed: u64,
    mut prep: impl FnMut(usize, &mut Rng) -> I,
    mut op: impl FnMut(&I) -> O,
) -> f64 {
    set_dit();
    let control = std::env::var("TIMING_CONTROL").is_ok_and(|v| v == "1");
    let mut rng = Rng(seed);
    let mut time = |rng: &mut Rng| {
        let class = (rng.next() & 1) as usize;
        // Control run: both classes random, so any |t| above 4.5 is the test itself.
        let input = prep(if control { 1 } else { class }, rng);
        let start = Instant::now();
        for _ in 0..reps {
            black_box(op(black_box(&input)));
        }
        (class, start.elapsed().as_nanos() as f64)
    };

    // Warm-up run: sets the crop thresholds, then is thrown away.
    let pilot_n = 10_000;
    let mut pilot: Vec<f64> = (0..pilot_n).map(|_| time(&mut rng).1).collect();
    pilot.sort_by(f64::total_cmp);
    let limits: Vec<f64> = CROPS
        .iter()
        .map(|p| {
            if *p >= 100.0 {
                f64::INFINITY
            } else {
                pilot[((p / 100.0) * pilot_n as f64) as usize]
            }
        })
        .collect();

    let mut tests = vec![Welch::default(); CROPS.len()];
    let n = samples();
    for _ in 0..n {
        let (class, ns) = time(&mut rng);
        for (w, limit) in tests.iter_mut().zip(&limits) {
            if ns <= *limit {
                w.push(class, ns);
            }
        }
    }

    let ts: Vec<f64> = tests.iter().map(Welch::t).collect();
    let worst = ts.iter().fold(0.0_f64, |m, t| m.max(t.abs()));
    let verdict = if worst > LEAK {
        "LEAK"
    } else if worst > SUSPICIOUS {
        "suspicious, run longer"
    } else {
        "no leak seen"
    };
    let per_crop: Vec<String> = CROPS
        .iter()
        .zip(&ts)
        .map(|(p, t)| format!("{p}%:{t:+.2}"))
        .collect();
    println!(
        "{name}: {n} samples, mean {:.0} ns vs {:.0} ns, max |t| {worst:.2} -> {verdict} [{}]",
        tests[0].mean[0] / f64::from(reps),
        tests[0].mean[1] / f64::from(reps),
        per_crop.join(" ")
    );
    worst
}

fn check(name: &str, worst: f64) {
    assert!(worst <= LEAK, "{name}: time depends on the secret (|t| = {worst:.2})");
}

/// Fixed-vs-random designs only REPORT: on Apple M5 (2026-12-29) they flagged
/// ML-KEM, X25519 and ECDSA (|t| 145-540, differences of 0.03-0.35%) because one
/// input repeated millions of times runs slightly differently from fresh data
/// (the both-random control was clean; DIT did not change it). The fresh-secret
/// tests below decide pass or fail.
fn report(name: &str, worst: f64) {
    if worst > LEAK {
        println!("{name}: fixed-vs-random |t| {worst:.2} (repeated-data effect; see the fresh-secret test)");
    }
}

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

/// TIMING_DIT=1: turn on Arm DIT (Data Independent Timing) for this thread
/// before measuring. On Apple M3 and newer DIT also turns off the data
/// memory-dependent prefetcher that GoFetch (2024) used to leak keys from
/// constant-time code.
fn set_dit() {
    #[cfg(target_arch = "aarch64")]
    if std::env::var("TIMING_DIT").is_ok_and(|v| v == "1") {
        // SAFETY: sets one PSTATE bit of this thread; no memory is touched.
        unsafe { core::arch::asm!(".arch_extension dit", "msr DIT, #1") };
    }
}

// ── Second design: fresh random secrets in BOTH classes ─────────────────────
// Fixed-vs-random repeats one input millions of times; on a laptop chip whose
// speed follows its power use, that alone can move the time by 0.1% and show
// as a "leak" in constant-time code. Here every measurement gets a NEW random
// secret; the class is a property of that secret (its number of 1 bits, or
// whether a ciphertext is valid). A real leak shows here; a repeated-data
// effect cannot.

/// A random 32-byte secret whose number of 1 bits is at least 128 (class 1)
/// or below 128 (class 0).
fn secret_by_weight(class: usize, rng: &mut Rng) -> [u8; 32] {
    loop {
        let s = rng.array::<32>();
        let ones: u32 = s.iter().map(|b| b.count_ones()).sum();
        if usize::from(ones >= 128) == class {
            return s;
        }
    }
}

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
