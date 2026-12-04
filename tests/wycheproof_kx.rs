//! Google Wycheproof key-exchange vectors: X25519, P-256/P-384 ECDH and
//! ML-KEM-768 (FIPS 203), the post-quantum half of X25519MLKEM768.
//!
//! Where the provider's own key exchange can be driven (it picks its own
//! random private key), the vectors' public keys go through it exactly as a
//! peer's key share would. Exact shared-secret values are checked on the same
//! primitive crates the provider is built on (x25519-dalek, ml-kem).

mod common;

use common::Tally;
use rustls::NamedGroup;
use rustls::crypto::SupportedKxGroup;
use wycheproof::TestResult;

fn group(name: NamedGroup) -> &'static dyn SupportedKxGroup {
    rustls_pq_rustcrypto::provider()
        .kx_groups
        .iter()
        .copied()
        .find(|g| g.name() == name)
        .expect("provider offers this group")
}

/// The X25519 base point: a valid, non-low-order peer key.
const X25519_BASE: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// Every peer key through the provider's X25519. A low-order key gives an
/// all-zero secret for ANY private key; RFC 8446 §7.4.2 says the handshake
/// MUST then abort, so those must be refused even where Wycheproof (which is
/// protocol-neutral) only calls them "acceptable".
#[test]
fn x25519_through_provider() {
    use wycheproof::xdh::{TestName, TestSet};
    let x = group(NamedGroup::X25519);
    let mut tally = Tally::new("X25519 (provider)");
    for g in TestSet::load(TestName::X25519).unwrap().test_groups {
        for t in g.tests {
            let accepted = x.start().unwrap().complete(&t.public_key).is_ok();
            let zero = t.shared_secret.iter().all(|b| *b == 0);
            let expected = if zero { TestResult::Invalid } else { t.result };
            tally.check(t.tc_id, &t.comment, expected, accepted);
        }
    }
    tally.finish();
}

/// The same all-zero rule inside X25519MLKEM768, on every side: the server
/// answering a client share, the client completing with the server share, and
/// the client falling back to the plain X25519 part (hybrid_component).
#[test]
fn hybrid_refuses_low_order_x25519_half() {
    use rustls::crypto::ActiveKeyExchange;
    use wycheproof::xdh::{TestName, TestSet};
    let hybrid = group(NamedGroup::X25519MLKEM768);
    let mut tally = Tally::new("X25519MLKEM768 low-order X25519 half (provider)");
    for g in TestSet::load(TestName::X25519).unwrap().test_groups {
        for t in g.tests {
            if t.public_key.len() != 32 || t.shared_secret.iter().any(|b| *b != 0) {
                continue;
            }
            // Server side: a real ML-KEM key, a low-order X25519 key.
            let client = hybrid.start().unwrap();
            let mut share = client.pub_key()[..1184].to_vec();
            share.extend_from_slice(&t.public_key);
            let server = hybrid.start_and_complete(&share).is_ok();
            tally.check(t.tc_id, "server side", TestResult::Invalid, server);
            // Client side: a real server answer whose X25519 half is low-order.
            let client = hybrid.start().unwrap();
            let mut answer = hybrid
                .start_and_complete(client.pub_key())
                .unwrap()
                .pub_key;
            answer[1088..].copy_from_slice(&t.public_key);
            tally.check(t.tc_id, "client side", TestResult::Invalid, client.complete(&answer).is_ok());
            // Client falling back to plain X25519.
            let client: Box<dyn ActiveKeyExchange> = hybrid.start().unwrap();
            let fallback = client.complete_hybrid_component(&t.public_key).is_ok();
            tally.check(t.tc_id, "hybrid_component", TestResult::Invalid, fallback);
        }
    }
    tally.finish();
}

/// Exact X25519 results (RFC 7748) on x25519-dalek, the crate the provider uses.
#[test]
fn x25519_exact_values() {
    use wycheproof::xdh::{TestName, TestSet};
    let mut tally = Tally::new("X25519 (values)");
    for g in TestSet::load(TestName::X25519).unwrap().test_groups {
        for t in g.tests {
            let (Ok(sk), Ok(pk)) = (
                <[u8; 32]>::try_from(t.private_key.as_slice()),
                <[u8; 32]>::try_from(t.public_key.as_slice()),
            ) else {
                tally.check(t.tc_id, &t.comment, t.result, false);
                continue;
            };
            let ss = x25519_dalek::StaticSecret::from(sk).diffie_hellman(&pk.into());
            if ss.as_bytes()[..] == t.shared_secret[..] {
                tally.check(t.tc_id, &t.comment, t.result, true);
            } else {
                tally.fail(t.tc_id, &t.comment, "wrong shared secret");
            }
        }
    }
    tally.finish();
}

/// Peer points through the provider's P-256 / P-384 exchange: invalid curve
/// points, wrong curves and bad encodings must be refused.
#[test]
fn ecdh_through_provider() {
    use wycheproof::ecdh::{TestName, TestSet};
    let sets = [
        (TestName::EcdhSecp256r1Ecpoint, NamedGroup::secp256r1),
        (TestName::EcdhSecp384r1Ecpoint, NamedGroup::secp384r1),
    ];
    for (name, ng) in sets {
        let kx = group(ng);
        let mut tally = Tally::new(format!("{name:?} (provider)"));
        for g in TestSet::load(name).unwrap().test_groups {
            for t in g.tests {
                let accepted = kx.start().unwrap().complete(&t.public_key).is_ok();
                tally.check(t.tc_id, &t.comment, t.result, accepted);
            }
        }
        tally.finish();
    }
}

mod mlkem {
    use super::*;
    use ml_kem::array::Array;
    use ml_kem::{Decapsulate, DecapsulationKey768, EncapsulationKey768, KeyExport};
    use wycheproof::mlkem::{TestName, TestSet};

    /// None for a seed of the wrong length (some vectors test exactly that).
    fn seed(bytes: &[u8]) -> Option<ml_kem::Seed> {
        Array::try_from(bytes).ok()
    }

    /// FIPS 203 ML-KEM.KeyGen from the seed (d ‖ z) gives the expected key.
    #[test]
    fn keygen_from_seed() {
        let mut tally = Tally::new("ML-KEM-768 keygen");
        for g in TestSet::load(TestName::MlKem768KeyGenSeed).unwrap().test_groups {
            for t in g.tests {
                let Some(s) = seed(t.seed.as_ref().unwrap()) else {
                    tally.check(t.tc_id, &t.comment, t.result, false);
                    continue;
                };
                let dk = DecapsulationKey768::from_seed(s);
                let ek = dk.encapsulation_key().to_bytes();
                let accepted = ek.as_slice() == t.encaps_key.as_ref().unwrap().as_slice();
                tally.check(t.tc_id, &t.comment, t.result, accepted);
            }
        }
        tally.finish();
    }

    /// Encapsulation keys: malformed ones (coefficients >= q, wrong length)
    /// must be refused (FIPS 203 §7.2 input check); valid ones must give the
    /// expected ciphertext and secret. Each key is ALSO sent through the
    /// provider's hybrid group as a client key share.
    #[test]
    fn encaps() {
        let hybrid = group(NamedGroup::X25519MLKEM768);
        let mut tally = Tally::new("ML-KEM-768 encaps");
        let mut via_provider = Tally::new("X25519MLKEM768 client share (provider)");
        for g in TestSet::load(TestName::MlKem768Encaps).unwrap().test_groups {
            for t in g.tests {
                let ek_bytes = t.encaps_key.as_ref().unwrap();
                let mut share = ek_bytes.to_vec();
                share.extend_from_slice(&X25519_BASE);
                let served = hybrid.start_and_complete(&share).is_ok();
                via_provider.check(t.tc_id, &t.comment, t.result, served);

                let ek = Array::try_from(ek_bytes.as_slice())
                    .ok()
                    .and_then(|a| EncapsulationKey768::new(&a).ok());
                let Some(ek) = ek else {
                    tally.check(t.tc_id, &t.comment, t.result, false);
                    continue;
                };
                let (Some(m), Some(want_ct), Some(want_k)) =
                    (t.msg.as_ref(), t.ct.as_ref(), t.shared_secret.as_ref())
                else {
                    tally.check(t.tc_id, &t.comment, t.result, true);
                    continue;
                };
                let m = Array::try_from(m.as_slice()).unwrap();
                let (ct, k) = ek.encapsulate_deterministic(&m);
                if ct.as_slice() == want_ct.as_slice() && k.as_slice() == want_k.as_slice() {
                    tally.check(t.tc_id, &t.comment, t.result, true);
                } else {
                    tally.fail(t.tc_id, &t.comment, "wrong ciphertext or shared secret");
                }
            }
        }
        tally.finish();
        via_provider.finish();
    }

    /// Decapsulation, including implicit rejection: a tampered ciphertext of
    /// the right length must give the pseudo-random secret FIPS 203 defines,
    /// a wrong-length one must be refused.
    #[test]
    fn decaps() {
        let mut tally = Tally::new("ML-KEM-768 decaps");
        for g in TestSet::load(TestName::MlKem768).unwrap().test_groups {
            for t in g.tests {
                let (Some(s), Some(ct)) = (t.seed.as_ref(), t.ct.as_ref()) else {
                    tally.fail(t.tc_id, &t.comment, "vector has no seed or ciphertext");
                    continue;
                };
                let Some(s) = seed(s) else {
                    tally.check(t.tc_id, &t.comment, t.result, false);
                    continue;
                };
                let dk = DecapsulationKey768::from_seed(s);
                match (dk.decapsulate_slice(ct), t.shared_secret.as_ref()) {
                    (Ok(k), Some(want)) if k.as_slice() == want.as_slice() => {
                        tally.check(t.tc_id, &t.comment, t.result, true)
                    }
                    (Ok(_), Some(_)) => tally.fail(t.tc_id, &t.comment, "wrong shared secret"),
                    (Ok(_), None) => tally.check(t.tc_id, &t.comment, t.result, true),
                    (Err(_), _) => tally.check(t.tc_id, &t.comment, t.result, false),
                }
            }
        }
        tally.finish();
    }
}
