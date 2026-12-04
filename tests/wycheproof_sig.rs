//! Google Wycheproof signature vectors run against THIS provider's own
//! verifiers, called exactly as rustls calls them during a handshake
//! (`provider().signature_verification_algorithms`).
//!
//! Wycheproof (github.com/C2SP/wycheproof) collects inputs that broke other
//! crypto libraries: malleable signatures, bad encodings, edge-case curve
//! points, wrong padding. Every `invalid` vector must be refused and every
//! `valid` one accepted.

mod common;

use common::Tally;
use rustls::pki_types::{AlgorithmIdentifier, SignatureVerificationAlgorithm, alg_id};

fn verifier(
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
) -> &'static dyn SignatureVerificationAlgorithm {
    rustls_pq_rustcrypto::provider()
        .signature_verification_algorithms
        .all
        .iter()
        .copied()
        .find(|v| v.public_key_alg_id() == public_key && v.signature_alg_id() == signature)
        .expect("provider has this verifier")
}

#[test]
fn ecdsa() {
    use wycheproof::ecdsa::{TestName, TestSet};
    let sets = [
        (TestName::EcdsaSecp256r1Sha256, alg_id::ECDSA_P256, alg_id::ECDSA_SHA256),
        (TestName::EcdsaSecp384r1Sha256, alg_id::ECDSA_P384, alg_id::ECDSA_SHA256),
        (TestName::EcdsaSecp384r1Sha384, alg_id::ECDSA_P384, alg_id::ECDSA_SHA384),
    ];
    for (name, pk, sig) in sets {
        let v = verifier(pk, sig);
        let mut tally = Tally::new(format!("{name:?}"));
        for group in TestSet::load(name).unwrap().test_groups {
            for t in group.tests {
                let ok = v.verify_signature(&group.key.key, &t.msg, &t.sig).is_ok();
                tally.check(t.tc_id, &t.comment, t.result, ok);
            }
        }
        tally.finish();
    }
}

#[test]
fn ed25519() {
    use wycheproof::eddsa::{TestName, TestSet};
    let v = verifier(alg_id::ED25519, alg_id::ED25519);
    let mut tally = Tally::new("Ed25519");
    for group in TestSet::load(TestName::Ed25519).unwrap().test_groups {
        for t in group.tests {
            let ok = v.verify_signature(&group.key.pk, &t.msg, &t.sig).is_ok();
            tally.check(t.tc_id, &t.comment, t.result, ok);
        }
    }
    tally.finish();
}

#[test]
fn rsa_pkcs1() {
    use wycheproof::rsa_pkcs1_verify::{TestName, TestSet};
    let (s256, s384, s512) = (
        alg_id::RSA_PKCS1_SHA256,
        alg_id::RSA_PKCS1_SHA384,
        alg_id::RSA_PKCS1_SHA512,
    );
    let sets = [
        (TestName::Rsa2048Sha256, s256),
        (TestName::Rsa2048Sha384, s384),
        (TestName::Rsa2048Sha512, s512),
        (TestName::Rsa3072Sha256, s256),
        (TestName::Rsa3072Sha384, s384),
        (TestName::Rsa3072Sha512, s512),
        (TestName::Rsa4096Sha256, s256),
        (TestName::Rsa4096Sha384, s384),
        (TestName::Rsa4096Sha512, s512),
    ];
    for (name, sig) in sets {
        let v = verifier(alg_id::RSA_ENCRYPTION, sig);
        let mut tally = Tally::new(format!("{name:?}"));
        for group in TestSet::load(name).unwrap().test_groups {
            for t in group.tests {
                // The provider takes the PKCS#1 RSAPublicKey, as in a certificate.
                let ok = v.verify_signature(&group.asn_key, &t.msg, &t.sig).is_ok();
                tally.check(t.tc_id, &t.comment, t.result, ok);
            }
        }
        tally.finish();
    }
}

/// Only the parameter sets TLS 1.3 allows: MGF1 with the same hash and a salt
/// as long as the hash (RFC 8446 §4.2.3).
#[test]
fn rsa_pss() {
    use wycheproof::rsa_pss_verify::{TestName, TestSet};
    let (s256, s384, s512) = (
        alg_id::RSA_PSS_SHA256,
        alg_id::RSA_PSS_SHA384,
        alg_id::RSA_PSS_SHA512,
    );
    let sets = [
        (TestName::RsaPss2048Sha256Mgf1SaltLen32, s256),
        (TestName::RsaPss2048Sha384Mgf1SaltLen48, s384),
        (TestName::RsaPss3072Sha256Mgf1SaltLen32, s256),
        (TestName::RsaPss4096Sha256Mgf1SaltLen32, s256),
        (TestName::RsaPss4096Sha384Mgf1SaltLen48, s384),
        (TestName::RsaPss4096Sha512Mgf1SaltLen64, s512),
    ];
    for (name, sig) in sets {
        let v = verifier(alg_id::RSA_ENCRYPTION, sig);
        let mut tally = Tally::new(format!("{name:?}"));
        for group in TestSet::load(name).unwrap().test_groups {
            for t in group.tests {
                let ok = v.verify_signature(&group.asn_key, &t.msg, &t.sig).is_ok();
                tally.check(t.tc_id, &t.comment, t.result, ok);
            }
        }
        tally.finish();
    }
}
