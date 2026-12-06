//! Google Wycheproof ML-DSA-44/65/87 verify vectors run against the STANDBY
//! ML-DSA verifiers (switch `mldsa_certs`), called exactly as rustls calls
//! them. TLS and X.509 use an empty context, so vectors with a non-empty
//! context are out of scope here.

mod common;

use common::Tally;
use rustls::pki_types::{alg_id, AlgorithmIdentifier, SignatureVerificationAlgorithm};
use rustls_pq_rustcrypto::{provider_with, Standby};

fn verifier(alg: AlgorithmIdentifier) -> &'static dyn SignatureVerificationAlgorithm {
    provider_with(Standby {
        mldsa_certs: true,
        ..Standby::OFF
    })
    .signature_verification_algorithms
    .all
    .iter()
    .copied()
    .find(|v| v.public_key_alg_id() == alg && v.signature_alg_id() == alg)
    .expect("ML-DSA verifier present when switched on")
}

#[test]
fn mldsa_verify() {
    use wycheproof::mldsa_verify::{TestName, TestSet};
    let sets = [
        (TestName::MlDsa44Verify, alg_id::ML_DSA_44),
        (TestName::MlDsa65Verify, alg_id::ML_DSA_65),
        (TestName::MlDsa87Verify, alg_id::ML_DSA_87),
    ];
    for (name, alg) in sets {
        let v = verifier(alg);
        let mut tally = Tally::new(format!("{name:?}"));
        for group in TestSet::load(name).unwrap().test_groups {
            for t in group.tests {
                if t.ctx.as_ref().is_some_and(|c| !c.is_empty()) {
                    continue;
                }
                let ok = v.verify_signature(&group.pubkey, &t.msg, &t.sig).is_ok();
                tally.check(t.tc_id, &t.comment, t.result, ok);
            }
        }
        tally.finish();
    }
}

#[test]
fn mldsa_is_off_by_default() {
    let p = rustls_pq_rustcrypto::provider();
    for alg in [alg_id::ML_DSA_44, alg_id::ML_DSA_65, alg_id::ML_DSA_87] {
        assert!(
            !p.signature_verification_algorithms
                .all
                .iter()
                .any(|v| v.public_key_alg_id() == alg),
            "ML-DSA must stay off unless switched on"
        );
    }
}
