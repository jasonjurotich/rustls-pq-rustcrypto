//! The env switches flip `provider()` without a rebuild. Own test binary:
//! it changes the process environment.

use rustls::pki_types::alg_id;
use rustls::NamedGroup;
use rustls_pq_rustcrypto::standby::{ENV_MLDSA_CERTS, ENV_MLKEM_ONLY};

#[test]
fn env_switches_turn_the_standby_options_on() {
    std::env::set_var(ENV_MLDSA_CERTS, "1");
    std::env::set_var(ENV_MLKEM_ONLY, "TRUE");
    let p = rustls_pq_rustcrypto::provider();
    assert_eq!(p.kx_groups[0].name(), NamedGroup::MLKEM1024);
    assert!(p
        .signature_verification_algorithms
        .all
        .iter()
        .any(|v| v.public_key_alg_id() == alg_id::ML_DSA_65));

    std::env::set_var(ENV_MLDSA_CERTS, "0");
    std::env::remove_var(ENV_MLKEM_ONLY);
    let p = rustls_pq_rustcrypto::provider();
    assert_eq!(p.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    assert!(!p
        .signature_verification_algorithms
        .all
        .iter()
        .any(|v| v.public_key_alg_id() == alg_id::ML_DSA_65));
}
