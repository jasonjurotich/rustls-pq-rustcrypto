//! Private keys from untrusted DER: PKCS#8, SEC1 and PKCS#1 bytes go to every
//! key loader (ML-DSA `parts` included, the one Kani could not finish).
//! Every call must return; a panic is a finding.
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use rustls_pq_rustcrypto::sign;

pure_fuzz::fuzz_target!(|b: &[u8]| {
    let Some((k, b)) = b.split_first() else {
        return;
    };
    let der = match k % 3 {
        0 => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(b)),
        1 => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(b)),
        _ => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(b)),
    };
    let _ = sign::any_supported_type(&der);
    let _ = sign::any_ecdsa_type(&der);
    let _ = sign::any_eddsa_type(&der);
    let _ = sign::any_mldsa_type(&der);
});
