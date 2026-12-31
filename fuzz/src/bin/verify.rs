//! Certificate signatures from the peer: public key, message and signature are
//! all attacker bytes. Must never panic and never verify.
use rustls_pq_rustcrypto::{provider_with, Standby};

pure_fuzz::fuzz_target!(|b: &[u8]| {
    let Some((&k, b)) = b.split_first() else {
        return;
    };
    let p = provider_with(Standby { mldsa_certs: true, mlkem_only: false });
    let all = p.signature_verification_algorithms.all;
    let v = all[usize::from(k) % all.len()];
    // Two cut points chosen by the input: pk | msg | sig.
    let Some((&c, b)) = b.split_first() else {
        return;
    };
    let a = usize::from(k >> 1) * b.len() / 128;
    let (pk, rest) = b.split_at(a.min(b.len()));
    let (msg, sig) = rest.split_at(usize::from(c) * rest.len() / 256);
    assert!(v.verify_signature(pk, msg, sig).is_err(), "{v:?} verified fuzz bytes");
});
